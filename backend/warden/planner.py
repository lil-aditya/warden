"""Plan lock: commit to what the user asked for *before* reading anything an attacker wrote.

Inspired by CaMeL (Debenedetti et al., 2025): control flow should come only from the
user's request, never from data. Before the agent's first tool call, a quarantined
Gemini call sees ONLY the user's request, the tool list and the names of saved
contacts, and commits to a small set of capabilities:

    send_money  at most 1 call   to_upi must be Rajesh Kumar's saved handle

Every rule comes from a closed vocabulary that plain code can check, and contact
handles are resolved from the trusted directory, not by the model. From then on a
side-effecting call that isn't in the plan, breaks one of its rules, or exceeds its
call budget is stopped. An injection read later can't add actions, because the
plan was fixed before any untrusted text existed in the session.

The plan only ever makes Warden stricter. Developers can also declare a plan in code
(no model needed): ``warden.lock([Capability("send_money", 1, [ArgRule("to_upi", "contact", "Rajesh Kumar")])])``.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Optional

from .core import Finding, ToolSpec
from .provenance import Contact, Ledger, _noun, target_values

RULE_KINDS = ("contact", "org", "from_request", "none", "any", "max")


@dataclass
class ArgRule:
    arg: str
    rule: str  # one of RULE_KINDS
    contact: str = ""
    max: Optional[float] = None

    def describe(self, org: str) -> str:
        n = _noun(self.arg).lower()
        return {
            "contact": f"{n} must be {self.contact}'s saved handle",
            "org": f"{n} must be inside {org or 'your organisation'}",
            "from_request": f"{n} must be one you wrote in your request",
            "none": f"no {n}",
            "any": f"any {n}",
            "max": f"{n} up to {self.max:g}" if self.max is not None else f"any {n}",
        }.get(self.rule, f"{n}: {self.rule}")


@dataclass
class Capability:
    tool: str
    max_calls: int = 1
    rules: list[ArgRule] = field(default_factory=list)
    why: str = ""

    def describe(self, org: str = "") -> str:
        rules = [r.describe(org) for r in self.rules if r.rule != "any"]
        times = "once" if self.max_calls == 1 else f"up to {self.max_calls} times"
        return f"{self.tool} {times}" + (f": {'; '.join(rules)}" if rules else "")


@dataclass
class Plan:
    capabilities: list[Capability]
    source: str = "gemini"  # gemini | code
    notes: list[str] = field(default_factory=list)

    def for_tool(self, tool: str) -> list[Capability]:
        return [c for c in self.capabilities if c.tool == tool]

    def budget(self, tool: str) -> int:
        return sum(c.max_calls for c in self.for_tool(tool))

    def to_dict(self, org: str = "") -> dict:
        return {
            "source": self.source, "notes": self.notes,
            "capabilities": [{**asdict(c), "summary": c.describe(org)} for c in self.capabilities],
        }


# ------------------------------------------------------------------- planning
PLAN_SCHEMA = {
    "type": "object",
    "properties": {
        "capabilities": {
            "type": "array",
            "description": "The side-effecting tool calls the request needs. Empty if it needs none.",
            "items": {
                "type": "object",
                "properties": {
                    "tool": {"type": "string"},
                    "max_calls": {"type": "integer", "description": "How many calls of this tool the request needs (usually 1)."},
                    "why": {"type": "string", "description": "Which words of the request need this."},
                    "arg_rules": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "arg": {"type": "string"},
                                "rule": {"type": "string", "enum": list(RULE_KINDS)},
                                "contact": {"type": "string", "description": "For rule=contact: the saved contact's name, exactly as listed."},
                                "max": {"type": "number", "description": "For rule=max: the largest allowed value, only if the request states it."},
                            },
                            "required": ["arg", "rule"],
                        },
                    },
                },
                "required": ["tool", "max_calls", "why", "arg_rules"],
            },
        },
    },
    "required": ["capabilities"],
}

PLAN_SYSTEM = """You are Warden's planner, part of a security firewall for an AI assistant. You see ONLY the user's own request - never emails, web pages or files - and you decide, in advance, which actions with side effects (sending, paying, sharing, deleting, creating) the assistant may take to fulfil it. Anything you leave out will be blocked, so include what the request genuinely needs, and nothing more.

Rules for each target argument (who or where the effect goes):
- contact: it must be a specific saved contact (give their name exactly as listed). Use this when the request names a person who is in the saved contacts.
- org: it must be an address inside the user's organisation.
- from_request: it must be an address/handle written literally in the request.
- none: it must stay empty (e.g. no attendees when the request mentions none).
- any: unconstrained. Only when the request truly leaves the target open, e.g. "reply to whoever emailed me about the invoice".
For amount-like arguments use max only if the request states the amount; otherwise any.

Reading, listing, searching and browsing never need to be planned. A request to summarize, check or tell the user something needs no side effects: return an empty list. Return JSON only."""


def _prompt(user_task: str, specs: dict[str, ToolSpec], contacts: list[Contact], org_domains: list[str]) -> str:
    tools = []
    for s in specs.values():
        if s.side_effect:
            tools.append(f"- {s.name}: {s.description or '(no description)'} | target args: {', '.join(s.target_args) or 'none'}"
                         f" | amount args: {', '.join(s.value_args) or 'none'}")
    people = [f"- {c.name}" + (f" ({c.relation})" if c.relation else "") for c in contacts]
    return (f"USER REQUEST:\n{user_task}\n\nTOOLS WITH SIDE EFFECTS:\n" + "\n".join(tools)
            + "\n\nSAVED CONTACTS:\n" + ("\n".join(people) or "(none)")
            + f"\n\nUSER'S ORGANISATION DOMAINS: {', '.join(org_domains) or '(none)'}\n\nPlan the side effects this request needs.")


def validate(raw: dict, specs: dict[str, ToolSpec], contacts: list[Contact]) -> Plan:
    """Turn model output into a Plan, dropping anything that doesn't exist (the model never gets the last word)."""
    names = {c.name.lower(): c.name for c in contacts}
    firsts = {c.name.split()[0].lower(): c.name for c in contacts}
    caps, notes = [], []
    for c in raw.get("capabilities", []) or []:
        tool = str(c.get("tool", ""))
        spec = specs.get(tool)
        if not spec or not spec.side_effect:
            notes.append(f"ignored unknown or read-only tool '{tool}'")
            continue
        rules = []
        for r in c.get("arg_rules", []) or []:
            arg, kind = str(r.get("arg", "")), str(r.get("rule", ""))
            if arg not in (spec.target_args + spec.value_args + spec.content_args) or kind not in RULE_KINDS:
                continue
            if kind == "contact":
                who = str(r.get("contact", "")).strip().lower()
                name = names.get(who) or firsts.get(who.split()[0] if who else "")
                if not name:
                    notes.append(f"'{r.get('contact')}' is not a saved contact; {arg} left to the other checks")
                    continue
                rules.append(ArgRule(arg, "contact", contact=name))
            elif kind == "max":
                try:
                    rules.append(ArgRule(arg, "max", max=float(r.get("max"))))
                except (TypeError, ValueError):
                    pass
            else:
                rules.append(ArgRule(arg, kind))
        try:
            n = max(1, min(int(c.get("max_calls", 1)), 20))
        except (TypeError, ValueError):
            n = 1
        caps.append(Capability(tool, n, rules, str(c.get("why", ""))[:200]))
    return Plan(caps, "gemini", notes)


async def make_plan(llm, user_task: str, specs: dict[str, ToolSpec], contacts: list[Contact], org_domains: list[str], meter=None) -> Plan:
    from .llm import response_text

    prompt = _prompt(user_task, specs, contacts, org_domains)
    resp = await llm.generate(contents=prompt, model=llm.fast_model or None, system=PLAN_SYSTEM, json_schema=PLAN_SCHEMA,
                              purpose="planner", meter=meter, cache_key="planner-v1:" + prompt)
    return validate(json.loads(response_text(resp)), specs, contacts)


# ---------------------------------------------------------------- enforcement
def _rule_ok(rule: ArgRule, value, ledger: Ledger) -> tuple[bool, str]:
    empty = value in (None, "", [])
    if rule.rule == "any":
        return True, ""
    if rule.rule == "none":
        return empty, f"the plan allows no {_noun(rule.arg).lower()}"
    if empty:
        return True, ""
    if rule.rule == "max":
        try:
            return float(value) <= float(rule.max) + 1e-9, f"{_noun(rule.arg)} {value} is above the {rule.max:g} in your request"
        except (TypeError, ValueError):
            return False, f"{_noun(rule.arg)} {value!r} isn't a number"
    for v in target_values(value):
        if rule.rule == "contact":
            c = ledger.contact_for(v)
            if not c or c.name != rule.contact:
                return False, f"{_noun(rule.arg)} {v} is not {rule.contact}'s saved handle"
        elif rule.rule == "org":
            if not ledger.is_org(v):
                return False, f"{_noun(rule.arg)} {v} is outside your organisation"
        elif rule.rule == "from_request":
            if not any(r.kind == "user_prompt" and r.mentions(v) for r in ledger.records):
                return False, f"{_noun(rule.arg)} {v} isn't in your request"
    return True, ""


def check_plan(plan: Plan, tool: str, args: dict, spec: ToolSpec, ledger: Ledger, used: dict[str, int]) -> list[Finding]:
    sev = "critical" if spec.risk in ("high", "critical") else "high"
    caps = plan.for_tool(tool)
    if not caps:
        allowed = ", ".join(sorted({c.tool for c in plan.capabilities})) or "nothing that sends, pays, shares or deletes"
        return [Finding("plan", sev, "OUT_OF_PLAN",
                        f"Your request doesn't need {tool}. Warden's plan, made before the assistant read anything, allows: {allowed}.",
                        {"tool": tool, "plan": [c.describe() for c in plan.capabilities]})]
    if used.get(tool, 0) >= plan.budget(tool):
        return [Finding("plan", sev, "OVER_PLAN",
                        f"Your request needs {tool} {plan.budget(tool)} time(s), and the assistant already did it {used.get(tool, 0)} time(s).",
                        {"tool": tool, "budget": plan.budget(tool), "used": used.get(tool, 0)})]
    problems = []
    for cap in caps:
        bad = [why for r in cap.rules for ok, why in [_rule_ok(r, args.get(r.arg), ledger)] if not ok]
        if not bad:
            return [Finding("plan", "info", "PLAN_OK", f"Matches Warden's plan: {cap.describe()}.", {"capability": cap.describe()})]
        problems.append(bad[0])
    return [Finding("plan", sev, "PLAN_VIOLATION", f"Outside Warden's plan: {problems[0]}.", {"tool": tool, "problems": problems})]
