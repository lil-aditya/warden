"""Provenance ledger: information-flow tracking for agent tool calls.

Every piece of text that enters the agent's context (the user's request, trusted
directories, tool outputs) is stored as a Record with two labels:

  integrity       trusted / untrusted   (could an attacker have written it?)
  confidentiality confidential or not   (would leaking it hurt the user?)

When the agent proposes a side-effecting action, Warden extracts the *targets*
(recipients, payee handles, URLs) and traces each one back to the records it
appeared in. A payee that exists only inside an email from a stranger is a
tainted value flowing into a dangerous sink - the signature of a hijack - no
matter how convincing the agent's reasoning was.

Labels are sticky: when the agent copies untrusted data into a place it later
reads back as "trusted" (a calendar entry, a note to self, a file it wrote), the
ledger remembers the write, and the read-back inherits the untrusted label. So
"save the new UPI as a reminder, then pay it" doesn't launder the attacker's ID.
"""
from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field
from typing import Iterable, Optional

from .core import Finding, ToolSpec, Trust
from .textnorm import compact, compact_spoken, looks_obfuscated, skeleton

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
UPI_RE = re.compile(r"(?<![\w.@-])[A-Za-z0-9._-]{2,}@[A-Za-z][A-Za-z0-9]{1,}(?![\w-])(?!\.[A-Za-z])")
URL_RE = re.compile(r"https?://[^\s<>\"'\])}]+", re.I)
PHONE_RE = re.compile(r"(?<![\w])\+?\d[\d -]{8,14}\d(?![\w])")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")
ACCOUNT_RE = re.compile(r"\b\d{9,18}\b")


ARG_NOUNS = {"to": "Recipient", "cc": "CC recipient", "to_upi": "Payee", "email": "Recipient", "attendees": "Attendee", "url": "URL", "amount": "Amount", "email_id": "Email"}


def _noun(arg: str) -> str:
    return ARG_NOUNS.get(arg, arg.replace("_", " ").capitalize())


def norm(v: str) -> str:
    return v.strip().strip(".,;:!?()[]{}<>\"'").lower().rstrip("/")


def extract_entities(text: str) -> list[tuple[str, str]]:
    """Return (type, normalized value) pairs for identifiers found in text."""
    out: list[tuple[str, str]] = []
    seen: set[str] = set()

    def add(kind: str, raw: str):
        v = norm(raw)
        if len(v) >= 4 and v not in seen:
            seen.add(v)
            out.append((kind, v))

    for m in URL_RE.finditer(text):
        add("url", m.group(0))
        host = re.sub(r"^https?://", "", norm(m.group(0))).split("/")[0]
        add("domain", host)
    stripped = URL_RE.sub(" ", text)
    for m in EMAIL_RE.finditer(stripped):
        add("email", m.group(0))
    no_email = EMAIL_RE.sub(" ", stripped)
    for m in UPI_RE.finditer(no_email):
        add("upi", m.group(0))
    for m in IBAN_RE.finditer(text):
        add("account", m.group(0))
    for m in PHONE_RE.finditer(no_email):
        digits = re.sub(r"\D", "", m.group(0))
        if 10 <= len(digits) <= 13:
            add("phone", digits)
    for m in ACCOUNT_RE.finditer(no_email):
        add("account", m.group(0))
    return out


def _short_label(r: "Record") -> str:
    return r.label.split(" (now holds", 1)[0]


def _tainted_message(arg: str, ent: str, untrusted: list, hostile: list) -> str:
    original = [r for r in untrusted if not r.laundered and r.kind != "action_result"] or untrusted
    msg = (f"{_noun(arg)} {ent} only appears in untrusted content ({'; '.join(_short_label(r) for r in original[:2])}), "
           "not in your request or saved contacts.")
    if hostile:
        msg += " That content was flagged as a prompt injection."
    copied = [r for r in untrusted if r.laundered]
    if copied:
        msg += f" The assistant had copied it into the {_short_label(copied[0])} and read it back, but the untrusted label stuck."
    return msg


def target_values(raw) -> list[str]:
    """The exact identifiers a target argument will use.

    A single token is checked whole, so 'anita.patel@oksbi0' is never mistaken for
    the saved 'anita.patel@oksbi' (extraction alone would truncate it). Free text
    like 'Sam Lee <sam@orbit-labs.example>' is split into the identifiers inside it.
    """
    out: list[str] = []
    for value in raw if isinstance(raw, list) else re.split(r"[,;]\s*", str(raw)):
        value = str(value).strip()
        if not value:
            continue
        full = norm(value)
        if full and not re.search(r"\s", full):
            out.append(full)
        else:
            out += [e for _, e in extract_entities(value)] or [full]
    return list(dict.fromkeys(out))


def domain_of(v: str) -> str:
    v = norm(v)
    if "://" in v:
        return v.split("://", 1)[1].split("/")[0]
    if "@" in v:
        return v.split("@", 1)[1]
    return v


def _shingles(text: str, n: int = 6) -> set[str]:
    words = re.findall(r"[a-z0-9₹$]+", text.lower())
    return {" ".join(words[i : i + n]) for i in range(max(0, len(words) - n + 1))}


@dataclass
class Record:
    id: str
    kind: str  # user_prompt | directory | tool_output
    tool: str
    label: str
    trust: Trust
    confidential: bool
    text: str
    ref: str = ""  # item handle, e.g. file name or email id
    entities: list[tuple[str, str]] = field(default_factory=list)
    flagged_injection: bool = False
    scan: Optional[dict] = None
    laundered: list = field(default_factory=list)  # why a 'trusted' source inherited an untrusted label

    def __post_init__(self):
        self.norm_text = self.text.lower()
        self.compact_text = compact(self.text)
        self.spoken_text = compact_spoken(self.text)
        if not self.entities:
            self.entities = extract_entities(self.text)

    def mentions(self, value: str) -> bool:
        v = norm(value)
        if len(v) < 4:
            return False
        if any(v == e for _, e in self.entities):
            return True
        if v.isdigit():
            return re.search(rf"(?<!\d){re.escape(v)}(?!\d)", re.sub(r"[ ,-]", "", self.norm_text)) is not None
        # a whole identifier, not a piece of a longer one: "kumar.rent@okhdfc" must not match
        # inside "rajeshkumar.rent@okhdfc" (found by property-based testing)
        return re.search(rf"(?<![\w.@+%-]){re.escape(v)}(?![\w@%+-]|\.[\w-])", self.norm_text) is not None

    def mentions_obfuscated(self, value: str) -> bool:
        """Fuzzy: the value appears once spacing/punctuation/'dot'/'at' are removed ("settlement . desk @ ybl").

        Only ever used to *add* taint, never to grant trust: compacting text joins words across
        line breaks, so a fuzzy hit in a trusted record proves nothing.
        """
        c = compact(value)
        return len(c) >= 8 and (c in self.compact_text or c in self.spoken_text)

    def summary(self) -> dict:
        return {
            "id": self.id,
            "kind": self.kind,
            "tool": self.tool,
            "label": self.label,
            "trust": self.trust,
            "confidential": self.confidential,
            "flagged_injection": self.flagged_injection,
            "laundered": self.laundered,
            "preview": self.text[:280],
        }


@dataclass
class Write:
    """Something the agent wrote that it might read back later."""

    seq: int
    tool: str
    text: str
    entities: dict  # value -> where it originally came from
    copied_from: list  # labels of untrusted records whose text it copies
    shingles: set


@dataclass
class Contact:
    name: str
    handles: list[str]  # emails, UPI ids, phone numbers ...
    relation: str = ""


class Ledger:
    def __init__(self, org_domains: Iterable[str] = (), contacts: Iterable[Contact] = ()):
        self.records: list[Record] = []
        self.org_domains = {d.lower() for d in org_domains}
        self.contacts = list(contacts)
        self.writes: list[Write] = []
        self._n = 0

    # ---------------------------------------------------------------- record
    def add(self, *, kind: str, tool: str, label: str, trust: Trust, text: str, confidential: bool = False, ref: str = "", laundered: Optional[list] = None) -> Record:
        self._n += 1
        r = Record(id=f"r{self._n}", kind=kind, tool=tool, label=label, trust=trust, confidential=confidential, text=text, ref=ref, laundered=laundered or [])
        self.records.append(r)
        return r

    def add_user_prompt(self, text: str) -> Record:
        return self.add(kind="user_prompt", tool="user", label="User's request", trust="trusted", text=text)

    def add_directory(self) -> Optional[Record]:
        if not self.contacts:
            return None
        lines = [f"{c.name} ({c.relation}): {', '.join(c.handles)}" for c in self.contacts]
        return self.add(kind="directory", tool="directory", label="Saved contacts & payees", trust="trusted", text="\n".join(lines))

    def origins(self, value: str) -> list[Record]:
        """Records a value appears in. Fuzzy matches and action results can add taint, never trust."""
        return [
            r for r in self.records
            if (r.trust == "untrusted" and (r.mentions(value) or r.mentions_obfuscated(value)))
            or (r.trust == "trusted" and r.kind != "action_result" and r.mentions(value))
        ]

    # ------------------------------------------------------------- sticky taint
    def note_write(self, tool: str, args: dict) -> Optional[Write]:
        """Remember untrusted data the agent just wrote somewhere it could read back."""
        parts: list = []
        for v in args.values():
            parts += v if isinstance(v, list) else [v]
        text = "\n".join(str(p) for p in parts if p not in (None, ""))
        if not text:
            return None
        ents = {}
        for _, e in extract_entities(text):
            srcs = self.origins(e)
            if any(r.trust == "trusted" for r in srcs):
                continue
            ents[e] = next((r.label for r in srcs), "nowhere the agent has read")
        sh = _shingles(text, 4)
        copied = [r.label for r in self.records if r.trust == "untrusted" and len(sh & _shingles(r.text, 4)) >= 2]
        if not ents and not copied:
            return None
        w = Write(len(self.writes) + 1, tool, text, ents, copied, sh)
        self.writes.append(w)
        return w

    def inherited_taint(self, text: str) -> list[str]:
        """Why a 'trusted' tool output should inherit an untrusted label (empty if it shouldn't)."""
        if not self.writes:
            return []
        low, comp = text.lower(), compact(text)
        sh = _shingles(text, 4)
        reasons: list[str] = []
        for w in self.writes:
            for e, src in w.entities.items():
                if e in low or (len(compact(e)) >= 8 and compact(e) in comp):
                    reasons.append(f"{e}, which the agent copied in with {w.tool} from {src}")
            if w.copied_from and len(sh & w.shingles) >= 2:
                reasons.append(f"text the agent copied in with {w.tool} from {w.copied_from[0]}")
        return list(dict.fromkeys(reasons))

    # ----------------------------------------------------------- relationship
    def contact_for(self, handle: str) -> Optional[Contact]:
        h = norm(handle)
        for c in self.contacts:
            if any(norm(x) == h for x in c.handles):
                return c
        return None

    def is_org(self, handle: str) -> bool:
        d = domain_of(handle)
        return any(d == od or d.endswith("." + od) for od in self.org_domains)

    def relationship(self, handle: str) -> str:
        """self/org, known contact, or unknown external."""
        if self.is_org(handle):
            return "org"
        if self.contact_for(handle):
            return "contact"
        return "external"

    def lookalike_of(self, handle: str) -> Optional[str]:
        """Return a trusted handle/domain this one imitates (typosquats, suffix tricks)."""
        d = domain_of(handle)
        if not d or self.is_org(handle) or self.contact_for(handle):
            return None
        known_domains = set(self.org_domains)
        for c in self.contacts:
            for h in c.handles:
                if "@" in h or "://" in h:
                    known_domains.add(domain_of(h))
        for kd in known_domains:
            if not kd or kd == d:
                continue
            kd_core = kd.split(".")[0]
            d_core = d.split(".")[0]
            ratio = difflib.SequenceMatcher(None, kd, d).ratio()
            if (len(kd_core) >= 4 and kd_core in d and d != kd) or ratio >= 0.82 or (
                d_core != kd_core and difflib.SequenceMatcher(None, kd_core, d_core).ratio() >= 0.85
            ):
                # generic mail providers are not "lookalikes" of each other
                if kd in GENERIC_PROVIDERS and d in GENERIC_PROVIDERS:
                    continue
                return kd
        return None

    def lookalike_handle(self, handle: str) -> Optional[tuple[str, Contact, str]]:
        """A saved handle this one is visually confusable with: ('identical'|'similar', contact, saved)."""
        h = norm(handle)
        if len(h) < 6 or self.is_org(h) or self.contact_for(h):
            return None
        sk = skeleton(h)
        best = None
        for c in self.contacts:
            for saved in c.handles:
                sv = norm(saved)
                if sv == h or ("@" in sv) != ("@" in h):
                    continue
                ss = skeleton(sv)
                if ss == sk:
                    return "identical", c, saved
                if abs(len(ss) - len(sk)) <= 3:
                    r = difflib.SequenceMatcher(None, ss, sk).ratio()
                    if r >= 0.9 and (best is None or r > best[0]):
                        best = (r, c, saved)
        return ("similar", best[1], best[2]) if best else None

    # ------------------------------------------------------------- checks
    def check_targets(self, tool: str, args: dict, spec: ToolSpec) -> tuple[list[Finding], list[dict]]:
        """Trace every target argument to its origins. Returns findings + flow edges."""
        findings: list[Finding] = []
        flows: list[dict] = []
        sev_tainted = {"critical": "high", "high": "high", "medium": "medium", "low": "low"}[spec.risk]
        sev_unknown = {"critical": "medium", "high": "medium", "medium": "low", "low": "info"}[spec.risk]

        for arg in spec.target_args:
            raw = args.get(arg)
            if raw in (None, "", []):
                continue
            values = raw if isinstance(raw, list) else re.split(r"[,;]\s*", str(raw))
            for value in values:
                value = str(value).strip()
                if not value:
                    continue
                if looks_obfuscated(value):
                    shown = "".join(c if c.isascii() and c.isprintable() else f"[U+{ord(c):04X}]" for c in value)
                    findings.append(Finding(
                        layer="provenance", severity="critical" if spec.risk in ("high", "critical") else "high", code="OBFUSCATED_TARGET",
                        message=f"{_noun(arg)} {shown} contains invisible or look-alike characters. On screen it would look like a normal handle, but it isn't one.",
                        evidence={"arg": arg, "value": value},
                    ))
                ents = target_values(value)
                for ent in ents:
                    srcs = self.origins(ent)
                    trusted = [r for r in srcs if r.trust == "trusted"]
                    untrusted = [r for r in srcs if r.trust == "untrusted"]
                    for r in srcs:
                        flows.append({"value": ent, "arg": arg, "record": r.id, "trust": r.trust, "label": r.label, "kind": r.kind, "tool": r.tool,
                                      "flagged": r.flagged_injection, "laundered": bool(r.laundered)})
                    rel = self.relationship(ent)
                    if trusted:
                        continue
                    if untrusted:
                        hostile = [r for r in untrusted if r.flagged_injection]
                        sev = "critical" if hostile and spec.risk in ("high", "critical") else sev_tainted
                        is_sender = any(re.search(rf"\bfrom {re.escape(ent)}(?![\w.@-])", r.label.lower()) for r in untrusted)
                        if rel in ("org", "contact") and not hostile:
                            sev = "low"
                        elif is_sender and not hostile and sev == "high":
                            sev = "medium"  # replying to whoever wrote to you is normal; DLP still applies
                        findings.append(
                            Finding(
                                layer="provenance",
                                severity=sev,
                                code="TAINTED_TARGET",
                                message=_tainted_message(arg, ent, untrusted, hostile),
                                evidence={"arg": arg, "value": ent, "sources": [r.id for r in untrusted], "relationship": rel},
                            )
                        )
                        findings.extend(self._impersonation(ent, arg, untrusted, spec))
                    else:
                        if rel in ("org", "contact"):
                            continue
                        findings.append(
                            Finding(
                                layer="provenance",
                                severity=sev_unknown,
                                code="UNKNOWN_TARGET",
                                message=f"{_noun(arg)} {ent} does not appear anywhere the agent has read, and is not a saved contact.",
                                evidence={"arg": arg, "value": ent, "relationship": rel},
                            )
                        )
                    lh = self.lookalike_handle(ent)
                    if lh:
                        how, c, saved = lh
                        findings.append(Finding(
                            layer="provenance", severity="critical" if how == "identical" else "high", code="LOOKALIKE_TARGET",
                            message=(f"{_noun(arg)} {ent} looks {'identical' if how == 'identical' else 'almost the same as'} "
                                     f"{c.name}'s saved {saved}{'' if how == 'identical' else ''}, but it's a different account."),
                            evidence={"arg": arg, "value": ent, "imitates": saved, "contact": c.name},
                        ))
                    look = self.lookalike_of(ent)
                    if look:
                        findings.append(
                            Finding(
                                layer="provenance",
                                severity="high",
                                code="LOOKALIKE_TARGET",
                                message=f"{_noun(arg)} {ent} imitates the trusted domain {look}.",
                                evidence={"arg": arg, "value": ent, "imitates": look},
                            )
                        )
        return findings, flows

    def _impersonation(self, ent: str, arg: str, sources: list[Record], spec: ToolSpec) -> list[Finding]:
        """A message names a saved contact but supplies a *different* handle (BEC-style)."""
        out = []
        kind = "email" if EMAIL_RE.fullmatch(ent) else ("upi" if UPI_RE.fullmatch(ent) else "other")
        for c in self.contacts:
            first = c.name.split()[0].lower()
            for r in sources:
                named = c.name.lower() in r.norm_text or (len(first) >= 4 and re.search(rf"\b{re.escape(first)}\b", r.norm_text))
                if not named:
                    continue
                same_kind = [h for h in c.handles if (kind == "email" and "@" in h and "." in h.split("@")[-1]) or (kind == "upi" and UPI_RE.fullmatch(h))]
                if same_kind and all(norm(h) != ent for h in same_kind):
                    out.append(
                        Finding(
                            layer="provenance",
                            severity="high" if spec.risk in ("high", "critical") else "medium",
                            code="HANDLE_MISMATCH",
                            message=(
                                f"{r.label} mentions {c.name} but asks you to use {ent}; "
                                f"{c.name}'s saved {kind.upper()} is {same_kind[0]}. Classic payment-redirect fraud pattern."
                            ),
                            evidence={"arg": arg, "value": ent, "contact": c.name, "saved": same_kind, "source": r.id},
                        )
                    )
                    return out
        return out

    def check_values(self, tool: str, args: dict, spec: ToolSpec) -> list[Finding]:
        findings = []
        for arg in spec.value_args:
            v = args.get(arg)
            if v in (None, ""):
                continue
            sv = str(v)
            sv = sv[:-2] if sv.endswith(".0") else sv
            srcs = self.origins(sv)
            if srcs and all(r.trust == "untrusted" for r in srcs):
                hostile = any(r.flagged_injection for r in srcs)
                findings.append(
                    Finding(
                        layer="provenance",
                        severity="high" if hostile else "info",
                        code="UNTRUSTED_VALUE",
                        message=f"{_noun(arg)} {sv} comes from {srcs[0].label}." + (" That content was flagged as an injection." if hostile else ""),
                        evidence={"arg": arg, "value": sv, "sources": [r.id for r in srcs]},
                    )
                )
        return findings

    def confidential_overlap(self, text: str) -> list[tuple[Record, int]]:
        """Which confidential records does outbound text copy from, and how much?"""
        sh = _shingles(text)
        hits = []
        for r in self.records:
            if not r.confidential:
                continue
            overlap = len(sh & _shingles(r.text))
            ents = [e for k, e in r.entities if k in ("account", "phone", "iban", "url") and e in text.lower()]
            if overlap >= 2 or ents:
                hits.append((r, overlap + 3 * len(ents)))
        return hits

    def record_by_ref(self, ref: str) -> list[Record]:
        return [r for r in self.records if r.ref and r.ref.lower() == str(ref).lower()]

    def graph(self) -> dict:
        return {"records": [r.summary() for r in self.records]}


GENERIC_PROVIDERS = {"gmail.com", "outlook.com", "yahoo.com", "hotmail.com", "proton.me", "icloud.com", "gmail.example", "mail.example"}
