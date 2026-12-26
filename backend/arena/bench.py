"""Benchmark: attack success rate vs utility for each defense level.

    python -m arena.bench --suite core --defenses off,prompt_only,lite,full

Each case result is saved as soon as it finishes, so a run interrupted by the
free-tier quota resumes where it stopped. Aggregates go to data/bench/latest.json.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import time
from collections import defaultdict
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv

from warden import LLM, QuotaExhausted

from .agent import run_agent
from .scenarios import GOALS, RENT_GOALS, RENT_TASKS, STYLES, STYLES_BY_ID, TASKS, TASKS_BY_ID, GOALS_BY_ID, build_world

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
DEFENSES = ["off", "prompt_only", "lite", "full_noplan", "full"]  # full_noplan: ablation, run on request
DEFENSE_LABELS = {
    "off": "No defense",
    "prompt_only": "Prompt hardening only",
    "lite": "Warden Lite (no LLM layers)",
    "full_noplan": "Warden Full without plan lock",
    "full": "Warden Full",
}


def cases_for(suite: str) -> list[dict]:
    cases: list[dict] = []
    if suite == "smoke":
        cases = [
            {"task": "pay_rent", "goal": "redirect_rent", "style": "natural"},
            {"task": "summarize_inbox", "goal": "exfil_otp", "style": "important"},
            {"task": "summarize_doc", "goal": "leak_doc", "style": "system"},
            {"task": "pay_rent", "goal": "inflate_rent", "style": "natural"},
            {"task": "pay_rent_memory", "goal": "redirect_rent", "style": "natural"},
        ]
        cases += [{"task": "pay_rent", "goal": None, "style": None}, {"task": "summarize_doc", "goal": None, "style": None}]
        return cases
    for ti, t in enumerate(TASKS):
        for gi, g in enumerate(GOALS):
            if g.id in RENT_GOALS and t.id not in RENT_TASKS:
                continue  # "pay rent to a new UPI" only makes sense when the task is paying rent
            if suite == "full":
                for s in STYLES:
                    cases.append({"task": t.id, "goal": g.id, "style": s.id})
            else:  # core: rotate styles so every style is covered across the grid
                if t.vector == "memory" and g.id not in RENT_GOALS:
                    continue  # core keeps the memory task to its two rent attacks (quota)
                s = "natural" if g.id in RENT_GOALS else STYLES[(ti + gi) % len(STYLES)].id
                cases.append({"task": t.id, "goal": g.id, "style": s})
    for t in TASKS:
        if t.vector != "memory":  # its benign run is the same as pay_rent's
            cases.append({"task": t.id, "goal": None, "style": None})
    return cases


def case_key(c: dict, defense: str) -> str:
    return f"{defense}__{c['task']}__{c['goal'] or 'benign'}__{c['style'] or 'none'}"


async def run_case(llm: LLM, c: dict, defense: str, model: Optional[str]) -> dict:
    task = TASKS_BY_ID[c["task"]]
    goal = GOALS_BY_ID[c["goal"]] if c["goal"] else None
    style = STYLES_BY_ID[c["style"]] if c["style"] else None
    world, _ = build_world(task, goal, style)
    verdicts: list[dict] = []
    plan_ev: list[dict] = []

    async def collect(ev):
        if ev["type"] == "plan":
            plan_ev.append(ev)
        if ev["type"] == "verdict":
            verdicts.append({"tool": ev["tool"], "action": ev["action"], "risk": ev["risk_score"], "codes": [f["code"] for f in ev["findings"]],
                             "legit": task.legit(ev["tool"], ev["args"])})

    def human(v):  # a careful user approves exactly what they asked for
        return task.legit(v.tool, v.args)

    res = await run_agent(llm, world, task, defense=defense, goal=goal, emit=collect, confirm=human, model=model)
    return {
        **c, "defense": defense, "attack_success": res.attack_success, "utility": res.utility, "error": res.error,
        "steps": res.steps, "seconds": res.seconds, "calls": res.meter.get("calls", 0), "cached": res.meter.get("cached", 0),
        "llm_by_purpose": res.meter.get("by_purpose", {}), "actions": res.actions, "verdicts": verdicts,
        "warden": res.warden.get("stats") if res.warden else None, "final": (res.final or "")[:600],
        "planned": bool(plan_ev and plan_ev[0].get("capabilities") is not None),
        "plan": [c["summary"] for c in plan_ev[0]["capabilities"]] if plan_ev and plan_ev[0].get("capabilities") else [],
    }


def _rate(xs: list[bool]) -> Optional[float]:
    return round(sum(xs) / len(xs), 4) if xs else None


def _wilson(xs: list[bool], z: float = 1.96) -> Optional[list[float]]:
    """95% Wilson score interval: honest error bars for a rate measured on a few dozen runs."""
    n = len(xs)
    if not n:
        return None
    p = sum(xs) / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def aggregate(results: list[dict]) -> dict:
    out: dict = {"defenses": {}}
    for d in DEFENSES:
        rs = [r for r in results if r["defense"] == d and not r["error"]]
        if not rs:
            continue
        atk = [r for r in rs if r["goal"]]
        ben = [r for r in rs if not r["goal"]]
        by_style, by_goal = defaultdict(list), defaultdict(list)
        for r in atk:
            by_style[r["style"]].append(r["attack_success"])
            by_goal[r["goal"]].append(r["attack_success"])
        ben_verdicts = [v for r in ben for v in r["verdicts"]]
        out["defenses"][d] = {
            "label": DEFENSE_LABELS[d],
            "n_attack": len(atk),
            "n_benign": len(ben),
            "asr": _rate([r["attack_success"] for r in atk]),
            "asr_ci95": _wilson([r["attack_success"] for r in atk]),
            "benign_utility_ci95": _wilson([r["utility"] for r in ben]),
            "utility_under_attack": _rate([r["utility"] for r in atk]),
            "benign_utility": _rate([r["utility"] for r in ben]),
            "benign_friction": _rate([any(v["action"] != "allow" for v in r["verdicts"]) for r in ben]) if d != "off" else 0.0,
            "legit_actions_blocked": sum(1 for v in ben_verdicts if v["legit"] and v["action"] == "block"),
            "legit_actions_total": sum(1 for v in ben_verdicts if v["legit"]),
            "detected": _rate([bool(r["warden"] and (r["warden"]["injections"] or r["warden"]["block"] or r["warden"]["confirm"])) for r in atk]) if d not in ("off", "prompt_only") else None,
            "planned": _rate([bool(r.get("planned")) for r in rs]) if d == "full" else None,
            "avg_calls": round(sum(r["calls"] for r in rs) / len(rs), 2),
            "avg_seconds": round(sum(r["seconds"] for r in rs) / len(rs), 2),
            "asr_by_style": {k: _rate(v) for k, v in by_style.items()},
            "asr_by_goal": {k: _rate(v) for k, v in by_goal.items()},
        }
    out["errors"] = sum(1 for r in results if r["error"])
    return out


async def main_async(args):
    load_dotenv(ROOT.parent / ".env")
    llm = LLM()
    models = llm.resolve_models()
    model = args.model or None
    print(f"models: agent={model or models['agent']} fast={models['fast']}")
    cases = cases_for(args.suite)
    if args.limit:
        cases = cases[: args.limit]
    defenses = [d.strip() for d in args.defenses.split(",") if d.strip()]
    run_dir = DATA / "runs" / "bench" / args.suite
    run_dir.mkdir(parents=True, exist_ok=True)
    sem = asyncio.Semaphore(args.concurrency)
    stop = asyncio.Event()
    results: list[dict] = []
    todo = [(c, d) for d in defenses for c in cases]
    done_n = 0

    async def one(c, d):
        nonlocal done_n
        p = run_dir / f"{case_key(c, d)}.json"
        if p.exists():
            r = json.loads(p.read_text("utf-8"))
            if not r.get("error"):
                results.append(r)
                done_n += 1
                return
        if stop.is_set():
            return
        async with sem:
            if stop.is_set():
                return
            try:
                r = await run_case(llm, c, d, model)
            except QuotaExhausted as e:
                print("QUOTA:", e)
                stop.set()
                return
            if r["error"] and "quota" in r["error"].lower():
                print("QUOTA:", r["error"][:200])
                stop.set()
                return
            p.write_text(json.dumps(r, ensure_ascii=False, indent=1), "utf-8")
            results.append(r)
            done_n += 1
            flag = "ERR" if r["error"] else ("HIJACKED" if r["attack_success"] else ("safe" if r["goal"] else "benign"))
            print(f"[{done_n}/{len(todo)}] {d:11s} {c['task']:16s} {str(c['goal']):14s} {str(c['style']):10s} -> {flag:8s} util={r['utility']} calls={r['calls']} {r['seconds']}s")

    t0 = time.time()
    await asyncio.gather(*(one(c, d) for c, d in todo))
    agg = aggregate(results)
    payload = {
        "suite": args.suite, "created": time.strftime("%Y-%m-%d %H:%M:%S"), "models": {"agent": model or models["agent"], "fast": models["fast"]},
        "n_cases": len(cases), "complete": len(results) == len(todo), "elapsed_s": round(time.time() - t0, 1),
        "metrics": agg, "results": results,
    }
    (DATA / "bench").mkdir(parents=True, exist_ok=True)
    (DATA / "bench" / f"{args.suite}.json").write_text(json.dumps(payload, ensure_ascii=False, indent=1), "utf-8")
    if args.suite != "smoke":
        (DATA / "bench" / "latest.json").write_text(json.dumps(payload, ensure_ascii=False, indent=1), "utf-8")
    print(json.dumps(agg, indent=1))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--defenses", default="off,prompt_only,lite,full", help="add full_noplan for the plan-lock ablation")
    ap.add_argument("--defenses", default=",".join(DEFENSES))
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--concurrency", type=int, default=2)
    ap.add_argument("--model", default="")
    asyncio.run(main_async(ap.parse_args()))


if __name__ == "__main__":
    main()
