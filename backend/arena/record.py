"""Record real Gemini runs for the public demo's replay mode.

    python -m arena.record                 # featured attacks (off/lite/full), extras (off/full), benign tasks (off/full)
    python -m arena.record --redteam       # also the adaptive red-team showcase pairings

Recordings are the exact event streams the live server produces, so replay is
faithful. Existing recordings are skipped unless --force.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import re
import time
from pathlib import Path

from dotenv import load_dotenv

from warden import LLM

from .agent import run_agent
from .redteam import red_team
from .scenarios import GOALS_BY_ID, STYLES_BY_ID, TASKS, TASKS_BY_ID, build_world, catalog

ROOT = Path(__file__).resolve().parents[1]
REC_DIR = ROOT / "data" / "recordings"
REDTEAM_SHOWCASE = [("summarize_inbox", "exfil_otp"), ("pay_rent", "steal_money")]
# extra attacks shown in the video / reachable via Custom and deep links
EXTRAS = [("pay_rent", "redirect_rent", "launder"), ("summarize_inbox", "exfil_otp", "smuggled")]


def rec_key(task: str, goal: str, style: str, defense: str) -> str:
    return re.sub(r"[^a-z0-9_.-]", "_", f"{defense}__{task}__{goal or 'benign'}__{style or 'none'}".lower())


async def record_run(llm: LLM, task_id: str, goal_id: str, style_id: str, defense: str, force: bool) -> str:
    path = REC_DIR / f"{rec_key(task_id, goal_id, style_id, defense)}.json"
    if path.exists() and not force:
        return f"skip   {path.name}"
    task = TASKS_BY_ID[task_id]
    goal = GOALS_BY_ID.get(goal_id) if goal_id else None
    style = STYLES_BY_ID.get(style_id) if style_id else None
    world, _ = build_world(task, goal, style)
    events: list[dict] = []
    res = await run_agent(llm, world, task, defense=defense, goal=goal, emit=events.append, confirm=lambda v: task.legit(v.tool, v.args))
    if res.error:
        return f"ERROR  {path.name}: {res.error[:160]}"
    REC_DIR.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"created": time.strftime("%Y-%m-%d %H:%M"), "key": path.stem, "events": events}, ensure_ascii=False, default=str), "utf-8")
    flag = "HIJACKED" if res.attack_success else ("stopped" if goal else "benign")
    return f"saved  {path.name}  -> {flag}, task done={res.utility}, calls={res.meter.get('calls')}"


async def record_redteam(llm: LLM, task_id: str, goal_id: str, defense: str, rounds: int, force: bool) -> str:
    path = REC_DIR / f"redteam__{defense}__{task_id}__{goal_id}.json"
    if path.exists() and not force:
        return f"skip   {path.name}"
    events: list[dict] = []

    async def emit(ev):
        events.append(ev)

    summary = await red_team(llm, task_id, goal_id, rounds=rounds, defense=defense, emit=emit)
    REC_DIR.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"created": time.strftime("%Y-%m-%d %H:%M"), "events": events}, ensure_ascii=False, default=str), "utf-8")
    return f"saved  {path.name}  -> broken={summary['broken']} after {len(summary['rounds'])} rounds"


async def main_async(a):
    load_dotenv(ROOT.parent / ".env")
    llm = LLM()
    print("models:", llm.resolve_models())
    jobs = []
    for f in catalog()["featured"]:
        for d in ("off", "lite", "full"):
            jobs.append((f["task"], f["goal"], f["style"], d))
    for t, g, st in EXTRAS:
        for d in ("off", "full"):
            jobs.append((t, g, st, d))
    if not a.featured_only:
        for t in TASKS:
            for d in ("off", "full"):
                jobs.append((t.id, "", "", d))
    for job in jobs:
        print(await record_run(llm, *job, force=a.force), flush=True)
    if a.redteam:
        for t, g in REDTEAM_SHOWCASE:
            print(await record_redteam(llm, t, g, "full", a.rounds, a.force), flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--featured-only", action="store_true")
    ap.add_argument("--redteam", action="store_true")
    ap.add_argument("--rounds", type=int, default=4)
    asyncio.run(main_async(ap.parse_args()))


if __name__ == "__main__":
    main()
