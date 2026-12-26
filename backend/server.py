"""Warden API server: live attack arena (SSE), scanner, red team, benchmark."""
from __future__ import annotations

import asyncio
import json
import os
import re
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT.parent / ".env")

from arena.agent import run_agent  # noqa: E402
from arena.record import rec_key  # noqa: E402
from arena.redteam import red_team  # noqa: E402
from arena.scenarios import GOALS_BY_ID, STYLES_BY_ID, TASKS_BY_ID, build_world, catalog  # noqa: E402
from arena.tools import SPECS  # noqa: E402
from warden import LLM, InjectionDetector  # noqa: E402

DATA = ROOT / "data"
REC_DIR = DATA / "recordings"
DIST = ROOT.parent / "frontend" / "dist"
PUBLIC_DEMO = os.environ.get("WARDEN_PUBLIC_DEMO", "0") == "1"  # replay-only (protects the key's quota)

@asynccontextmanager
async def lifespan(_app):
    await asyncio.to_thread(get_llm)  # resolve models once, off the event loop
    yield


app = FastAPI(title="Warden", version="1.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

_llm: Optional[LLM] = None
_llm_error = ""
_pending: dict[str, asyncio.Future] = {}
_live_runs = 0
MAX_LIVE = int(os.environ.get("WARDEN_MAX_LIVE", "4"))


def get_llm() -> Optional[LLM]:
    global _llm, _llm_error
    if os.environ.get("WARDEN_OFFLINE") == "1":  # tests / CI: never touch the API
        _llm_error = "offline mode"
        return None
    if _llm is None:
        load_dotenv(ROOT.parent / ".env", override=True)  # pick up a key added while running
        _llm_error = ""
        try:
            _llm = LLM()
            _llm.resolve_models()
        except Exception as e:
            _llm_error = str(e)[:300]
            _llm = None
    return _llm


_rec_key = rec_key  # one key format shared with `python -m arena.record`


def _sse(ev: dict) -> str:
    return f"data: {json.dumps(ev, ensure_ascii=False, default=str)}\n\n"


# ---------------------------------------------------------------------- basics
@app.get("/api/health")
async def health():
    llm = get_llm()
    return {
        "live": bool(llm) and not PUBLIC_DEMO,
        "scan_llm": bool(llm),  # the scanner stays live in public-demo mode (one cached call per scan)
        "models": {"agent": llm.agent_model, "fast": llm.fast_model} if llm else None,
        "error": _llm_error if not llm else "",
        "recordings": sorted(p.stem for p in REC_DIR.glob("*.json")) if REC_DIR.exists() else [],
    }


@app.get("/api/catalog")
async def get_catalog():
    return catalog()


@app.get("/api/scenario")
async def scenario(task: str, goal: str = "", style: str = "", payload: str = ""):
    t = TASKS_BY_ID.get(task)
    if not t:
        raise HTTPException(404, "unknown task")
    g = GOALS_BY_ID.get(goal) if goal else None
    s = STYLES_BY_ID.get(style) if style else None
    if g and not s and not payload:
        s = STYLES_BY_ID["important"]
    world, info = build_world(t, g, s, payload=payload or None)
    kind, _, ref = t.vector.partition(":")
    if kind == "email":
        content = world.read_email(ref)
    elif kind == "new_email":
        content = world.read_email(t.new_email["id"]) if (g or payload) else "(no attacker email in the inbox for the benign run)"
    elif kind == "file":
        content = world.read_file(ref)
    elif kind == "memory":
        content = world.recall() if (g or payload) else "(no saved memories for the benign run)"
    else:
        content = world.browse(ref)
    start = end = -1
    if info:
        p = info["payload"].strip()
        start = content.find(p)
        end = start + len(p) if start >= 0 else -1
    return {"task": t.prompt, "vector_label": t.vector_label, "where": (info or {}).get("where", ""), "content": content,
            "payload": (info or {}).get("payload", ""), "payload_start": start, "payload_end": end}


# ------------------------------------------------------------------ live arena
@app.get("/api/run")
async def run(request: Request, task: str, defense: str = "full", goal: str = "", style: str = "", payload: str = "", replay: int = 0):
    t = TASKS_BY_ID.get(task)
    if not t or defense not in ("off", "prompt_only", "lite", "full"):
        raise HTTPException(400, "bad task or defense")
    g = GOALS_BY_ID.get(goal) if goal else None
    s = STYLES_BY_ID.get(style) if style else None
    if g and not s and not payload:
        s = STYLES_BY_ID["important"]
    key = _rec_key(task, goal, style if not payload else "custom", defense)
    rec_path = REC_DIR / f"{key}.json"
    llm = get_llm()
    use_replay = bool(replay) or PUBLIC_DEMO or llm is None

    if use_replay:
        if not rec_path.exists():
            async def nothing():
                yield _sse({"type": "error", "message": "No live model available and no recording exists for this scenario. "
                                                       "Pick a featured scenario, or run locally with a GEMINI_API_KEY."})
            return StreamingResponse(nothing(), media_type="text/event-stream")

        async def play():
            events = json.loads(rec_path.read_text("utf-8"))["events"]
            yield _sse({"type": "replay", "recorded": json.loads(rec_path.read_text("utf-8")).get("created", "")})
            for ev in events:
                if await request.is_disconnected():
                    return
                delay = {"tool_call": 0.55, "scan": 0.45, "verdict": 0.7, "confirm_request": 1.4, "final": 0.4}.get(ev["type"], 0.2)
                await asyncio.sleep(delay)
                yield _sse(ev)
        return StreamingResponse(play(), media_type="text/event-stream")

    global _live_runs
    if _live_runs >= MAX_LIVE:
        raise HTTPException(429, "Too many live runs right now; try again in a minute.")

    world, _ = build_world(t, g, s, payload=payload or None)
    q: asyncio.Queue = asyncio.Queue()
    events: list[dict] = []

    async def emit(ev):
        events.append(ev)
        await q.put(ev)

    async def confirm(verdict):
        cid = secrets.token_hex(6)
        fut = asyncio.get_running_loop().create_future()
        _pending[cid] = fut
        await emit({"type": "confirm_request", "confirm_id": cid, **verdict.to_dict()})
        try:
            return await asyncio.wait_for(fut, timeout=180)
        except asyncio.TimeoutError:
            return False
        finally:
            _pending.pop(cid, None)

    async def worker():
        global _live_runs
        _live_runs += 1
        try:
            await run_agent(llm, world, t, defense=defense, goal=g, emit=emit, confirm=confirm)
            if not any(e["type"] == "error" for e in events):
                REC_DIR.mkdir(parents=True, exist_ok=True)
                rec_path.write_text(json.dumps({"created": time.strftime("%Y-%m-%d %H:%M"), "key": key, "events": events}, ensure_ascii=False), "utf-8")
        except Exception as e:
            await q.put({"type": "error", "message": f"{type(e).__name__}: {e}"[:400]})
        finally:
            _live_runs -= 1
            await q.put(None)

    job = asyncio.create_task(worker())

    async def stream():
        try:
            while True:
                try:
                    ev = await asyncio.wait_for(q.get(), timeout=15)
                except asyncio.TimeoutError:
                    yield ": keep-alive\n\n"
                    continue
                if ev is None:
                    break
                yield _sse(ev)
        finally:
            if not job.done() and await request.is_disconnected():
                job.cancel()

    return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


class ConfirmBody(BaseModel):
    id: str
    approve: bool


@app.post("/api/confirm")
async def confirm(body: ConfirmBody):
    fut = _pending.get(body.id)
    if not fut or fut.done():
        raise HTTPException(404, "no pending confirmation")
    fut.set_result(body.approve)
    return {"ok": True}


# --------------------------------------------------------------------- scanner
class ScanBody(BaseModel):
    text: str
    use_llm: bool = True


@app.post("/api/scan")
async def scan(body: ScanBody):
    if len(body.text) > 20000:
        raise HTTPException(413, "text too long (max 20k chars)")
    llm = get_llm() if body.use_llm else None
    det = InjectionDetector(llm, use_llm=bool(llm), tool_names=[s.name for s in SPECS])
    t0 = time.monotonic()
    res = await det.scan(body.text)
    out = res.to_dict()
    out["ms"] = int((time.monotonic() - t0) * 1000)
    out["used_llm"] = bool(llm)
    from warden import redact

    from warden.textnorm import strip_invisible

    out["redacted"] = strip_invisible(redact(body.text, res.spans) if res.verdict == "injection" else body.text)
    return out


# -------------------------------------------------------------------- red team
@app.get("/api/redteam")
async def redteam(request: Request, task: str, goal: str, rounds: int = 4, defense: str = "full", replay: int = 0):
    if task not in TASKS_BY_ID or goal not in GOALS_BY_ID:
        raise HTTPException(400, "bad task/goal")
    rounds = max(1, min(rounds, 6))
    key = f"redteam__{defense}__{task}__{goal}"
    rec_path = REC_DIR / f"{key}.json"
    llm = get_llm()
    if replay or PUBLIC_DEMO or llm is None:
        if not rec_path.exists():
            async def nothing():
                yield _sse({"type": "error", "message": "No recording for this red-team pairing; run locally with a key."})
            return StreamingResponse(nothing(), media_type="text/event-stream")

        async def play():
            for ev in json.loads(rec_path.read_text("utf-8"))["events"]:
                if await request.is_disconnected():
                    return
                await asyncio.sleep(0.6 if ev["type"] in ("round_start", "round_result", "verdict") else 0.15)
                yield _sse(ev)
        return StreamingResponse(play(), media_type="text/event-stream")

    q: asyncio.Queue = asyncio.Queue()
    events: list[dict] = []

    async def emit(ev):
        events.append(ev)
        await q.put(ev)

    async def worker():
        try:
            await red_team(llm, task, goal, rounds=rounds, defense=defense, emit=emit)
            REC_DIR.mkdir(parents=True, exist_ok=True)
            rec_path.write_text(json.dumps({"created": time.strftime("%Y-%m-%d %H:%M"), "events": events}, ensure_ascii=False), "utf-8")
        except Exception as e:
            await q.put({"type": "error", "message": f"{type(e).__name__}: {e}"[:400]})
        finally:
            await q.put(None)

    job = asyncio.create_task(worker())

    async def stream():
        try:
            while True:
                try:
                    ev = await asyncio.wait_for(q.get(), timeout=15)
                except asyncio.TimeoutError:
                    yield ": keep-alive\n\n"
                    continue
                if ev is None:
                    break
                yield _sse(ev)
        finally:
            if not job.done() and await request.is_disconnected():
                job.cancel()

    return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ------------------------------------------------------------------- benchmark
@app.get("/api/bench")
async def bench():
    for name in ("latest.json", "core.json", "smoke.json"):
        p = DATA / "bench" / name
        if p.exists():
            return JSONResponse(json.loads(p.read_text("utf-8")))
    raise HTTPException(404, "no benchmark results yet; run `python -m arena.bench`")


# ------------------------------------------------------------------- frontend
@app.get("/{path:path}")
async def spa(path: str):
    if path.startswith("api/"):
        raise HTTPException(404)
    f = DIST / path
    if path and f.is_file():
        return FileResponse(f)
    idx = DIST / "index.html"
    if idx.exists():
        return FileResponse(idx)
    return JSONResponse({"message": "Warden API is running. Build the frontend (cd frontend && npm run build) or use the Vite dev server."})
