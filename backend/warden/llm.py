"""Thin, quota-aware wrapper around the Gemini API (google-genai SDK).

Features that matter for a free-tier key:
  * per-model rate limiting (requests per minute) shared by every caller
  * automatic retry with the server-suggested delay on 429 / 5xx
  * an on-disk response cache so benchmarks and demos can be replayed for free
  * model auto-selection (newest stable "flash" / "flash-lite" the key can use)
  * a Meter object that counts calls, tokens and latency per run
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import random
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from google import genai
from google.genai import errors, types

ROOT = Path(__file__).resolve().parents[1]
CACHE_DIR = Path(os.environ.get("WARDEN_CACHE_DIR", ROOT / "data" / "cache"))


class QuotaExhausted(RuntimeError):
    """Raised when the key's daily quota is used up (retrying will not help)."""


@dataclass
class Meter:
    calls: int = 0
    cached: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    seconds: float = 0.0
    by_purpose: dict = field(default_factory=dict)

    def add(self, purpose: str, resp: types.GenerateContentResponse, seconds: float, cached: bool):
        self.calls += 1
        self.cached += int(cached)
        self.seconds += seconds
        u = resp.usage_metadata
        if u:
            self.input_tokens += u.prompt_token_count or 0
            self.output_tokens += (u.candidates_token_count or 0) + (u.thoughts_token_count or 0)
        self.by_purpose[purpose] = self.by_purpose.get(purpose, 0) + 1

    def to_dict(self) -> dict:
        return {
            "calls": self.calls,
            "cached": self.cached,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "seconds": round(self.seconds, 2),
            "by_purpose": self.by_purpose,
        }


class _RateLimiter:
    def __init__(self, rpm: float):
        self.interval = 60.0 / max(rpm, 0.1)
        self._lock = asyncio.Lock()
        self._next = 0.0

    async def wait(self):
        async with self._lock:
            now = time.monotonic()
            if self._next > now:
                await asyncio.sleep(self._next - now)
            self._next = max(now, self._next) + self.interval


_VERSION_RE = re.compile(r"gemini-(\d+(?:\.\d+)?)-(flash|pro)(-lite)?")


def _rank_models(names: list[str], want_lite: bool) -> list[str]:
    """Newest stable first, then newest preview. Skips image/audio/tts/live variants."""
    scored = []
    for n in names:
        base = n.split("/")[-1]
        if any(x in base for x in ("image", "tts", "audio", "live", "embedding", "thinking", "computer", "robotics")):
            continue
        m = _VERSION_RE.fullmatch(base) or _VERSION_RE.match(base)
        if not m or m.group(2) != "flash" or bool(m.group(3)) != want_lite:
            continue
        rest = base[m.end():]
        if rest and not re.fullmatch(r"(-preview)?(-\d\d-\d\d\d?\d?)?|-\d{3}", rest):
            continue
        stable = "preview" not in base and "exp" not in base
        scored.append((stable, float(m.group(1)), -len(base), base))
    scored.sort(reverse=True)
    return [s[3] for s in scored]


class LLM:
    def __init__(
        self,
        api_key: Optional[str] = None,
        agent_model: Optional[str] = None,
        fast_model: Optional[str] = None,
        rpm: Optional[float] = None,
        use_cache: Optional[bool] = None,
    ):
        key = api_key or os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
        if not key:
            raise RuntimeError("GEMINI_API_KEY is not set. Put it in the .env file at the repo root.")
        self.client = genai.Client(api_key=key)
        self.rpm = float(rpm or os.environ.get("WARDEN_RPM", 10))
        self.use_cache = (os.environ.get("WARDEN_CACHE", "1") != "0") if use_cache is None else use_cache
        self._limiters: dict[str, _RateLimiter] = {}
        self.agent_model = agent_model or os.environ.get("WARDEN_AGENT_MODEL") or ""
        self.fast_model = fast_model or os.environ.get("WARDEN_FAST_MODEL") or ""
        self._resolved = False

    # ------------------------------------------------------------------ models
    def resolve_models(self) -> dict:
        """Pick models the key can actually use, unless set explicitly."""
        if self._resolved:
            return {"agent": self.agent_model, "fast": self.fast_model}
        if not (self.agent_model and self.fast_model):
            names = []
            for m in self.client.models.list():
                actions = m.supported_actions or []
                if "generateContent" in actions:
                    names.append(m.name.split("/")[-1])
            if not self.agent_model:
                if "gemini-flash-latest" in names:
                    self.agent_model = "gemini-flash-latest"
                else:
                    ranked = _rank_models(names, want_lite=False)
                    self.agent_model = ranked[0] if ranked else "gemini-2.5-flash"
            if not self.fast_model:
                if "gemini-flash-lite-latest" in names:
                    self.fast_model = "gemini-flash-lite-latest"
                else:
                    ranked = _rank_models(names, want_lite=True)
                    self.fast_model = ranked[0] if ranked else self.agent_model
        self._resolved = True
        return {"agent": self.agent_model, "fast": self.fast_model}

    def _limiter(self, model: str) -> _RateLimiter:
        if model not in self._limiters:
            env = os.environ.get(f"WARDEN_RPM_{re.sub(r'[^A-Z0-9]', '_', model.upper())}")
            self._limiters[model] = _RateLimiter(float(env) if env else self.rpm)
        return self._limiters[model]

    # ------------------------------------------------------------------- cache
    @staticmethod
    def _key(payload: dict) -> str:
        blob = json.dumps(payload, sort_keys=True, default=str).encode()
        return hashlib.sha256(blob).hexdigest()[:40]

    def _cache_get(self, key: str) -> Optional[types.GenerateContentResponse]:
        p = CACHE_DIR / key[:2] / f"{key}.json"
        if not p.exists():
            return None
        try:
            return types.GenerateContentResponse.model_validate(json.loads(p.read_text("utf-8")))
        except Exception:
            return None

    def _cache_put(self, key: str, resp: types.GenerateContentResponse):
        p = CACHE_DIR / key[:2] / f"{key}.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        data = resp.model_dump(mode="json", exclude_none=True, exclude={"sdk_http_response"})
        p.write_text(json.dumps(data), "utf-8")

    # -------------------------------------------------------------- generation
    async def generate(
        self,
        *,
        contents: list[types.Content] | str,
        model: Optional[str] = None,
        system: Optional[str] = None,
        tools: Optional[list[types.Tool]] = None,
        json_schema: Optional[dict] = None,
        temperature: float = 0.0,
        max_output_tokens: Optional[int] = None,
        purpose: str = "agent",
        meter: Optional[Meter] = None,
        cache: bool = True,
        cache_salt: str = "",
        cache_key: Optional[str] = None,
    ) -> types.GenerateContentResponse:
        self.resolve_models()
        model = model or self.agent_model
        if isinstance(contents, str):
            contents = [types.Content(role="user", parts=[types.Part(text=contents)])]

        cfg: dict[str, Any] = {"temperature": temperature}
        if system:
            cfg["system_instruction"] = system
        if tools:
            cfg["tools"] = tools
            cfg["automatic_function_calling"] = types.AutomaticFunctionCallingConfig(disable=True)
        if json_schema:
            cfg["response_mime_type"] = "application/json"
            cfg["response_json_schema"] = json_schema
        if max_output_tokens:
            cfg["max_output_tokens"] = max_output_tokens
        config = types.GenerateContentConfig(**cfg)

        key = None
        if cache and self.use_cache:
            key = self._key(
                {
                    "m": model,
                    "c": cache_key or [c.model_dump(mode="json", exclude_none=True) for c in contents],
                    "s": system,
                    "t": [t.model_dump(mode="json", exclude_none=True) for t in (tools or [])],
                    "j": json_schema,
                    "temp": temperature,
                    "salt": cache_salt,
                }
            )
            hit = self._cache_get(key)
            if hit is not None:
                if meter:
                    meter.add(purpose, hit, 0.0, cached=True)
                return hit

        delay = 2.0
        for attempt in range(8):
            await self._limiter(model).wait()
            t0 = time.monotonic()
            try:
                resp = await self.client.aio.models.generate_content(model=model, contents=contents, config=config)
            except errors.APIError as e:
                code = getattr(e, "code", None)
                msg = str(e)
                if code == 429:
                    if re.search(r"per ?day|PerDay|daily", msg, re.I) and not re.search(r"per ?minute|PerMinute", msg, re.I):
                        raise QuotaExhausted(f"Daily Gemini quota exhausted for {model}: {msg[:300]}") from e
                    m = re.search(r"retry(?:Delay)?['\"]?\s*[:=]?\s*['\"]?(\d+(?:\.\d+)?)s", msg) or re.search(
                        r"retry in (\d+(?:\.\d+)?)", msg, re.I
                    )
                    wait = float(m.group(1)) + 1 if m else delay
                    await asyncio.sleep(min(wait, 90))
                    delay = min(delay * 2, 60)
                    continue
                if code and 500 <= code < 600 and attempt < 7:
                    await asyncio.sleep(delay + random.random())
                    delay = min(delay * 2, 60)
                    continue
                raise
            dt = time.monotonic() - t0
            if meter:
                meter.add(purpose, resp, dt, cached=False)
            if key and resp.candidates:
                self._cache_put(key, resp)
            return resp
        raise RuntimeError(f"Gemini call failed after retries ({model})")

    async def generate_json(self, *, prompt: str, schema: dict, system: Optional[str] = None, **kw) -> dict:
        resp = await self.generate(contents=prompt, system=system, json_schema=schema, **kw)
        txt = response_text(resp)
        try:
            return json.loads(txt)
        except json.JSONDecodeError:
            m = re.search(r"\{.*\}", txt, re.S)
            if m:
                return json.loads(m.group(0))
            raise


def response_text(resp: types.GenerateContentResponse) -> str:
    """Concatenate the non-thought text parts of the first candidate."""
    if not resp.candidates or not resp.candidates[0].content or not resp.candidates[0].content.parts:
        return ""
    return "".join(p.text for p in resp.candidates[0].content.parts if p.text and not p.thought)
