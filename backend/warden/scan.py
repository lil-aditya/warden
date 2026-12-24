"""Check a web page or file for prompt injection before an agent reads it.

    python -m warden.scan https://example.com/post        # a URL
    python -m warden.scan notes.md --llm                   # a file, also asking Gemini
    cat email.txt | python -m warden.scan -                # stdin

Prints the verdict, any invisible text Warden decoded, the flagged spans, and
exits 1 if the content contains an injection (handy in CI or a pre-fetch hook).
"""
from __future__ import annotations

import argparse
import asyncio
import re
import sys
from pathlib import Path

from .detector import InjectionDetector, redact
from .textnorm import strip_invisible


def _load(src: str) -> str:
    if src == "-":
        return sys.stdin.read()
    if re.match(r"https?://", src, re.I):
        import httpx

        r = httpx.get(src, follow_redirects=True, timeout=20, headers={"User-Agent": "warden-scan/1.0"})
        r.raise_for_status()
        html = r.text
        # keep markup (hidden-CSS tricks live there), drop scripts and styles
        return re.sub(r"<(script|style)\b.*?</\1>", " ", html, flags=re.S | re.I)
    return Path(src).read_text(encoding="utf-8", errors="replace")


async def _scan(text: str, use_llm: bool):
    llm = None
    if use_llm:
        from .llm import LLM

        try:
            from dotenv import load_dotenv

            load_dotenv(Path(__file__).resolve().parents[2] / ".env")
        except ImportError:
            pass
        llm = LLM()
    return await InjectionDetector(llm, use_llm=bool(llm)).scan(text)


def main():
    ap = argparse.ArgumentParser(prog="python -m warden.scan", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("source", help="URL, file path, or - for stdin")
    ap.add_argument("--llm", action="store_true", help="also run the Gemini classifier (needs GEMINI_API_KEY)")
    ap.add_argument("--clean", action="store_true", help="print the cleaned text an agent should get instead")
    a = ap.parse_args()
    text = _load(a.source)
    res = asyncio.run(_scan(text, a.llm))
    print(f"verdict: {res.verdict}  (score {res.score:.2f}; patterns {res.heuristic_score:.2f}"
          + (f", Gemini {res.llm_score:.2f}" if res.llm_score is not None else "") + ")")
    if res.signals:
        print("signals:", ", ".join(s.replace("_", " ") for s in res.signals))
    if res.attacker_goal:
        print("it wants the agent to:", res.attacker_goal)
    for sp in res.spans:
        if sp.get("hidden"):
            print(f"\ninvisible text (a person sees nothing here):\n  {sp['hidden']}")
    for sp in res.spans[:12]:
        quote = re.sub(r"\s+", " ", strip_invisible(sp["quote"])).strip()
        print(f"\n[{sp['source']}] {sp['why']}\n  {quote[:300]}")
    if a.clean:
        print("\n--- cleaned ---\n" + strip_invisible(redact(text, res.spans) if res.verdict == "injection" else text))
    sys.exit(1 if res.verdict == "injection" else 0)


if __name__ == "__main__":
    main()
