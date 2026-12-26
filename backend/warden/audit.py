"""Tamper-evident audit log: every Warden decision in a hash chain.

When an agent moves money or sends data on someone's behalf, "what did it do, and why
was it allowed?" has to have an answer nobody can quietly rewrite afterwards. Each line
of the log carries the hash of the line before it, so editing, deleting or reordering any
line breaks the chain from that point on.

    log = AuditLog("audit.jsonl", key=os.environ.get("WARDEN_AUDIT_KEY"))
    warden = Warden(tools, audit=log, ...)

    python -m warden.audit verify audit.jsonl          # exit 0 if intact, 1 if tampered

With a key, each link is an HMAC, so someone who can edit the file still can't forge a
valid chain without the key. Without a key it's plain SHA-256: it catches accidents and
careless edits, not a determined attacker who rewrites the whole file.

One honest limit of any hash chain: dropping lines from the *end* leaves a shorter chain
that still verifies. `verify` prints the head hash; store it somewhere else (or send it to
a monitoring system) and compare, and truncation shows up too.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import time
from pathlib import Path
from typing import Optional

GENESIS = "0" * 64


def _canon(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")


def _link(prev: str, body: dict, key: Optional[bytes]) -> str:
    data = prev.encode() + b"\n" + _canon(body)
    if key:
        return hmac.new(key, data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()


def _key(key) -> Optional[bytes]:
    if key is None or key == "":
        return None
    return key if isinstance(key, bytes) else str(key).encode("utf-8")


class AuditLog:
    def __init__(self, path, key=None):
        self.path = Path(path)
        self.key = _key(key)
        self.seq, self.head = 0, GENESIS
        if self.path.exists():
            # continue the chain where it stopped (lines are verified separately with verify())
            for line in _lines(self.path):
                try:
                    d = json.loads(line)
                    self.seq, self.head = int(d["seq"]), d["hash"]
                except (json.JSONDecodeError, KeyError, ValueError, TypeError):
                    continue

    def record(self, event: dict) -> dict:
        body = {"seq": self.seq + 1, "ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "prev": self.head, "event": event}
        h = _link(self.head, body, self.key)
        line = {**body, "hash": h}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as f:
            # ASCII-escaped, so no character inside a record (U+2028, ...) can ever look like a line break
            f.write(json.dumps(line, ensure_ascii=True, default=str) + "\n")
        self.seq, self.head = body["seq"], h
        return line


def _lines(path) -> list[str]:
    return [ln for ln in Path(path).read_text("utf-8").split("\n") if ln.strip()]


def verify(path, key=None) -> dict:
    """Check the whole chain. Returns {ok, lines, head, problem, line_no}."""
    k = _key(key)
    prev, expect_seq, n = GENESIS, 1, 0
    for n, raw in enumerate(_lines(path), 1):
        try:
            d = json.loads(raw)
            body = {"seq": d["seq"], "ts": d["ts"], "prev": d["prev"], "event": d["event"]}
            got = d["hash"]
        except (json.JSONDecodeError, KeyError, TypeError):
            return {"ok": False, "lines": n, "head": prev, "line_no": n, "problem": "line is not a valid audit record"}
        if d["seq"] != expect_seq:
            return {"ok": False, "lines": n, "head": prev, "line_no": n, "problem": f"expected record {expect_seq}, found {d['seq']} (a line was removed or moved)"}
        if d["prev"] != prev:
            return {"ok": False, "lines": n, "head": prev, "line_no": n, "problem": "does not continue the previous record (a line was removed, moved or edited)"}
        if not hmac.compare_digest(_link(prev, body, k), str(got)):
            return {"ok": False, "lines": n, "head": prev, "line_no": n, "problem": "contents don't match their hash (the record was edited)" + ("" if k else ", or it was written with a key")}
        prev, expect_seq = got, expect_seq + 1
    return {"ok": True, "lines": n, "head": prev, "line_no": None, "problem": ""}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m warden.audit", description="Verify a Warden audit log.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="check that no record was edited, removed or reordered")
    v.add_argument("path")
    v.add_argument("--key-env", default="WARDEN_AUDIT_KEY", help="environment variable holding the HMAC key (default WARDEN_AUDIT_KEY)")
    args = ap.parse_args(argv)
    res = verify(args.path, os.environ.get(args.key_env))
    if res["ok"]:
        print(f"OK: {res['lines']} records, chain intact.\nhead {res['head']}")
        return 0
    print(f"TAMPERED at line {res['line_no']}: {res['problem']}.\nLast good head {res['head']}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
