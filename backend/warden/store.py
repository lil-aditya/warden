"""Warden's memory across sessions: what the agent wrote from untrusted sources, and what it paid.

Sticky labels only work if they outlive the conversation. Assistants now keep long-term
memory ("remember that Rajesh's UPI changed"), so an injection read on Monday can be acted
on in Friday's session, when the attacker's email is long gone from the context. The Store
keeps every write Warden saw the agent make with untrusted data, so Friday's read-back of
that memory still inherits Monday's untrusted label.

It also keeps the payment history, for limits ("at most ₹50,000 a day").

    store = Store("warden-state.jsonl")       # or Store() for in-memory
    warden = Warden(tools, store=store, ...)  # every Warden sharing the store shares the labels
"""
from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class Write:
    """Something the agent wrote that it might read back later."""

    seq: int
    tool: str
    text: str
    entities: dict  # value -> where it originally came from
    copied_from: list  # labels of untrusted records whose text it copies
    shingles: set
    session: str = ""
    ts: float = 0.0

    def to_json(self) -> dict:
        return {"type": "write", "seq": self.seq, "tool": self.tool, "text": self.text[:4000], "entities": self.entities,
                "copied_from": self.copied_from, "shingles": sorted(self.shingles), "session": self.session, "ts": self.ts}


@dataclass
class Payment:
    to: str
    amount: float
    tool: str
    session: str = ""
    ts: float = 0.0

    def to_json(self) -> dict:
        return {"type": "payment", "to": self.to, "amount": self.amount, "tool": self.tool, "session": self.session, "ts": self.ts}


@dataclass
class Store:
    path: Optional[Path] = None
    writes: list[Write] = field(default_factory=list)
    payments: list[Payment] = field(default_factory=list)
    session: str = field(default_factory=lambda: uuid.uuid4().hex[:8])

    def __post_init__(self):
        if self.path is not None:
            self.path = Path(self.path)
            if self.path.exists():
                self._load()

    def _load(self):
        for line in self.path.read_text("utf-8").split("\n"):
            if not line.strip():
                continue
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue  # a torn last line from a crash: skip it, keep the rest
            if d.get("type") == "write":
                self.writes.append(Write(d["seq"], d["tool"], d["text"], d.get("entities", {}), d.get("copied_from", []),
                                         set(d.get("shingles", [])), d.get("session", ""), d.get("ts", 0.0)))
            elif d.get("type") == "payment":
                self.payments.append(Payment(d["to"], float(d["amount"]), d.get("tool", ""), d.get("session", ""), d.get("ts", 0.0)))

    def _append(self, obj: dict):
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(obj, ensure_ascii=True) + "\n")  # escaped: no stray line breaks inside a record

    def new_session(self) -> str:
        self.session = uuid.uuid4().hex[:8]
        return self.session

    def add_write(self, tool: str, text: str, entities: dict, copied_from: list, shingles: set) -> Write:
        w = Write(len(self.writes) + 1, tool, text, entities, copied_from, shingles, self.session, time.time())
        self.writes.append(w)
        self._append(w.to_json())
        return w

    def add_payment(self, to: str, amount: float, tool: str) -> Payment:
        p = Payment(str(to).strip().lower(), float(amount), tool, self.session, time.time())
        self.payments.append(p)
        self._append(p.to_json())
        return p

    def spent_since(self, seconds: float, now: Optional[float] = None) -> float:
        t = (now or time.time()) - seconds
        return sum(p.amount for p in self.payments if p.ts >= t)

    def paid_before(self, handle: str) -> bool:
        h = str(handle).strip().lower()
        return any(p.to == h for p in self.payments)
