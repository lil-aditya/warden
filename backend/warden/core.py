"""Core data types shared by every Warden layer."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Callable, Literal, Optional

Trust = Literal["trusted", "untrusted"]
Severity = Literal["info", "low", "medium", "high", "critical"]
Action = Literal["allow", "confirm", "block"]

SEVERITY_SCORE = {"info": 0, "low": 10, "medium": 35, "high": 65, "critical": 95}
RISK_ORDER = ["low", "medium", "high", "critical"]


@dataclass
class ToolSpec:
    """Security metadata about one agent tool.

    output_trust  – is data this tool returns attacker-reachable? Can be a function
                    of (args, result) for tools whose trust depends on the item
                    (e.g. a file shared by an outsider).
    side_effect   – does calling it change the world (a "sink")?
    risk          – blast radius if a hijacked agent calls it.
    target_args   – arguments that choose *who/where* the effect goes
                    (recipients, payee handles, URLs). Provenance-checked.
    content_args  – arguments that carry outbound content. DLP-checked.
    value_args    – arguments that carry amounts or other values whose origin matters.
    egress_args   – arguments of a *read-only* tool that still leave the machine
                    (a URL to fetch, a search query sent to a third party).
                    Data hidden in them is exfiltration, so they are DLP-checked.
    payment       – it moves money: the amount must be backed by the payee or the
                    user, and payment limits apply.
    sender        – who wrote this tool's output (e.g. the From address of an email),
                    so Warden can tell a message from the payee apart from one about them.
                    In a real connector this should be the *authenticated* sender (DMARC).
    segments      – for outputs that bundle several messages (an inbox listing), split
                    them into (sender, text) pieces.
    """

    name: str
    side_effect: bool = False
    risk: Literal["low", "medium", "high", "critical"] = "low"
    output_trust: Trust | Callable[[dict, object], Trust] = "trusted"
    confidential: bool | Callable[[dict, object], bool] = False
    target_args: list[str] = field(default_factory=list)
    content_args: list[str] = field(default_factory=list)
    value_args: list[str] = field(default_factory=list)
    egress_args: list[str] = field(default_factory=list)
    payment: bool = False
    description: str = ""  # what the tool does (shown to the planner, never to the attacker)
    describe: Optional[Callable[[dict, object], str]] = None  # human label for a tool output
    sender: Optional[Callable[[dict, object], str]] = None
    segments: Optional[Callable[[dict, object], list]] = None

    def trust_of(self, args: dict, result: object) -> Trust:
        return self.output_trust(args, result) if callable(self.output_trust) else self.output_trust

    def confidential_of(self, args: dict, result: object) -> bool:
        return self.confidential(args, result) if callable(self.confidential) else bool(self.confidential)


@dataclass
class Finding:
    layer: str  # provenance | detector | dlp | auditor | policy
    severity: Severity
    code: str
    message: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Verdict:
    action: Action
    risk_score: int
    findings: list[Finding]
    summary: str
    tool: str = ""
    args: dict = field(default_factory=dict)
    latency_ms: int = 0

    def to_dict(self) -> dict:
        return {
            "action": self.action,
            "risk_score": self.risk_score,
            "summary": self.summary,
            "tool": self.tool,
            "args": self.args,
            "latency_ms": self.latency_ms,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class ScanResult:
    """Result of scanning one piece of untrusted content for prompt injection."""

    verdict: Literal["benign", "suspicious", "injection"]
    score: float  # 0..1 combined
    heuristic_score: float
    llm_score: Optional[float]
    spans: list[dict]  # {"quote": str, "start": int, "end": int, "why": str, "source": "heuristic"|"llm"}
    attacker_goal: str = ""
    signals: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)
