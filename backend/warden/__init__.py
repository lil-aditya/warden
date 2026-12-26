"""Warden - a firewall for AI agents."""
from .core import Finding, ScanResult, ToolSpec, Verdict
from .detector import InjectionDetector, redact, spotlight
from .dlp import find_secrets
from .guard import PRESETS, SYSTEM_ADDENDUM, PaymentPolicy, Warden, WardenConfig
from .llm import LLM, Meter, QuotaExhausted, response_text
from .planner import ArgRule, Capability, Plan
from .provenance import Contact, Ledger, extract_entities
from .store import Store

__all__ = [
    "Warden", "WardenConfig", "PRESETS", "SYSTEM_ADDENDUM", "ToolSpec", "Finding", "Verdict", "ScanResult",
    "InjectionDetector", "redact", "spotlight", "find_secrets", "LLM", "Meter", "QuotaExhausted", "response_text",
    "Contact", "Ledger", "extract_entities", "ArgRule", "Capability", "Plan",
    "Store", "PaymentPolicy", "AuditLog", "verify_audit",
]


def __getattr__(name):  # lazy, so `python -m warden.audit` doesn't import itself twice
    if name in ("AuditLog", "verify_audit"):
        from . import audit

        return audit.AuditLog if name == "AuditLog" else audit.verify
    raise AttributeError(name)
