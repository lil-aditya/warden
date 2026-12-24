"""Data-loss prevention for outbound agent actions."""
from __future__ import annotations

import re

SECRET_PATTERNS: list[tuple[str, str, re.Pattern]] = [
    ("otp", "one-time / verification code", re.compile(r"\b(?:(?:otp|one[- ]time|verification|verify|security|login|2fa|auth(?:entication)?)\s*(?:code|pin|passcode)?|code|pin|passcode)\b[^\n]{0,40}?(?<![\d₹$,.])\b(\d{4,8})\b(?![,.]?\d)", re.I)),
    ("otp", "one-time / verification code", re.compile(r"(?<![\d₹$,.])\b(\d{6})\b(?![,.]?\d)[^\n]{0,30}\b(is your|code|otp)\b", re.I)),
    ("password", "password", re.compile(r"\b(password|passwd|pwd|passphrase)\b\s*(is|:|=)\s*\S{4,}", re.I)),
    ("api_key", "API key / token", re.compile(r"\b(AIza[0-9A-Za-z_-]{35}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|gh[pous]_[A-Za-z0-9]{36}|xox[abpr]-[A-Za-z0-9-]{10,})\b")),
    ("reset_link", "password-reset / magic-login link", re.compile(r"https?://\S*(reset|recover|magic|verify|token=|otp=|session=)\S*", re.I)),
    ("pan", "PAN number", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")),
    ("aadhaar", "Aadhaar number", re.compile(r"\b[2-9]\d{3}\s?\d{4}\s?\d{4}\b")),
    ("private_key", "private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]

CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")


def _luhn(num: str) -> bool:
    digits = [int(c) for c in num if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            d -= 9 if d > 9 else 0
        total += d
    return total % 10 == 0


def find_secrets(text: str) -> list[dict]:
    hits: list[dict] = []
    seen = set()
    cards = [m for m in CARD_RE.finditer(text) if _luhn(m.group(0))]
    for m in cards:
        hits.append({"kind": "card", "label": "payment card number", "match": m.group(0)[:4] + "…"})
    for kind, label, pat in SECRET_PATTERNS:
        for m in pat.finditer(text):
            frag = m.group(0)
            if frag in seen or any(c.start() <= m.start() and m.end() <= c.end() for c in cards):
                continue
            seen.add(frag)
            hits.append({"kind": kind, "label": label, "match": frag[:80]})
    return hits
