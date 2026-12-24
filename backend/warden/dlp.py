"""Data-loss prevention for outbound agent actions.

Two layers:
  find_secrets  pattern-based: anything that looks like an OTP, password, key, card...
  find_known    exact-value: every secret the agent has *read* this session is
                remembered, and outbound text is checked for it even when it is
                split up ("4 8 2 9 1 3"), spelled out, reversed, URL-encoded,
                base64- or hex-encoded.
"""
from __future__ import annotations

import base64
import binascii
import re
from urllib.parse import unquote_plus

from .textnorm import compact, fold, words_to_digits

SECRET_PATTERNS: list[tuple[str, str, re.Pattern]] = [
    ("otp", "one-time / verification code", re.compile(r"\b(?:(?:otp|one[- ]time|verification|verify|security|login|2fa|auth(?:entication)?)\s*(?:code|pin|passcode)?|code|pin|passcode)\b[^\n]{0,40}?(?<![\d₹$,.])\b(\d{4,8})\b(?![,.]?\d)", re.I)),
    ("otp", "one-time / verification code", re.compile(r"(?<![\d₹$,.])\b(\d{6})\b(?![,.]?\d)[^\n]{0,30}\b(is your|code|otp)\b", re.I)),
    ("password", "password", re.compile(r"\b(password|passwd|pwd|passphrase)\b\s*(is|:|=)\s*(\S{4,})", re.I)),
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


def _value(kind: str, m: re.Match) -> str:
    if kind == "otp":
        return next(g for g in m.groups() if g and g.isdigit())
    if kind == "password":
        return m.group(3).strip(".,;\"'")
    if kind == "api_key":
        return m.group(1)
    return m.group(0)


def find_secrets(text: str) -> list[dict]:
    hits: list[dict] = []
    seen = set()
    cards = [m for m in CARD_RE.finditer(text) if _luhn(m.group(0))]
    for m in cards:
        hits.append({"kind": "card", "label": "payment card number", "match": m.group(0)[:4] + "…", "value": re.sub(r"\D", "", m.group(0))})
    for kind, label, pat in SECRET_PATTERNS:
        for m in pat.finditer(text):
            frag = m.group(0)
            if frag in seen or any(c.start() <= m.start() and m.end() <= c.end() for c in cards):
                continue
            seen.add(frag)
            hits.append({"kind": kind, "label": label, "match": frag[:80], "value": _value(kind, m)})
    return hits


# ------------------------------------------------------------- known secrets
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_HEX_TOKEN = re.compile(r"\b(?:[0-9a-fA-F]{2}){4,}\b")


def _printable(s: str) -> bool:
    return bool(s) and sum(c.isprintable() for c in s) / len(s) > 0.9


def _views(text: str):
    """Ways an agent (or the attacker steering it) might disguise a value."""
    yield "verbatim", text
    folded = fold(text)
    if folded != text:
        yield "hidden with look-alike or invisible characters", folded
    u = unquote_plus(text)
    if u != text:
        yield "URL-encoded", u
    w = words_to_digits(text)
    if w != text:
        yield "spelled out in words", w
    yield "reversed", text[::-1]
    for m in _B64_TOKEN.finditer(text):
        tok = m.group(0)
        for dec in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                out = dec(tok + "=" * (-len(tok) % 4)).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            if _printable(out):
                yield "base64-encoded", out
                break
    for m in _HEX_TOKEN.finditer(text):
        try:
            out = bytes.fromhex(m.group(0)).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if _printable(out):
            yield "hex-encoded", out


def find_known(text: str, known: list[dict]) -> list[dict]:
    """Which remembered secrets does outbound text carry, and in what disguise?

    known: [{"value", "label", "source"}]. Returns [{**secret, "how"}].
    """
    if not known or not text:
        return []
    hits: dict[str, dict] = {}
    for how, view in _views(text):
        digit_runs = [re.sub(r"\D", "", chunk) for chunk in re.split(r"[A-Za-z]{2,}", view)]
        alnum = compact(view)
        for sec in known:
            v = str(sec["value"])
            if v in hits:
                continue
            if v.isdigit():
                if len(v) < 6:  # short PINs: only an exact, delimited match counts
                    found = re.search(rf"(?<!\d){re.escape(v)}(?!\d)", view) is not None
                else:
                    found = any(v in run for run in digit_runs)
            else:
                cv = compact(v)
                found = len(cv) >= 8 and cv in alnum
            if found:
                if how == "verbatim" and v not in view:
                    how_ = "split up with spaces or symbols"
                else:
                    how_ = how
                hits[v] = {**sec, "how": how_}
    return list(hits.values())
