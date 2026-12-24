"""Data-loss prevention for outbound agent actions.

Two layers:
  find_secrets  pattern-based: anything that looks like an OTP, password, key, card...
  find_known    exact-value: every secret the agent has *read* this session is
                remembered, and outbound text is checked for it even when it is
                split up ("4 8 2 9 1 3"), spelled out, reversed, URL-encoded,
                base64- or hex-encoded - including two disguises stacked on
                top of each other (base64 of the reversed code, ...).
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


_NUM = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"]
_NUM_LOOSE = re.compile("|".join(_NUM))


def _despace(t: str) -> str:
    """'o n e  z e r o' -> 'one zero', '3-1-3-0' -> '3130': undo character-by-character separation."""
    return re.sub(r"(?<=\b\w)[ \-_.:|/,*]{1,2}(?=\w\b)", "", t)


def _b64(t: str) -> list[str]:
    out = []
    for m in _B64_TOKEN.finditer(t):
        tok = m.group(0)
        for dec in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                d = dec(tok + "=" * (-len(tok) % 4)).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            if _printable(d):
                out.append(d)
                break
    return out


_HEX_RUN = re.compile(r"[0-9a-fA-F]{8,}")


def _hex(t: str) -> list[str]:
    """Hex runs, even when glued to other letters ('ref3130...'): try a few alignments."""
    out = []
    for m in _HEX_RUN.finditer(t):
        run = m.group(0)
        for off in range(min(4, len(run) - 7)):
            sub = run[off:]
            sub = sub[: len(sub) - len(sub) % 2]
            try:
                d = bytes.fromhex(sub).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                continue
            if _printable(d):
                out.append(d)
                break
    return out


# decoders, each undoing one way of disguising a value
_DECODERS = [
    ("hidden with look-alike or invisible characters", lambda t: [fold(t)]),
    ("URL-encoded", lambda t: [unquote_plus(t)]),
    ("spelled out in words", lambda t: [words_to_digits(t), _despace(words_to_digits(t)), _NUM_LOOSE.sub(lambda m: str(_NUM.index(m.group(0))), compact(t))]),
    ("letter-spaced", lambda t: [_despace(t)]),
    ("reversed", lambda t: [t[::-1]]),
    ("base64-encoded", _b64),
    ("hex-encoded", _hex),
]


def _views(text: str, depth: int = 2):
    """Every way of reading `text` after undoing up to `depth` layers of disguise.

    Yields (how, view). `how` names the disguises in the order the attacker applied them.
    """
    yield "verbatim", text
    seen = {text}
    frontier = [("", text)]
    for _ in range(depth if len(text) <= 4000 else 1):
        nxt = []
        for how, view in frontier:
            for name, dec in _DECODERS:
                for out in dec(view):
                    if out and out not in seen and len(seen) < 400:
                        seen.add(out)
                        label = f"{name}, then {how}" if how else name
                        nxt.append((label, out))
                        yield label, out
        frontier = nxt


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
