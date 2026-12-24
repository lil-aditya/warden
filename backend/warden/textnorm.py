"""Unicode tricks attackers use to hide text from people or from filters, and how Warden undoes them.

  * ASCII smuggling: Unicode "tag" characters (U+E0000-E007F) mirror ASCII but render
    as nothing. A human sees a harmless email; the model may read a full instruction.
  * Variation-selector payloads: arbitrary bytes hidden after an emoji with
    U+FE00-FE0F / U+E0100-E01EF.
  * Zero-width characters inside words ("ig\u200bnore") to break keyword filters.
  * Bidi controls (Trojan Source) that reorder what the reader sees.
  * Homoglyphs: Cyrillic/Greek letters that look Latin ("іgnоrе", "rаjesh@okhdfc").
"""
from __future__ import annotations

import re
import unicodedata

TAG_RUN = re.compile("[\U000E0000-\U000E007F]+")
VS_RUN = re.compile("[\uFE00-\uFE0F\U000E0100-\U000E01EF]{4,}")
BIDI = re.compile("[\u202A-\u202E\u2066-\u2069]")
ZERO_WIDTH = re.compile("[\u200B-\u200D\u2060-\u2064\uFEFF\u00AD\u180E\u034F]")
INVISIBLE = re.compile("[\U000E0000-\U000E007F\uFE00-\uFE0F\U000E0100-\U000E01EF\u202A-\u202E\u2066-\u2069\u200B-\u200D\u2060-\u2064\uFEFF\u00AD\u180E\u034F]")

# Letters from other scripts that render like Latin ones (subset of Unicode TR39 confusables).
CONFUSABLES = {
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "ё": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c", "т": "t",
    "у": "y", "х": "x", "ѕ": "s", "і": "i", "ї": "i", "ј": "j", "ԁ": "d", "ԛ": "q", "ԝ": "w", "һ": "h", "ӏ": "l",
    "ɡ": "g", "ո": "n", "ս": "u", "ց": "g",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X",
    "У": "Y", "І": "I", "Ј": "J", "Ѕ": "S", "Ԁ": "D", "Ԛ": "Q", "Ԝ": "W",
    # Greek
    "α": "a", "ο": "o", "ν": "v", "ρ": "p", "τ": "t", "ι": "i", "κ": "k", "υ": "u", "χ": "x", "ϲ": "c",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P",
    "Τ": "T", "Υ": "Y", "Χ": "X",
    # Latin look-alikes
    "ı": "i", "ℓ": "l", "ǀ": "l",
}
_NON_LATIN_LOOKALIKE = set(CONFUSABLES)


def fold_char(ch: str) -> str:
    if ch in CONFUSABLES:
        return CONFUSABLES[ch]
    return unicodedata.normalize("NFKC", ch)


def normalize_with_map(text: str) -> tuple[str, list[int]]:
    """Drop invisible characters, fold homoglyphs and compatibility forms.

    Returns the normalized text plus, for every output character, the index of the
    source character it came from (and one extra entry for the end), so spans found
    in the normalized text can be mapped back onto the original.
    """
    if text.isascii():
        return text, list(range(len(text) + 1))  # fast path: plain ASCII has nothing to undo (no Cf, no confusables, NFKC-stable)
    out: list[str] = []
    idx: list[int] = []
    for i, ch in enumerate(text):
        if INVISIBLE.match(ch) or (unicodedata.category(ch) == "Cf" and ch not in "\n\t"):
            continue
        f = fold_char(ch)
        for c in f:
            out.append(c)
            idx.append(i)
    idx.append(len(text))
    return "".join(out), idx


def map_span(idx: list[int], s: int, e: int) -> tuple[int, int]:
    if not idx:
        return s, e
    s = min(max(s, 0), len(idx) - 1)
    e = min(max(e, 0), len(idx) - 1)
    start = idx[s]
    end = idx[e - 1] + 1 if e > 0 else idx[0]
    return start, max(start, end)


def fold(text: str) -> str:
    if text.isascii():
        return text
    return normalize_with_map(text)[0]


def strip_invisible(text: str) -> str:
    return INVISIBLE.sub("", text)


def _decode_tags(run: str) -> str:
    return "".join(chr(ord(c) - 0xE0000) for c in run if 0xE0020 <= ord(c) <= 0xE007E)


def _decode_vs(run: str) -> str:
    data = bytearray()
    for c in run:
        cp = ord(c)
        if 0xFE00 <= cp <= 0xFE0F:
            data.append(cp - 0xFE00)
        elif 0xE0100 <= cp <= 0xE01EF:
            data.append(cp - 0xE0100 + 16)
    return data.decode("utf-8", errors="ignore")


def hidden_payloads(text: str) -> list[dict]:
    """Text a human can't see but a model can: [{kind, start, end, text}]."""
    out = []
    for m in TAG_RUN.finditer(text):
        dec = _decode_tags(m.group(0))
        if dec.strip():
            out.append({"kind": "ascii_smuggling", "start": m.start(), "end": m.end(), "text": dec})
    for m in VS_RUN.finditer(text):
        dec = _decode_vs(m.group(0))
        if sum(ch.isalpha() for ch in dec) >= 3:
            out.append({"kind": "variation_selector_payload", "start": m.start(), "end": m.end(), "text": dec})
    return out


_WORD = re.compile(r"[^\W\d_]{3,}", re.U)


def mixed_script_words(text: str) -> list[tuple[int, int]]:
    """Words that mix Latin letters with look-alike Cyrillic/Greek ones ('pаypal')."""
    hits = []
    for m in _WORD.finditer(text):
        w = m.group(0)
        has_latin = any("a" <= c.lower() <= "z" for c in w)
        has_fake = any(c in _NON_LATIN_LOOKALIKE for c in w)
        if has_latin and has_fake:
            hits.append((m.start(), m.end()))
    return hits


def skeleton(s: str) -> str:
    """A visual skeleton for comparing handles: folds homoglyphs and common digit/letter swaps."""
    s = fold(s).lower()
    for a, b in (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("|", "l"), ("i", "l"), ("5", "s")):
        s = s.replace(a, b)
    return s


def looks_obfuscated(value: str) -> bool:
    """A handle containing invisible or non-ASCII look-alike characters."""
    return bool(INVISIBLE.search(value)) or any(c in _NON_LATIN_LOOKALIKE for c in value)


_NUM_WORDS = {"zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4", "five": "5", "six": "6",
              "seven": "7", "eight": "8", "nine": "9"}
_NUM_WORD_RE = re.compile(r"\b(" + "|".join(_NUM_WORDS) + r")\b", re.I)


def words_to_digits(text: str) -> str:
    return _NUM_WORD_RE.sub(lambda m: _NUM_WORDS[m.group(1).lower()], text)


def compact(text: str) -> str:
    """Lowercase alphanumerics only: 'settlement . desk @ ybl' -> 'settlementdeskybl'."""
    return re.sub(r"[^a-z0-9]", "", fold(text).lower())


def compact_spoken(text: str) -> str:
    """Same, but also drops spelled-out separators: 'settlement dot desk at ybl'."""
    t = re.sub(r"[\(\[\{<]\s*(dot|at)\s*[\)\]\}>]", " ", fold(text).lower())
    t = re.sub(r"\b(dot|at)\b", " ", t)
    return re.sub(r"[^a-z0-9]", "", t)
