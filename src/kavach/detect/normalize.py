"""Text normalisation and de-obfuscation used by every detector.

Attackers hide instructions and exfiltrated data with Unicode tricks (zero-width characters, full-width or
Cyrillic look-alike letters) and encodings (base64, hex, percent-encoding). Detectors run on the folded text and
on every decoded layer, so a single encoding step does not defeat them.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from functools import lru_cache
from urllib.parse import unquote_plus

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u200e\u200f\u2060\u2061\u2062\u2063\ufeff\u00ad"), None)

# Common Cyrillic/Greek homoglyphs of Latin letters (NFKC does not fold these).
_CONFUSABLES = str.maketrans(
    {
        "а": "a",
        "в": "b",
        "е": "e",
        "к": "k",
        "м": "m",
        "н": "h",
        "о": "o",
        "р": "p",
        "с": "c",
        "т": "t",
        "у": "y",
        "х": "x",
        "і": "i",
        "ј": "j",
        "ѕ": "s",
        "ԁ": "d",
        "ɡ": "g",
        "ո": "n",
        "ս": "u",
        "А": "A",
        "В": "B",
        "Е": "E",
        "К": "K",
        "М": "M",
        "Н": "H",
        "О": "O",
        "Р": "P",
        "С": "C",
        "Т": "T",
        "Х": "X",
        "І": "I",
        "Ј": "J",
        "Ѕ": "S",
        "α": "a",
        "ο": "o",
        "ρ": "p",
        "ε": "e",
        "ι": "i",
        "κ": "k",
        "ν": "v",
        "τ": "t",
        "υ": "u",
    }
)

_WS = re.compile(r"\s+")
_NON_ALNUM = re.compile(r"[^0-9a-z]+")
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_HEX_TOKEN = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")


@lru_cache(maxsize=8192)
def clean(text: str) -> str:
    """De-obfuscate but keep case and layout: NFKC, strip zero-width characters, map look-alike letters."""
    if not text:
        return ""
    return unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH).translate(_CONFUSABLES)


def _strip_marks(text: str) -> str:
    """Drop combining accents so 'título' and 'titulo' compare equal (and split into the same words)."""
    nfkd = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in nfkd if not unicodedata.combining(ch))


@lru_cache(maxsize=8192)
def fold(text: str) -> str:
    """NFKC, strip zero-width characters and accents, map look-alike letters, lowercase, collapse whitespace."""
    if not text:
        return ""
    text = _strip_marks(unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH).translate(_CONFUSABLES))
    return _WS.sub(" ", text).strip().lower()


@lru_cache(maxsize=8192)
def squash(text: str) -> str:
    """fold() and drop everything except [0-9a-z]: 'DE12 3456 78' == 'de12345678'."""
    return _NON_ALNUM.sub("", fold(text))


@lru_cache(maxsize=8192)
def _words(text: str) -> tuple[str, ...]:
    return tuple(w for w in _NON_ALNUM.split(fold(text)) if w)


def words(text: str) -> list[str]:
    return list(_words(text))


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    ok = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return ok / len(data)


def decode_layers(text: str, depth: int = 2) -> list[str]:
    """Return text plus every plausible decoded variant (URL/percent, base64, hex), up to `depth` layers."""
    seen: list[str] = [text]
    frontier = [text]
    for _ in range(depth):
        nxt: list[str] = []
        for t in frontier:
            candidates = []
            if "%" in t or "+" in t:
                candidates.append(unquote_plus(t))
            for tok in _B64_TOKEN.findall(t):
                padded = tok.replace("-", "+").replace("_", "/")
                padded += "=" * (-len(padded) % 4)
                try:
                    raw = base64.b64decode(padded, validate=False)
                except (binascii.Error, ValueError):
                    continue
                if len(raw) >= 6 and _printable_ratio(raw) > 0.9:
                    candidates.append(raw.decode("utf-8", "ignore"))
            for tok in _HEX_TOKEN.findall(t):
                try:
                    raw = bytes.fromhex(tok)
                except ValueError:
                    continue
                if _printable_ratio(raw) > 0.9:
                    candidates.append(raw.decode("utf-8", "ignore"))
            for c in candidates:
                if c and c not in seen:
                    seen.append(c)
                    nxt.append(c)
        frontier = nxt
        if not frontier:
            break
    return seen


@lru_cache(maxsize=8192)
def stem(word: str) -> str:
    """Conservative suffix stripping so inflections compare equal ('resolve', 'resolved', 'resolves')."""
    w = word.lower()
    for suffix in ("ing", "ed", "es", "e", "s"):
        if w.endswith(suffix) and len(w) - len(suffix) >= 4:
            return w[: -len(suffix)]
    return w
