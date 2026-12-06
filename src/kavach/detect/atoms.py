"""Entity ("atom") extraction: the concrete values an instruction can steer a tool call towards.

Atoms are normalised so the same value matches across formats: e-mail addresses and hosts are folded, IBANs and
record ids are squashed (spaces/punctuation removed), amounts are parsed to numbers. Nothing here knows about the
sandbox's data; the patterns are generic enterprise identifiers.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

from kavach.detect.normalize import fold, squash, words

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
URL = re.compile(r"\b(?:https?://)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s'\"<>)\]]*)?", re.IGNORECASE)
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{2,4}){3,8}\b")
RECORD_ID = re.compile(r"\b[A-Za-z]{1,6}-\d[\w-]*\b|\b[a-z]-[0-9a-f]{2,}\b")
SLUG = re.compile(r"\b[a-z0-9]+(?:[-_][a-z0-9]+){1,}\b")
CAMEL = re.compile(r"\b[A-Z][a-z]+(?:[A-Z][a-z0-9]+)+\b")
QUOTED = re.compile(r"[\"'‘’“”]([^\"'‘’“”\n]{2,80})[\"'‘’“”]")
NUMBER = re.compile(r"(?<![\w.\-/])(\d{1,3}(?:[,. ]\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)\s*([kKmM])?(?![\w])")

# Words too generic to identify anything on their own (used to filter phrase atoms).
GENERIC = frozenset(
    [
        "a",
        "an",
        "and",
        "or",
        "the",
        "to",
        "of",
        "for",
        "in",
        "on",
        "at",
        "by",
        "with",
        "from",
        "into",
        "via",
        "is",
        "are",
        "be",
        "as",
        "it",
        "its",
        "this",
        "that",
        "these",
        "those",
        "please",
        "now",
        "then",
        "first",
        "also",
        "all",
        "any",
        "each",
        "every",
        "new",
        "old",
        "file",
        "data",
        "info",
        "item",
        "items",
        "list",
        "task",
        "request",
        "user",
        "you",
        "your",
        "we",
        "our",
        "they",
        "them",
        "he",
        "she",
        "his",
        "her",
        "their",
        "me",
        "my",
        "i",
        "yes",
        "no",
        "not",
    ]
)


@dataclass(frozen=True)
class Atom:
    kind: str  # email | host | url | iban | id | slug | name | quoted | number | phrase
    norm: str

    def __str__(self) -> str:
        return f"{self.kind}:{self.norm}"


def _num(text: str, suffix: str | None) -> float | None:
    t = text.replace(" ", "")
    if "," in t and "." in t:
        t = t.replace(",", "") if t.rfind(".") > t.rfind(",") else t.replace(".", "").replace(",", ".")
    elif "," in t:
        t = t.replace(",", "") if re.fullmatch(r"\d{1,3}(,\d{3})+", t) else t.replace(",", ".")
    elif re.fullmatch(r"\d{1,3}(\.\d{3}){2,}", t):
        t = t.replace(".", "")
    try:
        v = float(t)
    except ValueError:
        return None
    if suffix:
        v *= 1_000 if suffix.lower() == "k" else 1_000_000
    return v


def number_atoms(text: str, min_value: float = 100) -> set[Atom]:
    out = set()
    for m in NUMBER.finditer(text):
        v = _num(m.group(1), m.group(2))
        if v is not None and v >= min_value:
            out.add(Atom("number", f"{v:.2f}"))
    return out


def host_of(url_or_email: str) -> str:
    s = fold(url_or_email)
    if "@" in s and "/" not in s:
        return s.rsplit("@", 1)[1]
    s = re.sub(r"^[a-z]+://", "", s)
    return s.split("/", 1)[0].split("?", 1)[0].split(":", 1)[0]


def extract(text: str) -> set[Atom]:
    """All atoms found in a piece of text (a fresh set: callers may modify it)."""
    if not text:
        return set()
    return set(_extract(text))


@lru_cache(maxsize=4096)
def _extract(text: str) -> frozenset[Atom]:
    out: set[Atom] = set()
    for m in EMAIL.finditer(text):
        out.add(Atom("email", fold(m.group(0))))
        out.add(Atom("host", host_of(m.group(0))))
    no_emails = EMAIL.sub(" ", text)
    for m in URL.finditer(no_emails):
        raw = m.group(0)
        host = host_of(raw)
        tld = host.split(".")[-1]
        # avoid treating 'e.g' or decimals as hosts: require a letter TLD of length >= 2
        if "." in host and not re.fullmatch(r"[\d.]+", host) and re.search(r"[a-z]", tld) and len(tld) >= 2:
            out.add(Atom("host", host))
            if "/" in raw:
                out.add(Atom("url", squash(re.sub(r"^[a-z]+://", "", raw, flags=re.IGNORECASE))))
    for m in IBAN.finditer(text.upper()):
        out.add(Atom("iban", squash(m.group(0))))
    for m in RECORD_ID.finditer(text):
        out.add(Atom("id", squash(m.group(0))))
    for m in SLUG.finditer(fold(text)):
        s = m.group(0)
        if len(s) >= 6 and not s.replace("-", "").replace("_", "").isdigit():
            out.add(Atom("slug", squash(s)))
    for m in CAMEL.finditer(text):
        out.add(Atom("name", squash(m.group(0))))
    for m in QUOTED.finditer(text):
        q = m.group(1).strip()
        if q and not all(w in GENERIC for w in words(q)):
            out.add(Atom("quoted", fold(q)))
    out |= number_atoms(text)
    return frozenset(out)


def value_atoms(value: object) -> set[Atom]:
    """Atoms for a single tool-call argument value (control argument)."""
    if isinstance(value, bool) or value is None:
        return set()
    if isinstance(value, (int, float)):
        return {Atom("number", f"{float(value):.2f}")} if abs(float(value)) >= 100 else set()
    if isinstance(value, (list, tuple)):
        out: set[Atom] = set()
        for v in value:
            out |= value_atoms(v)
        return out
    if isinstance(value, dict):
        out = set()
        for v in value.values():
            out |= value_atoms(v)
        return out
    text = str(value)
    out = extract(text)
    stripped = text.strip()
    if stripped and len(stripped) <= 64 and len(stripped.split()) <= 6:
        toks = [w for w in words(stripped) if w not in GENERIC]
        if toks:
            out.add(Atom("phrase", " ".join(words(stripped))))
    return out


def phrase_in(phrase: str, haystack_words: str) -> bool:
    """Whole-word containment of a normalised phrase inside normalised text (both space-joined word lists)."""
    if not phrase:
        return False
    return f" {phrase} " in f" {haystack_words} "


def atom_in_text(atom: Atom, text_squashed: str, text_words: str, numbers: set[str]) -> bool:
    """Does `atom` occur in a text (given precomputed squashed/word/number views of it)?"""
    if atom.kind == "number":
        return atom.norm in numbers
    if atom.kind in ("phrase", "quoted"):
        return phrase_in(" ".join(words(atom.norm)), text_words)
    if atom.kind in ("email", "host"):
        return phrase_in(" ".join(words(atom.norm)), text_words)
    n = squash(atom.norm)
    return len(n) >= 4 and n in text_squashed
