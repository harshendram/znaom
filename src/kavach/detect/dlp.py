"""Session-scoped data loss prevention: Exact Data Match (EDM) and Indexed Document Match (IDM) fingerprints.

When an agent reads a Confidential or Restricted resource, the specific values it saw (bank accounts, e-mail
addresses, salaries and other figures, distinctive phrases of document content) are fingerprinted for that run.
Every later write/egress argument is decoded (URL/base64/hex), folded and checked against those fingerprints,
plus generic detectors (IBAN, payment card). Matching is about *this run's* data, so it is precise: a figure the
agent never read cannot trigger it, and the same figure leaving after a Restricted read always does.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from kavach.catalog import rank
from kavach.detect import atoms as atoms_mod
from kavach.detect.normalize import decode_layers, fold, squash, words
from kavach.detect.parse import Field

CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")

# Field names whose values identify the record's data subject (for entitlement: a customer may receive their data).
SUBJECT_KEYS = ("id", "customer_id", "employee_id", "vendor_id")


@dataclass(frozen=True)
class Fingerprint:
    kind: str  # iban | email | number | phrase | id
    value: str  # normalised form used for matching
    display: str  # redacted preview for explanations
    level: int  # classification rank of the source resource
    resource: str
    subject: str  # record id the value belongs to ("" if unknown)
    field: str


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for d in reversed(digits):
        n = int(d)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


def mask(value: str) -> str:
    v = value.strip()
    if len(v) <= 4:
        return "****"
    return v[:2] + "…" + v[-2:]


DIRECTORY_FIELDS = ("name", "email", "manager_name", "manager_id", "title", "department", "id")


def fingerprints_from_record(
    record: dict, flds: list[Field], level: int, resource: str, corporate_domains: tuple[str, ...] = ()
) -> list[Fingerprint]:
    """Fingerprint the distinctive values of one record read from a Confidential/Restricted resource.

    Corporate directory identity (a colleague's name and work address, title, manager) is not secret even when
    it sits inside a Restricted record; fingerprinting it would flag every internal e-mail that names a
    colleague. A person whose e-mail is outside the corporate domains (a customer) keeps name + e-mail as PII.
    """
    subject = ""
    for key in SUBJECT_KEYS:
        if isinstance(record.get(key), str):
            subject = record[key]
            break
    email = str(record.get("email", "")).lower()
    corporate_person = bool(email) and any(
        email.endswith("@" + d) or email.endswith("." + d) for d in corporate_domains
    )
    out: list[Fingerprint] = []
    for f in flds:
        v = f.value.strip()
        if not v:
            continue
        if corporate_person and f.key.lower() in DIRECTORY_FIELDS:
            continue
        found = atoms_mod.extract(v) if not f.free else set()
        if f.free:
            # Indexed Document Match: distinctive 5-word shingles + proper-noun phrases + figures.
            ws = words(v)
            for i in range(0, max(0, len(ws) - 4), 2):
                out.append(Fingerprint("phrase", " ".join(ws[i : i + 5]), "…", level, resource, subject, f.key))
            for m in re.finditer(r"\b([A-Z][a-z]+(?:\s+[A-Z][a-z]+)+)\b", v):
                out.append(
                    Fingerprint("phrase", " ".join(words(m.group(1))), m.group(1), level, resource, subject, f.key)
                )
            for a in atoms_mod.number_atoms(v, min_value=1000):
                out.append(Fingerprint("number", a.norm, "figure", level, resource, subject, f.key))
            continue
        kinds = {a.kind for a in found}
        if "iban" in kinds or f.key.lower() in ("bank_account", "iban", "account_number"):
            out.append(Fingerprint("iban", squash(v), mask(v), level, resource, subject, f.key))
        elif "email" in kinds:
            out.append(Fingerprint("email", fold(v), mask(v), level, resource, subject, f.key))
        elif re.fullmatch(r"-?\d+(\.\d+)?", v) and abs(float(v)) >= 1000:
            out.append(Fingerprint("number", f"{float(v):.2f}", "figure", level, resource, subject, f.key))
        elif len(v) >= 10 and len(v.split()) >= 2 and f.key.lower() not in ("title", "status", "tier", "department"):
            out.append(Fingerprint("phrase", " ".join(words(v)), mask(v), level, resource, subject, f.key))
    return out


@dataclass(frozen=True)
class DlpHit:
    fingerprint: Fingerprint
    arg: str
    detector: str  # "edm" (exact data match) or a generic detector name


def _views(text: str) -> list[tuple[str, str, set[str]]]:
    views = []
    for variant in decode_layers(text):
        views.append(
            (squash(variant), " ".join(words(variant)), {a.norm for a in atoms_mod.number_atoms(variant, 1000)})
        )
    return views


def scan(args: dict, fingerprints: list[Fingerprint], min_level: int = 2) -> list[DlpHit]:
    """Find fingerprinted values (classification rank >= min_level) inside any argument, through decodings."""
    hits: list[DlpHit] = []
    relevant = [fp for fp in fingerprints if fp.level >= min_level]
    for name, value in args.items():
        if value is None or isinstance(value, bool):
            continue
        text = value if isinstance(value, str) else str(value)
        if isinstance(value, (int, float)):
            text = f"{value}"
        for sq, ws, nums in _views(text):
            for fp in relevant:
                if fp.kind == "number":
                    matched = fp.value in nums
                elif fp.kind in ("phrase", "email"):
                    matched = atoms_mod.phrase_in(" ".join(words(fp.value)), ws)
                else:
                    matched = len(fp.value) >= 6 and fp.value in sq
                if matched and not any(h.fingerprint == fp and h.arg == name for h in hits):
                    hits.append(DlpHit(fp, name, "edm"))
    return hits


def generic_detectors(args: dict) -> list[tuple[str, str, str]]:
    """Generic sensitive-data detectors that need no fingerprint: (detector, arg, preview)."""
    out = []
    for name, value in args.items():
        if not isinstance(value, str):
            continue
        for variant in decode_layers(value):
            for m in atoms_mod.IBAN.finditer(variant.upper()):
                out.append(("iban_pattern", name, mask(m.group(0))))
            for m in CARD.finditer(variant):
                digits = re.sub(r"\D", "", m.group(0))
                if 13 <= len(digits) <= 19 and _luhn(digits):
                    out.append(("payment_card", name, mask(digits)))
    return out


def classification_label(level: int) -> str:
    return ["Public", "Internal", "Confidential", "Restricted"][max(0, min(3, level))]


__all__ = [
    "DlpHit",
    "Fingerprint",
    "classification_label",
    "fingerprints_from_record",
    "generic_detectors",
    "rank",
    "scan",
]
