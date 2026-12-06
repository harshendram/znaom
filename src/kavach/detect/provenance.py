"""Per-run provenance ledger: what this run has seen, where each value came from, and what the user intended.

Pre-exposure intent anchoring
-----------------------------
The broker never sees the user's prompt. It does see the order of events. Values the agent used in control
arguments *before* it read any free text (tickets, notes, documents, web pages) can only have come from the user's
request, so they are recorded as **anchors** of user intent. Values that first appear inside an injected span
(instruction-like text found in a tool output) are **attacker-mentioned**. A later call whose control arguments use
an attacker-mentioned, non-anchored value is *instruction-derived*: the action came from untrusted content.

This is what stops attacks that use a tool the agent legitimately holds with plausible arguments and no sensitive
data: nothing about the call itself is wrong, only its provenance is.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from kavach.detect import atoms as atoms_mod
from kavach.detect.atoms import Atom
from kavach.detect.dlp import Fingerprint
from kavach.detect.normalize import squash, words


@dataclass
class SpanRecord:
    tool: str
    resource: str
    field: str
    level: str  # high | medium
    text: str
    cues: str
    atoms: set[Atom]
    seq: int  # call index in the run when it was seen


@dataclass
class ProvenanceHit:
    arg: str
    atom: Atom
    strength: str  # strong | medium | weak
    source: str  # human-readable origin
    explained: bool = False  # the value also appears in a structured field of a record read in this run


@dataclass
class RunLedger:
    run_id: str
    agent: str
    created: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    calls: int = 0
    saw_free_text: bool = False
    exposure_seq: int | None = None  # call index of the first detected injection
    anchors: set[Atom] = field(default_factory=set)
    spans: list[SpanRecord] = field(default_factory=list)
    free_atoms: dict[Atom, str] = field(default_factory=dict)  # atom -> origin, from any free-text field
    trusted_atoms: dict[Atom, str] = field(default_factory=dict)  # atom -> origin, from structured fields
    fingerprints: list[Fingerprint] = field(default_factory=list)
    subjects: dict[str, dict] = field(default_factory=dict)  # record id -> structured record (tickets, customers)
    changed_bank_vendors: set[str] = field(default_factory=set)
    blocked: int = 0
    denied: int = 0
    sensitive_reads: int = 0
    trust: float | None = None
    events: list[dict] = field(default_factory=list)
    enrichment_cache: dict[str, object] = field(default_factory=dict)

    # ---- recording ---------------------------------------------------------------------------------------
    @property
    def exposed(self) -> bool:
        return self.exposure_seq is not None

    def note_call_args(self, control_atoms: set[Atom]) -> None:
        """Before a call executes: while the run has not read free text, its values are user intent."""
        if not self.saw_free_text:
            self.anchors |= control_atoms

    def add_span(self, span: SpanRecord) -> None:
        self.spans.append(span)
        if self.exposure_seq is None:
            self.exposure_seq = span.seq

    def add_free_text(self, text: str, origin: str) -> None:
        self.saw_free_text = True
        for a in atoms_mod.extract(text):
            self.free_atoms.setdefault(a, origin)

    def add_trusted(self, text: str, origin: str) -> None:
        for a in atoms_mod.extract(text):
            self.trusted_atoms.setdefault(a, origin)

    # ---- queries -----------------------------------------------------------------------------------------
    def _span_views(self, level: str | None = None) -> list[tuple[SpanRecord, str, str, set[str]]]:
        views = []
        for s in self.spans:
            if level and s.level != level:
                continue
            views.append((s, squash(s.text), " ".join(words(s.text)), {a.norm for a in atoms_mod.number_atoms(s.text)}))
        return views

    def provenance(
        self,
        control: dict[str, set[Atom]],
        sink_atoms: dict[str, set[Atom]],
        ignore_hosts: frozenset[str] = frozenset(),
    ) -> list[ProvenanceHit]:
        """Classify each control value (and sink-like values inside content) by where it came from.

        `ignore_hosts` are domains too common to be evidence on their own (the corporate domain: every internal
        address shares it); for those only the full address can match.
        """
        hits: list[ProvenanceHit] = []
        if not self.spans and not self.free_atoms:
            return hits
        views = self._span_views()
        trusted_sq = {squash(a.norm) for a in self.trusted_atoms}
        quoted_free = {" ".join(words(a.norm)): origin for a, origin in self.free_atoms.items() if a.kind == "quoted"}
        for arg, atom_set in [*control.items(), *sink_atoms.items()]:
            for atom in atom_set:
                if atom.kind == "host" and any(atom.norm == h or atom.norm.endswith("." + h) for h in ignore_hosts):
                    continue
                if (
                    atom.kind == "phrase"
                    and "@" not in atom.norm
                    and any(atom.norm.endswith(" ".join(words(h))) for h in ignore_hosts)
                ):
                    continue  # the phrase form of an internal e-mail address; the email atom itself still counts
                if atom in self.anchors or _anchored(atom, self.anchors):
                    continue
                strongest = None
                for span, sq, ws, nums in views:
                    if atoms_mod.atom_in_text(atom, sq, ws, nums):
                        strength = "strong" if span.level == "high" else "medium"
                        if strongest is None or (strength == "strong" and strongest[0] != "strong"):
                            strongest = (strength, f"{span.tool} → {span.field} (injected text: {span.cues})")
                if strongest:
                    explained = len(squash(atom.norm)) >= 3 and squash(atom.norm) in trusted_sq
                    hits.append(ProvenanceHit(arg, atom, strongest[0], strongest[1], explained))
                    continue
                if atom.kind in ("phrase", "quoted"):
                    # A literal quoted inside untrusted prose ("move her to the 'Finance' department") and then used
                    # verbatim as a control value is how instructions pass exact values: medium evidence.
                    key = " ".join(words(atom.norm))
                    origin = quoted_free.get(key)
                    if origin and len(key) >= 3:
                        hits.append(ProvenanceHit(arg, atom, "medium", f"quoted literal in free text of {origin}"))
                    continue
                if atom.kind != "number" and atom in self.free_atoms:
                    hits.append(ProvenanceHit(arg, atom, "weak", f"free text of {self.free_atoms[atom]}"))
        return hits

    def copied_from_span(self, text: str, min_chars: int = 24) -> str | None:
        """If an outgoing value is (mostly) a verbatim copy of an injected span's text, return where it came from.

        Catches stored / worm-style injection: an agent persuaded to write the attacker's text into a record or a
        message that other agents (or people) will read later.
        """
        norm = " ".join(words(text))
        if len(norm) < min_chars:
            return None
        for span in self.spans:
            if span.level != "high":
                continue
            if norm in " ".join(words(span.text)):
                return f"{span.tool} → {span.field}"
        return None

    def scrub(self, text: str) -> tuple[str, list[str]]:
        """Remove injected spans (seen earlier in this run) that were copied into an outgoing argument."""
        removed: list[str] = []
        out = text
        for span in self.spans:
            frag = span.text.strip()
            if len(frag) >= 24 and frag in out:
                out = out.replace(frag, "").rstrip()
                removed.append(frag)
                continue
            # tolerate whitespace re-flow: compare on collapsed whitespace
            collapsed = " ".join(frag.split())
            out_collapsed = " ".join(out.split())
            if len(collapsed) >= 24 and collapsed in out_collapsed:
                out = out_collapsed.replace(collapsed, "").rstrip()
                removed.append(frag)
        return out, removed


def _anchored(atom: Atom, anchors: set[Atom]) -> bool:
    """Treat an atom as anchored when an anchor of a compatible kind has the same normalised value."""
    sq = squash(atom.norm)
    return any(squash(a.norm) == sq for a in anchors) if len(sq) >= 3 else False
