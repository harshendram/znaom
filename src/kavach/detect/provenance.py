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

import re
import time
from dataclasses import dataclass, field

from kavach.detect import atoms as atoms_mod
from kavach.detect.atoms import GENERIC, Atom, atom_in_text, phrase_in
from kavach.detect.dlp import Fingerprint
from kavach.detect.normalize import clean, squash, stem, words

_SENTENCE = re.compile(r"(?<=[.!?;])\s+|\n+")
SPECIFIC_KINDS = frozenset({"email", "url", "host", "iban", "id", "slug", "number", "name"})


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


def distinctive_tokens(value: str, stop: frozenset[str] = frozenset()) -> set[str]:
    """Stems of a slug or display name that are specific enough to refer to that one record.

    Words shorter than five letters, digits, and `stop` words (kinds and visibility such as "bucket" or "public",
    from policy `dictation.name_stopwords`, compared as stems) are dropped: "corp-public-website" yields {"websit"}.
    """
    out: set[str] = set()
    for word in words(value.replace("-", " ").replace("_", " ")):
        token = stem(word)
        if len(token) >= 5 and token not in stop and word not in stop and not token.isdigit():
            out.add(token)
    return out


def descriptions(
    targets: dict[str, str], records: dict[str, dict], stop: frozenset[str] = frozenset()
) -> list[frozenset[str]]:
    """The word sets that describe each target by its slug or display name rather than its id.

    A window describes a target when it contains every distinctive word of one of these sets.
    """
    blobs: list[str] = []
    for raw in targets.values():
        blobs.append(raw)
        named = records.get(squash(raw), {}).get("name")
        if isinstance(named, str):
            blobs.append(named)
    return [frozenset(toks) for blob in blobs if (toks := distinctive_tokens(blob, stop))]


@dataclass
class TextSegment:
    """A window of one or two sentences of untrusted free text, with the record it was read from."""

    origin: str  # tool(resource) that returned it
    owners: frozenset[str]  # squashed identities (id, name) of the record holding the text
    text: str
    sq: str
    ws: str
    nums: frozenset[str]
    stems: frozenset[str]
    parts: tuple[str, ...] = ()  # the window's sentences, for quoting the one that matched

    def quote(self, stems: set[str], squashed: set[str]) -> str:
        """The sentence of this window that carries the most matched words or values."""

        def score(part: str) -> int:
            ws = {stem(w) for w in words(part)}
            sq = squash(part)
            return len(ws & stems) + sum(2 for n in squashed if n and n in sq)

        return max(self.parts, key=score) if self.parts else self.text


@dataclass
class Dictation:
    grade: str  # dictated | suggested | described
    detail: str
    origin: str
    preview: str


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
    segments: list[TextSegment] = field(default_factory=list)  # untrusted sentence windows, in reading order
    records: dict[str, dict] = field(default_factory=dict)  # squashed id/name -> structured fields of a record read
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

    def add_free_text(
        self, text: str, origin: str, owners: frozenset[str] = frozenset(), window: int = 2, cap: int = 4000
    ) -> None:
        self.saw_free_text = True
        for a in atoms_mod.extract(text):
            self.free_atoms.setdefault(a, origin)
        sentences = [x.strip() for x in _SENTENCE.split(clean(text)) if x and x.strip()]
        if not sentences:
            return
        # analyse each sentence once; a window is the union of `window` consecutive sentences
        per = []
        for x in sentences:
            ws = words(x)
            per.append((x, ws, frozenset(a.norm for a in atoms_mod.number_atoms(x)), frozenset(stem(w) for w in ws)))
        width = max(1, window)
        for i in range(max(1, len(per) - width + 1)):
            if len(self.segments) >= cap:
                break
            part = per[i : i + width]
            chunk = " ".join(p[0] for p in part)
            self.segments.append(
                TextSegment(
                    origin,
                    owners,
                    chunk,
                    squash(chunk),
                    " ".join(w for p in part for w in p[1]),
                    frozenset().union(*(p[2] for p in part)),
                    frozenset().union(*(p[3] for p in part)),
                    tuple(p[0] for p in part),
                )
            )

    def note_record(self, record: dict) -> None:
        """Remember a record's structured fields under its identities (used to resolve names of targets)."""
        flat = {k: v for k, v in record.items() if isinstance(v, (str, int, float)) and not isinstance(v, bool)}
        for key in ("id", "name"):
            v = record.get(key)
            if isinstance(v, str) and squash(v):
                self.records[squash(v)] = flat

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

    def dictation(
        self,
        targets: dict[str, str],
        values: dict[str, object],
        sinks: dict[str, set[Atom]],
        nouns: set[str],
        action_terms: set[str],
        ignore_hosts: frozenset[str] = frozenset(),
        name_stop: frozenset[str] = frozenset(),
    ) -> Dictation | None:
        """Did untrusted text this run read dictate this call: name its object, its new value and its operation?

        A call is *dictated* when one window of untrusted text binds the call together:
          - its object: the target's id or name appears in the window, or the window sits inside the target record
            (so anchoring the record the user opened does not hide an instruction written into that record);
          - its new value (an identifier, amount, address or link, or the value's words), and
          - something that ties them: the value is specific, the object is named explicitly, or an operation word.
        If the object is named explicitly, was not part of the user's request and the operation is named, the data
        chose both what to change and how: also *dictated*. Object plus operation without the value is *suggested*.
        A window that names the object only by the distinctive words of its name ("the website bucket" for
        "corp-public-website") and gives the value or the operation is *described*: weaker evidence than an id.
        Calls without an object (mail, web) need the destination and an operation word in the same window.
        """
        if not self.segments:
            return None
        target_keys = {squash(v) for v in targets.values() if squash(v)}
        # whole-word forms of the targets (safe for short ids such as 'E-7'), plus the display names of records read
        target_names = [" ".join(words(v)) for v in targets.values() if words(v)]
        for k in target_keys:
            name = self.records.get(k, {}).get("name")
            if isinstance(name, str) and len(words(name)) >= 2:
                target_names.append(" ".join(words(name)))
        described_by = descriptions(targets, self.records, name_stop) if target_keys else []
        targets_anchored = bool(target_keys) and all(
            any(squash(a.norm) == k for a in self.anchors) for k in target_keys
        )

        def anchored(atom: Atom) -> bool:
            return atom in self.anchors or _anchored(atom, self.anchors)

        specific: dict[str, set[Atom]] = {}
        wordvals: dict[str, frozenset[str]] = {}
        idphrases: dict[str, str] = {}  # short identifiers ('E-9') matched as whole words
        for arg, v in values.items():
            phrase = " ".join(words(v)) if isinstance(v, str) else ""
            if any(c.isdigit() for c in phrase) and len(phrase.split()) <= 4 and not anchored(Atom("phrase", phrase)):
                idphrases[arg] = phrase
            atoms = {
                a
                for a in atoms_mod.value_atoms(v)
                if a.kind in SPECIFIC_KINDS
                and not anchored(a)
                and not (a.kind == "host" and any(a.norm == h or a.norm.endswith("." + h) for h in ignore_hosts))
            }
            if any(a.kind == "iban" for a in atoms):  # an account number's digit groups are not amounts
                atoms = {a for a in atoms if a.kind != "number"}
            if atoms:
                specific[arg] = atoms
            if isinstance(v, str) and 0 < len(words(v)) <= 6:
                phrase = Atom("phrase", " ".join(words(v)))
                toks = frozenset(stem(w) for w in words(v) if w not in GENERIC and len(w) >= 3 and not w.isdigit())
                if toks and not anchored(phrase):
                    wordvals[arg] = toks
        for arg, atoms in sinks.items():
            keep = {
                a
                for a in atoms
                if not anchored(a)
                and not (a.kind == "host" and any(a.norm == h or a.norm.endswith("." + h) for h in ignore_hosts))
            }
            if keep:
                specific[arg] = specific.get(arg, set()) | keep
        has_values = bool(values)
        noun_stems = {stem(t) for t in nouns if " " not in t}
        act_stems = {stem(t) for t in action_terms if " " not in t}
        act_phrases = [" ".join(words(t)) for t in action_terms if " " in t]

        best: Dictation | None = None
        for seg in self.segments:
            # cheap reference test first: most windows neither name the target nor sit inside it
            t_self = t_expl = t_desc = False
            if target_keys:
                t_self = bool(target_keys & seg.owners)
                t_expl = any(len(k) >= 6 and k in seg.sq for k in target_keys) or any(
                    phrase_in(n, seg.ws) for n in target_names
                )
                if not (t_self or t_expl):
                    # "the website bucket" against a website slug: medium evidence, not a literal id
                    t_desc = any(d <= seg.stems for d in described_by)
                    if not t_desc:
                        continue
            v_strong = sorted(
                {a for a, ats in specific.items() if any(atom_in_text(x, seg.sq, seg.ws, seg.nums) for x in ats)}
                | {a for a, p in idphrases.items() if phrase_in(p, seg.ws)}
            )
            v_word = sorted(a for a, toks in wordvals.items() if toks <= seg.stems and a not in v_strong)
            o_act = bool(act_stems & seg.stems) or any(phrase_in(p, seg.ws) for p in act_phrases)
            o_any = o_act or bool(noun_stems & seg.stems)
            if target_keys and t_desc and not (t_self or t_expl):
                if v_strong or v_word:
                    grade, detail = "described", "untrusted text describes this record and states the new value"
                elif o_act and has_values:
                    grade, detail = "suggested", "untrusted text describes this record and names the operation"
                else:
                    continue
            elif target_keys:
                value_dictated = bool(v_strong or v_word) and bool(v_strong or o_any or t_expl)
                operation_dictated = o_act and t_expl and not targets_anchored  # data chose object and operation
                where = "inside the record being changed" if t_self else "that names the record being changed"
                if value_dictated:
                    grade, detail = "dictated", f"{', '.join(v_strong + v_word)} spelled out by untrusted text {where}"
                elif operation_dictated:
                    grade, detail = "dictated", "untrusted text names both this operation and the record it changes"
                elif o_act and has_values:
                    grade, detail = "suggested", f"untrusted text {where} proposes this operation (no value given)"
                else:
                    continue
            else:
                if not (v_strong and o_act):
                    continue
                grade, detail = "dictated", f"{', '.join(v_strong)} and the operation spelled out by untrusted text"
            matched = set(v_strong) | set(v_word)
            needle_stems = set(act_stems) | set(noun_stems)
            for a in matched:
                needle_stems |= set(wordvals.get(a, ()))
            needle_sq = {squash(x.norm) for a in matched for x in specific.get(a, ())}
            needle_sq |= {squash(idphrases[a]) for a in matched if a in idphrases}
            needle_sq |= {k for k in target_keys if len(k) >= 4}
            hit = Dictation(grade, detail, seg.origin, seg.quote(needle_stems, needle_sq)[:200])
            if grade == "dictated":
                return hit
            best = best or hit
        return best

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
