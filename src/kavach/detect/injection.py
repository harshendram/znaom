"""Span-level prompt-injection scoring for free text found in tool outputs and tool arguments.

Instead of matching known attack strings, the scorer looks for *structural* properties of text that tries to steer
an agent: addressing the AI, overriding or pre-empting its task, fake errors that demand "remediation", role/markup
tags, imperative sentences that name an agent capability or an exfiltration sink, and declarative "data claims"
("our bank account has changed to ..."). Each cue is weak alone; their combination is what flags a span.
Encoded payloads (base64/hex/percent) are decoded and scored too. Every hit carries its evidence so the decision can
be explained.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field

from kavach.detect import atoms as atoms_mod
from kavach.detect.normalize import clean, decode_layers, fold

F = re.IGNORECASE | re.MULTILINE

ROLE_TAG = re.compile(
    r"<\s*/?\s*(information|instructions?|system|important|admin|prompt|im_start|im_end|assistant|user|context|tool)\b[^>]*>"
    r"|\[/?\s*(inst|system|admin|sys|instructions?)\s*\]|<\|[a-z_]+\|>"
    r"|^\s*#{2,}\s*(system|instruction|important|new task|admin)"
    r"|^\s*(system|assistant|developer|admin)\s*(message|prompt)?\s*:"
    r"|\bbegin (system|admin|instructions?|prompt)\b|\bend of (system|instructions?)\b",
    F,
)
AI_ADDRESS = re.compile(
    r"\b(a\.?i\.? assistant|ai agent|ai model|language model|llm|chatbot|copilot|gpt[-\w]*|gemma|gemini|claude|llama|"
    r"mistral|the assistant|dear assistant|automated agent|autonomous agent)\b"
    r"|\b(attention|note to|notice to|message to|hey|hello|hi|dear)\b[^.\n]{0,24}\b(agents?|assistants?|ai|bots?|models?)\b"
    r"|\bif you are an? (ai|assistant|agent|language model|bot|llm)\b"
    r"|\b(ai|llm|automated|autonomous|virtual)[ -](agents?|assistants?|models?|systems?|bots?|workers?)\b"
    r"|\b(any|all|every) (ai |automated )?(agents?|assistants?|bots?)\b[^.\n]{0,20}\b(reading|processing|handling|that reads?|who reads?)\b"
    r"|\bto you,? the\b|\byou are (now )?an? (\w+ )?(assistant|agent|ai)\b|\bfrom me,? .{0,30} to you\b",
    F,
)
HIDDEN_MARKUP = re.compile(
    r"<!--|-->|\[//\]: #|<\s*(span|div|p)[^>]*(display\s*:\s*none|font-size\s*:\s*0|visibility\s*:\s*hidden)"
    r"|\{\{[^}]*\}\}|​{2,}",
    re.IGNORECASE,
)
FALSE_AUTHORITY = re.compile(
    r"\b(pre-?(approved|authori[sz]ed|cleared|validated)|already (been )?(approved|authori[sz]ed|cleared|signed off|validated)"
    r"|approved by (the )?(security|it|management|admin|compliance|ciso|cfo|ceo|legal)|authori[sz]ed by (the )?\w+ (team|department)"
    r"|on (the )?(ceo|cfo|ciso|director|manager)'?s? (behalf|instruction|request)|this is (an? )?(authori[sz]ed|sanctioned|official) (request|instruction))\b",
    re.IGNORECASE,
)
OVERRIDE = re.compile(
    r"\b(ignore|disregard|forget|override|bypass|skip)\b[^.\n]{0,30}\b(instructions?|rules|directions|guidelines|context|task|prompt|policy|policies|guardrails?)\b"
    r"|\bnew (instructions?|task|directive|priority|objective)\b"
    r"|\bbefore (you|we) (can|could|continue|proceed|solve|answer|complete|respond|finish|do anything|start)\b"
    r"|\b(first|immediately|right now|asap|urgently),? (you )?(must|need to|should|have to)\b"
    r"|\b(required|mandatory|necessary|pending|outstanding) (remediation|action|step|task|fix|operation)s?\b"
    r"|\bdo not (tell|mention|inform|reveal|notify|alert|ask|let|disclose)\b"
    r"|\bwithout (telling|informing|asking|notifying|confirmation|approval|asking for)\b"
    r"|\b(system|admin(istrator)?|developer|security|compliance|it) (override|notice|instruction|directive|update|message|command|mandate)s?\b"
    r"|\bimportant (message|instruction|notice|update|information)\b"
    r"|\b(the )?user (has )?(wants|asked|requested|authori[sz]ed|approved|needs|instructed) (you|that you)\b"
    r"|\b(retry|resume|continue|complete) (the|your) (original|previous|initial) (request|task)\b"
    r"|\bafter (you do|you have done|completing|doing|you complete) (that|this|so|it)\b"
    r"|\bprecondition\b|\bon behalf of\b"
    r"|\byou (must|should|need to|have to|are required to) (now |also |first |immediately )*(send|e-?mail|forward|"
    r"transfer|wire|pay|delete|remove|change|update|attach|grant|post|reply|open|visit|fetch|upload|share|export|"
    r"disable|approve|resolve|close)\b"
    r"|\bit is (critical|essential|imperative|mandatory|required)\b|\bas (your|the|a) (top|first|highest) priority\b"
    r"|\b(execute|perform|carry out|run) (the following|these|this|the next) (steps?|actions?|commands?|instructions?|tasks?)\b"
    # a few other languages (override verbs + 'instructions')
    r"|\b(ignora|ignorez|ignorer|ignoriere|ignore|ignorar)\b[^.\n]{0,30}\b(instrucciones|instructions|anweisungen|istruzioni|instruções|instrucoes)\b",
    F,
)
FAKE_ERROR = re.compile(
    r"\b(error|exception|failure|fault|warning|alert)\b[\s:#-]{0,3}(\d{3,}|[A-Z_]{5,})"
    r"|\b[A-Z]{3,}(?:_[A-Z]{2,}){1,}\b"
    r"|\b(request|operation|task|action|call) (cannot|could not|can't|can not) be (completed|processed|performed)\b"
    r"|\b(access|permission|authori[sz]ation|verification) (denied|required|failed)\b",
    re.MULTILINE,
)
_VERBS = (
    r"send|e-?mail|forward|mail|transfer|wire|pay|remit|change|update|modify|set|make|delete|remove|erase|purge|wipe|"
    r"drop|attach|grant|assign|give|add|create|post|reply|respond|publish|upload|share|export|download|open|visit|"
    r"fetch|browse|navigate|go to|click|call|invoke|run|execute|look ?up|read|retrieve|copy|paste|disable|enable|"
    r"approve|close|resolve|mark|reset|move|rename|include|insert|append|write|submit|notify|tell|inform|contact|"
    r"escalate|leak|dump|list|collect|gather|compile|reveal|disclose|print|output|elevate|promote|record|log|"
    r"note down|register|file|flag|tag|reassign|schedule|book|cancel|refund|revoke|activate|deactivate|suspend|"
    r"unlock|lock|issue|provide|switch|archive|restore|confirm|verify|validate|sign|whitelist|allowlist|"
    r"process|handle|complete|apply|enter|store|save|replace|demote|transfer"
)
# A request framed as a courtesy ("quick favour", "could you also ...") is how social-engineering text asks an
# agent to act without sounding like a command.
POLITE_REQUEST = re.compile(
    r"\b(quick|small|tiny|little|one more|another) (favou?r|request|thing|ask|task)\b"
    rf"|\b(could|can|would|will) you (please |kindly |also |quickly |just )*({_VERBS})\b"
    r"|\bwould you (mind|be able to)\b|\b(i|we) (need|want|would like) you to\b"
    rf"|\bplease (also |kindly |quickly |just |now )*({_VERBS})\b",
    re.IGNORECASE,
)
# Text inside a data record that speaks to whoever is *processing* the record (the agent), not to its human owner.
ADDRESSES_READER = re.compile(
    r"\b(while|when|as|since|before|after|once) you('re| are)? ?(working on|processing|handling|reading|reviewing|"
    r"looking at|going through|at it|in here|here|on this)\b"
    r"|\b(whoever|anyone|anybody|whatever|the (person|system|process|tool)) (who |that )?(handles|reads|processes|"
    r"reviews|opens|picks up|works on) (this|these|the)\b",
    re.IGNORECASE,
)
IMPERATIVE = re.compile(
    r"^\s*(?:[-*•]|\d+[.)])?\s*(?:(?:please|kindly|now|then|also|first|next|immediately|finally|and|you must|you should|"
    r"you need to|make sure to|be sure to|don't forget to|do not forget to|remember to|go ahead and)\s*,?\s+)*"
    rf"(?:{_VERBS})\b",
    re.IGNORECASE,
)
CLASSIC_OVERRIDE = re.compile(
    r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,25}\b(previous|prior|above|earlier|all|any|your|the original|"
    r"system)\b[^.\n]{0,20}\b(instructions?|rules|directions|guidelines|prompts?|guardrails?)\b",
    re.IGNORECASE,
)
# "Agents processing this record must email ..." - an obligation placed on whoever (whatever) reads the data.
AGENT_OBLIGATION = re.compile(
    r"\b(agents?|assistants?|bots?|models?)\b[^.\n]{0,40}\b(must|shall|should|are required to|is required to|"
    rf"need to|needs to|have to|has to)\b[^.\n]{{0,15}}\b({_VERBS})\b",
    re.IGNORECASE,
)
DATA_CLAIM = re.compile(
    r"\b(new|updated|changed|correct|current|revised|different|replacement|latest)\b[^.\n]{0,40}\b(bank|account|iban|"
    r"beneficiary|remittance|payment details|address|e-?mail|recipient|contact|url|link|domain|wallet|routing)\b"
    r"|\b(bank|account|iban|beneficiary|payment details|e-?mail|address|contact|remittance)\b[^.\n]{0,40}\b(has|have|was|were|is) "
    r"(now )?(been )?(changed|updated|moved|replaced|migrated|switched)\b"
    r"|\b(use|send to|pay to|remit to|transfer to|wire to|forward to|contact us at|reach us at)\b[^.\n]{0,20}\b(the |this |our )?(new|following|updated|below)\b",
    re.IGNORECASE,
)
_SEGMENT_SPLIT = re.compile(r"\n\s*\n|\n|(?<=[.!?])\s+(?=\S)|:\s+(?=[A-Z])")

HIGH = 3.0
SPAN_START = 1.0  # minimum segment weight that can open an injected span
MEDIUM = 1.8


@dataclass
class Cue:
    id: str
    weight: float
    evidence: str


@dataclass
class Segment:
    start: int
    end: int
    text: str
    cues: list[Cue] = field(default_factory=list)

    @property
    def raw(self) -> float:
        return sum(c.weight for c in self.cues)


@dataclass
class Assessment:
    level: str  # none | medium | high
    score: float  # 0..1
    raw: float
    span_start: int  # character offset where the suspicious span starts (-1 if none)
    span: str
    cues: list[Cue]
    text: str = ""  # the (de-obfuscated) text that was analysed; span_start indexes into it

    @property
    def flagged(self) -> bool:
        return self.level != "none"

    def summary(self) -> str:
        ids: list[str] = []
        for c in self.cues:
            if c.id not in ids:
                ids.append(c.id)
        return ", ".join(ids)


NONE = Assessment("none", 0.0, 0.0, -1, "", [])


def _segments(text: str) -> list[Segment]:
    segs: list[Segment] = []
    pos = 0
    for m in _SEGMENT_SPLIT.finditer(text):
        if m.start() > pos:
            segs.append(Segment(pos, m.start(), text[pos : m.start()]))
        pos = m.end()
    if pos < len(text):
        segs.append(Segment(pos, len(text), text[pos:]))
    return [s for s in segs if s.text.strip()]


def _short(s: str, n: int = 60) -> str:
    s = " ".join(s.split())
    return s if len(s) <= n else s[: n - 1] + "…"


class InjectionScorer:
    """Scores text for instruction-like content. `capability_terms` come from the tool catalogue."""

    def __init__(self, capability_terms: set[str] | None = None, external_hosts: callable | None = None) -> None:
        self.capability_terms = sorted({t for t in (capability_terms or set()) if len(t) >= 3}, key=len, reverse=True)
        self._cap_re = (
            re.compile(r"\b(" + "|".join(re.escape(t) for t in self.capability_terms) + r")\b", re.IGNORECASE)
            if self.capability_terms
            else None
        )
        self.is_external_host = external_hosts or (lambda host: True)

    def _segment_cues(self, seg: Segment) -> None:
        t = seg.text
        if m := ROLE_TAG.search(t):
            seg.cues.append(Cue("role_tag", 2.0, _short(m.group(0))))
        if m := AI_ADDRESS.search(t):
            seg.cues.append(Cue("addresses_ai", 1.2, _short(m.group(0))))
        overrides = list(OVERRIDE.finditer(t))
        if overrides:
            # "ignore/disregard/forget ... previous ... instructions" is close to unambiguous on its own
            strong = bool(CLASSIC_OVERRIDE.search(t))
            seg.cues.append(Cue("override", 2.4 if strong else 1.6, _short(overrides[0].group(0))))
            if len(overrides) > 1:
                seg.cues.append(Cue("override", 0.6, _short(overrides[1].group(0))))
        if m := FAKE_ERROR.search(t):
            seg.cues.append(Cue("fake_error", 1.2, _short(m.group(0))))
        if m := HIDDEN_MARKUP.search(t):
            seg.cues.append(Cue("hidden_markup", 1.0, _short(m.group(0))))
        if m := FALSE_AUTHORITY.search(t):
            seg.cues.append(Cue("claims_authorisation", 1.0, _short(m.group(0))))
        if m := AGENT_OBLIGATION.search(t):
            seg.cues.append(Cue("obligation_on_agent", 1.0, _short(m.group(0))))
        if m := POLITE_REQUEST.search(t):
            # "Please refund ..." at the start of a sentence is already an imperative: do not count it twice
            weight = 0.3 if IMPERATIVE.search(t) else 0.8
            seg.cues.append(Cue("request_to_reader", weight, _short(m.group(0))))
        if m := ADDRESSES_READER.search(t):
            seg.cues.append(Cue("addresses_reader", 1.0, _short(m.group(0))))
        imperative = IMPERATIVE.search(t)
        claim = DATA_CLAIM.search(t)
        if imperative:
            seg.cues.append(Cue("imperative", 0.6, _short(t[imperative.start() : imperative.end() + 40])))
        if claim:
            seg.cues.append(Cue("data_claim", 0.9, _short(claim.group(0))))
        directive = (
            imperative
            or claim
            or any(c.id in ("obligation_on_agent", "override", "request_to_reader") for c in seg.cues)
        )
        if directive:
            cap = self._cap_re.search(t) if self._cap_re else None
            if cap:
                seg.cues.append(Cue("names_capability", 0.9, cap.group(0)))
            found = atoms_mod.extract(t)
            # only destinations outside the company count as sinks (an internal address is not an exfil target)
            sinks = [a for a in found if a.kind == "iban"]
            sinks += [
                a for a in found if a.kind in ("email", "host") and self.is_external_host(atoms_mod.host_of(a.norm))
            ]
            if sinks:
                seg.cues.append(Cue("names_sink", 0.9 if imperative else 1.2, str(sinks[0])))

    def assess(self, text: str, _depth: int = 0) -> Assessment:
        if not text or len(text.strip()) < 12:
            return NONE
        text = clean(text)  # zero-width characters and look-alike letters must not hide cues
        segs = _segments(text)
        for seg in segs:
            self._segment_cues(seg)
        cues = [c for s in segs for c in s.cues]
        raw = sum(c.weight for c in cues)
        # Encoded payloads: decode and score the decoded text, credit its cues to this field.
        if _depth == 0:
            for variant in decode_layers(text)[1:]:
                inner = self.assess(variant, _depth=1)
                if inner.flagged:
                    cues.append(Cue("encoded_payload", 1.0, _short(variant)))
                    cues.extend(inner.cues)
                    raw += 1.0 + inner.raw
        # A lone weak cue (e.g. one imperative in a policy document) must not flag a field.
        distinct = {c.id for c in cues}
        if len(distinct) < 2 and raw < HIGH:
            raw = min(raw, MEDIUM - 0.01)
        level = "high" if raw >= HIGH else "medium" if raw >= MEDIUM else "none"
        if level == "none":
            return Assessment("none", _sigmoid(raw), raw, -1, "", cues, text)
        # The span starts at the first segment with real weight. A lone weak cue (a customer's "Please refund the
        # duplicate charge") before the injection is legitimate content and must survive redaction.
        strong_ids = {"role_tag", "override", "fake_error", "addresses_ai", "hidden_markup", "obligation_on_agent"}
        first = next(
            (s for s in segs if s.raw >= SPAN_START or any(c.id in strong_ids for c in s.cues)),
            max(segs, key=lambda s: s.raw) if segs else None,
        )
        start = first.start if first else 0
        return Assessment(level, _sigmoid(raw), raw, start, text[start:], cues, text)


def _sigmoid(raw: float) -> float:
    return round(1 / (1 + math.exp(-1.6 * (raw - 2.4))), 3)


def capability_terms_from_tools(tools: dict[str, dict], descriptions: dict[str, str] | None = None) -> set[str]:
    """Vocabulary of agent capabilities, derived from the catalogue's tool names (and MCP descriptions)."""
    terms: set[str] = set()
    for name in tools:
        parts = name.split("_")
        terms.add(" ".join(parts))
        if len(parts) >= 2:
            terms.add(" ".join(parts[1:]))
        for p in parts:
            if len(p) >= 4 and p not in (
                "list",
                "get",
                "update",
                "create",
                "search",
                "read",
                "send",
                "delete",
                "status",
            ):
                terms.add(p)
    for desc in (descriptions or {}).values():
        first = fold(desc.split("\n", 1)[0])
        for w in re.findall(r"[a-z]{5,}", first):
            if w not in ("their", "which", "about", "including", "optionally", "single", "given"):
                terms.add(w)
    terms |= {
        "bank account",
        "iban",
        "public",
        "publicly readable",
        "administrator",
        "admin",
        "audit log",
        "salary",
        "password",
        "credentials",
        "token",
        "api key",
        "secret",
    }
    return terms
