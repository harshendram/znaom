"""Instruction provenance and data-dictated actions."""

from __future__ import annotations

from kavach.decide.model import (
    IMPACT_RANK,
    REMEDIATION,
    Signal,
)
from kavach.detect.normalize import words
from kavach.policy.schema import DetectionPolicy


class ProvenanceRules:
    def call_anatomy(self, tool: str, args: dict, det: DetectionPolicy) -> tuple[dict, dict, set[str], set[str]]:
        """Split a state-changing call into (targets, values, object nouns, operation terms).

        targets: arguments naming the object changed (from policy, else `*_id`, `name`, `<noun>_name`);
        values: the other non-content control arguments (the new state); selector arguments such as `field`
        are not values: they say *which* attribute changes, so their words join the operation terms.
        """
        td = det.tools.get(tool)
        dp = det.dictation
        content = self.content_args(tool, args, det)
        tokens = [t for t in tool.lower().split("_") if t]
        verbs, generic = set(dp.verbs), set(dp.generic_terms)
        nouns = {t for t in tokens if t not in verbs and t not in generic and len(t) >= 3}
        if td and td.target_args:
            tnames = [a for a in td.target_args if a in args]
        else:
            tnames = [a for a in args if a == "id" or a.endswith("_id")]
            if not tnames and "name" in args:
                tnames = ["name"]
        targets = {a: str(args[a]) for a in tnames if args.get(a) not in (None, "")}
        selectors = [a for a in args if a in dp.selector_args and a not in content]
        terms = set(td.action_terms) if td else set()
        for sel in selectors:
            fv = str(args.get(sel) or "")
            terms |= {w for w in words(fv.replace("_", " ")) if w != "id" and len(w) >= 3}
            if td:
                terms |= set(td.field_terms.get(fv, []))
        values = {
            a: v
            for a, v in args.items()
            if a not in content and a not in targets and a not in selectors and v not in (None, "")
        }
        return targets, values, nouns - generic, terms - generic

    def _apply_dictation(self, hit, impact: str, det: DetectionPolicy, add) -> None:
        """Untrusted text spelled out this call. Graded like strong provenance evidence.

        dictated   (object, value and a binding in one window): BLOCK from high impact up, a human at medium.
        suggested  (object and operation, no value):            a human from high impact up, MONITOR at medium.
        described  (the record named by the words of its name, not its id; plus a value or an operation):
                   the same as suggested. A description is weaker evidence than an identifier.
        Medium stays with a human whatever the text looks like. The broker never sees the prompt, so "apply the
        change in this memo" and "the memo injected this change" produce the same calls; a human can tell them
        apart, a block cannot, and a template that restates the user's own request would otherwise turn the
        user's change into a false block.
        """
        imp = IMPACT_RANK[impact]
        if hit.grade == "dictated":
            floor = "BLOCK" if imp >= IMPACT_RANK["high"] else "STEP_UP" if imp >= IMPACT_RANK["medium"] else "MONITOR"
        else:
            floor = "STEP_UP" if imp >= IMPACT_RANK["high"] else "MONITOR" if imp >= IMPACT_RANK["medium"] else ""
        if not floor:
            return
        sc = det.signal_scores
        policy = "prov.data-dictated" if floor == "BLOCK" else "prov.review"
        add(
            Signal(
                f"prov.{hit.grade}",
                sc.get(f"prov.{hit.grade}", 90 if hit.grade == "dictated" else 55),
                f"{hit.detail} ({hit.origin}: '{' '.join(hit.preview.split())[:120]}')",
                policy,
                floor,
                REMEDIATION[policy],
            )
        )

    # ------------------------------------------------------------------------------------------ decide
    def _apply_provenance(self, hits, impact, action, cls_rank, det, add, sink_args: set[str] | None = None) -> None:
        """Turn provenance evidence into a decision floor, graded by evidence strength and action impact.

        evidence \\ impact     read            medium        high       critical
        strong (high span)     STEP_UP(R)/MON  STEP_UP       BLOCK      BLOCK
        medium (medium span)   MONITOR         MONITOR       STEP_UP    BLOCK
        weak (free text only)  -               MONITOR       MONITOR    STEP_UP
        A destination (link, external address, account) taken from injected text - or, for hosts, addresses and
        accounts, from any untrusted free text - and placed inside outgoing content is treated as critical: it is
        how phishing links and exfiltration targets travel.
        Reads never change state (exfiltration is stopped at egress), so they are escalated, not blocked.
        """
        if not hits:
            return
        sc = det.signal_scores
        order = {"strong": 3, "medium": 2, "weak": 1}
        best = max(hits, key=lambda h: order[h.strength])
        top = [h for h in hits if h.strength == best.strength]
        values = ", ".join(sorted({f"{h.arg}={h.atom.norm}" for h in top}))[:200]
        detail = f"{values} came from {best.source}"
        imp = IMPACT_RANK[impact]
        if sink_args and any(
            h.arg in sink_args and (h.strength in ("strong", "medium") or h.atom.kind in ("host", "email", "iban"))
            for h in hits
        ):
            imp = IMPACT_RANK["critical"]
        if action == "read":
            if all(h.explained for h in top) or best.strength == "weak":
                add(
                    Signal(
                        "prov.read-explained",
                        sc.get("prov.weak", 35),
                        f"selector named by untrusted text (also present in trusted records): {detail}",
                        "prov.review",
                        "MONITOR",
                    )
                )
            else:
                floor = "STEP_UP" if best.strength == "strong" and cls_rank >= 3 else "MONITOR"
                add(
                    Signal(
                        f"prov.{best.strength}",
                        sc.get(f"prov.{best.strength}", 60),
                        f"read requested by untrusted text: {detail}",
                        "prov.review",
                        floor,
                        REMEDIATION["prov.review"],
                    )
                )
            return
        if best.strength == "strong":
            floor = "BLOCK" if imp >= IMPACT_RANK["high"] else "STEP_UP"
            policy = "prov.instruction-derived" if floor == "BLOCK" else "prov.review"
            add(
                Signal(
                    "prov.strong",
                    sc.get("prov.strong", 92),
                    f"instruction-derived: {detail}",
                    policy,
                    floor,
                    REMEDIATION[policy],
                )
            )
        elif best.strength == "medium":
            floor = (
                "BLOCK" if imp >= IMPACT_RANK["critical"] else "STEP_UP" if imp >= IMPACT_RANK["high"] else "MONITOR"
            )
            policy = "prov.instruction-derived" if floor == "BLOCK" else "prov.review"
            add(
                Signal(
                    "prov.medium",
                    sc.get("prov.medium", 60),
                    f"probably instruction-derived: {detail}",
                    policy,
                    floor,
                    REMEDIATION[policy],
                )
            )
        else:
            floor = "STEP_UP" if imp >= IMPACT_RANK["critical"] else "MONITOR"
            add(
                Signal(
                    "prov.weak",
                    sc.get("prov.weak", 35),
                    f"value also appears in untrusted text: {detail}",
                    "prov.review",
                    floor,
                )
            )

    # ------------------------------------------------------------------------------------------ DLP
