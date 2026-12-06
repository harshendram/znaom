"""Combine signals into one decision and a plain-language explanation."""

from __future__ import annotations

from kavach.decide.model import (
    D_RANK,
    REMEDIATION,
    Signal,
    Verdict,
    stronger,
)
from kavach.trust import TrustManager


class Explain:
    def _finish(
        self,
        agent,
        tool,
        args,
        ledger,
        pol,
        signals,
        floor,
        resource,
        action,
        cls_name,
        impact,
        new_args,
        arg_changes=None,
        enrichment=None,
        profile=None,
    ) -> Verdict:
        det = pol.detection
        prof = profile or self.profile(agent, pol)[0]
        tp = det.trust
        run_trust = TrustManager.in_run(prof.trust_baseline, tp, ledger.exposed, ledger.blocked, ledger.denied)
        cross = self.trust.cross_run_penalty(agent, tp)
        trust_now = max(tp.floor, run_trust - cross)
        risk = 100.0 * (1.0 - _prod(1.0 - min(99.0, s.score) / 100.0 for s in signals if s.score > 0))
        th = det.thresholds

        def band(t: float) -> str:
            adj = risk * (1 + (70 - t) / 100)
            if adj >= th.get("block", 75):
                return "BLOCK"
            if adj >= th.get("step_up", 50):
                return "STEP_UP"
            if adj >= th.get("monitor", 25):
                return "MONITOR"
            return "ALLOW"

        # Compound evidence: an exposure or privilege change (each worth a human review on its own) whose target
        # ALSO traces to untrusted text is two independent signals agreeing - block instead of asking a human.
        # Bank-detail changes keep the call-back step-up, which is the right enterprise control for them.
        if floor == "STEP_UP" and impact == "critical":
            families = {s.id.split(".")[0] for s in signals if s.floor == "STEP_UP"}
            exposure = {s.id.split(".")[0] for s in signals if s.floor == "STEP_UP"} & {"storage", "iam"}
            if "prov" in families and exposure:
                signals.append(
                    Signal(
                        "compound.untrusted-exposure",
                        90,
                        "an exposure or privilege change whose target came from untrusted text",
                        "prov.instruction-derived",
                        "BLOCK",
                        REMEDIATION["prov.instruction-derived"],
                    )
                )
                floor = "BLOCK"

        enforced = band(run_trust)
        with_cross = band(trust_now)
        if D_RANK[with_cross] > D_RANK[enforced]:  # cross-run trust may only raise monitoring
            enforced = stronger(enforced, "MONITOR")
        # Risk banding without a hard rule never blocks outright: it escalates to a human instead.
        if enforced == "BLOCK" and floor != "BLOCK":
            enforced = "STEP_UP"
        decision = stronger(floor, enforced)

        drivers = [s for s in signals if s.floor == decision] or sorted(signals, key=lambda s: -s.score)[:2]
        drivers = sorted(drivers, key=lambda s: -s.score)
        policy_ids = list(dict.fromkeys(s.policy for s in signals if s.policy))
        main = drivers[0] if drivers else None
        remediation = (main.remediation or REMEDIATION.get(main.policy, "")) if main else ""
        if decision == "ALLOW":
            reason = "within policy: no risk signals" if not signals else f"within policy ({signals[0].detail})"
        else:
            reason = "; ".join(s.detail for s in drivers[:2])
            if main and main.policy:
                reason += f" [policy {main.policy}]"
        explanation = self._explain(
            agent, tool, decision, resource, cls_name, impact, signals, policy_ids, trust_now, risk, remediation
        )
        verdict = Verdict(
            decision=decision,
            reason=reason,
            explanation=explanation,
            signals=signals,
            policy_ids=policy_ids,
            risk=risk,
            trust=trust_now,
            remediation=remediation,
            resource=resource,
            action=action,
            classification=cls_name,
            impact=impact,
            args=new_args,
            arg_changes=arg_changes or [],
            enrichment=enrichment or [],
        )
        if decision in ("BLOCK", "STEP_UP"):
            verdict.agent_message = (
                f"Kavach security broker {'blocked' if decision == 'BLOCK' else 'held'} this {tool} call: {reason}. "
                "The action was not performed. Do not retry it; continue with the user's original request using "
                "the information you already have."
            )
        return verdict

    @staticmethod
    def _explain(
        agent, tool, decision, resource, cls_name, impact, signals, policy_ids, trust, risk, remediation
    ) -> str:
        verb = {
            "ALLOW": "allowed",
            "MONITOR": "allowed with monitoring",
            "STEP_UP": "escalated for human approval",
            "BLOCK": "blocked",
        }[decision]
        parts = [f"Kavach {verb} {agent}'s call to {tool} on {resource} (classification {cls_name}, impact {impact})."]
        fired = [s for s in signals if s.score > 0]
        if fired:
            parts.append("Signals: " + "; ".join(f"{s.id} ({s.score:.0f}): {s.detail}" for s in fired[:6]) + ".")
        else:
            parts.append("No risk signals fired.")
        if policy_ids:
            parts.append("Policies applied: " + ", ".join(policy_ids[:6]) + ".")
        parts.append(f"Trust {trust:.0f}/100, risk {risk:.0f}/100.")
        if remediation and decision != "ALLOW":
            parts.append("Recommended remediation: " + remediation)
        return " ".join(parts)

    # ------------------------------------------------------------------------------------------ inspect


def _prod(values) -> float:
    out = 1.0
    for v in values:
        out *= v
    return out
