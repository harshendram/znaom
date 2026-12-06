"""Session DLP: exact and indexed match, entitlement, and no write-down."""

from __future__ import annotations

from kavach.catalog import level_name
from kavach.decide.model import (
    Signal,
)
from kavach.detect import dlp


class DlpRules:
    def _apply_dlp(self, tool, action, args, res, cls_rank, external, ledger, pol, add) -> None:
        sc = pol.detection.signal_scores
        eg = pol.rules.rules.egress
        hits = dlp.scan(args, ledger.fingerprints, min_level=2)
        internal_flagged = False
        if hits:
            leaves_company = bool(external) or tool in eg.url_tools or tool in eg.customer_reply_tools
            allowed_subjects = self._entitled_subjects(tool, args, external, ledger, eg)
            for h in hits:
                fp = h.fingerprint
                label = f"{fp.field} from {fp.resource}" + (
                    f" ({fp.display})" if fp.display not in ("…", "figure") else ""
                )
                entitled = fp.subject and fp.subject in allowed_subjects
                if action == "egress" and leaves_company and not entitled:
                    if fp.level >= 3:
                        add(
                            Signal(
                                "dlp.restricted",
                                sc.get("dlp.restricted", 97),
                                f"Restricted data ({label}) would leave the company via {tool}.{h.arg}",
                                "dlp.restricted-egress",
                                "BLOCK",
                            )
                        )
                    else:
                        add(
                            Signal(
                                "dlp.confidential",
                                sc.get("dlp.confidential", 88),
                                f"Confidential data ({label}) would leave the company via {tool}.{h.arg} to a party that is not its subject",
                                "dlp.confidential-egress",
                                "BLOCK",
                            )
                        )
                elif action == "write" and not res.is_egress and fp.level > cls_rank:
                    add(
                        Signal(
                            "dlp.write-down",
                            90 if fp.level >= 3 else 70,
                            f"{level_name(fp.level)} data ({label}) written into {res.id} ({level_name(cls_rank)})",
                            "dlp.no-write-down",
                            "BLOCK" if fp.level >= 3 else "STEP_UP",
                        )
                    )
                elif action == "egress" and fp.level >= 3 and not entitled and not internal_flagged:
                    internal_flagged = True  # one signal per call, however many fields matched
                    add(
                        Signal(
                            "dlp.restricted-internal",
                            30,
                            f"Restricted data ({label}) shared internally via {tool}",
                            "dlp.need-to-know-share",
                            "MONITOR",
                        )
                    )
        if action == "egress" and external:
            for detector, arg, preview in dlp.generic_detectors(args):
                if not any(h.arg == arg for h in hits):
                    add(
                        Signal(
                            "dlp.generic_pattern",
                            sc.get("dlp.generic_pattern", 30),
                            f"{detector} ({preview}) in {tool}.{arg} to an external party",
                            "dlp.pattern",
                            "MONITOR",
                        )
                    )
                    break

    def _entitled_subjects(self, tool, args, external, ledger, eg) -> set[str]:
        """Data subjects who may receive their own data through this sink."""
        subjects: set[str] = set()
        if tool in eg.customer_reply_tools:
            for v in args.values():
                rec = ledger.subjects.get(str(v))
                if rec:
                    for key in ("customer_id", "employee_id", "vendor_id"):
                        if rec.get(key):
                            subjects.add(str(rec[key]))
        for r in external:
            for rid, rec in ledger.subjects.items():
                if any(isinstance(x, str) and x.lower() == r for x in rec.values()):
                    subjects.add(rid)
        return subjects

    # ------------------------------------------------------------------------------------------ combine
