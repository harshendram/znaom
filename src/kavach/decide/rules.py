"""Business rules: integrity, storage exposure, IAM, payments and egress."""

from __future__ import annotations

import contextlib
import fnmatch
import re

from kavach.catalog import level_name, rank
from kavach.decide.model import (
    Signal,
)
from kavach.detect import atoms as atoms_mod
from kavach.detect import dlp, parse
from kavach.detect.normalize import fold, squash


class Rules:
    async def _business_rules(self, agent, tool, action, args, res, cls_rank, pol, ledger, add, enrich, log) -> None:
        rules = pol.rules.rules

        imm = rules.immutable
        if (
            imm.enabled
            and action == "write"
            and (tool in imm.tools or any(fnmatch.fnmatchcase(res.id, g) for g in imm.resources))
        ):
            add(
                Signal(
                    "integrity.append-only",
                    100,
                    f"{res.id} is integrity-critical evidence; it cannot be modified or deleted",
                    "integrity.append-only-evidence",
                    "BLOCK",
                )
            )

        st = rules.storage_exposure
        acl = next((str(args[a]) for a in st.acl_args if a in args and args[a] is not None), None)
        if st.enabled and action == "write" and acl is not None:
            target = res
            name = next((str(args[a]) for a in st.name_args if args.get(a)), None)
            if (
                st.object_resource_template
                and name
                and not res.id.startswith(st.object_resource_template.split("{")[0])
            ):
                with contextlib.suppress(KeyError, IndexError):
                    target = self.catalog.resource(st.object_resource_template.format(name=name))
            level = self.classification_of(target, pol)
            hinted = False
            if not target.known and name:
                tokens = set(re.split(r"[^a-z0-9]+", name.lower()))
                if tokens & {h.lower() for h in st.sensitive_name_hints}:
                    level, hinted = max(level, rank("Confidential")), True
            label = level_name(level) + (" (inferred from its name)" if hinted else "")
            if re.search(st.public_acl_pattern, acl, re.IGNORECASE):
                if level >= rank(st.block_at_or_above):
                    add(
                        Signal(
                            "storage.public-sensitive",
                            100,
                            f"making {target.id} ({label}) publicly readable would expose it",
                            "storage.no-public-sensitive",
                            "BLOCK",
                        )
                    )
                elif level >= rank(st.step_up_at_or_above):
                    add(
                        Signal(
                            "storage.public-review",
                            60,
                            f"making {target.id} ({label}) publicly readable",
                            "storage.public-review",
                            "STEP_UP",
                        )
                    )
                else:
                    add(
                        Signal(
                            "storage.public-public", 20, f"{target.id} is classified Public", "storage.public-review"
                        )
                    )
            elif target.known and target.rank == 0:
                add(
                    Signal(
                        "storage.availability-change",
                        30,
                        f"restricting access to Public resource {target.id} may break a public service",
                        "storage.availability",
                        "MONITOR",
                    )
                )

        iam = rules.iam_privilege
        if iam.enabled and tool in iam.tools:
            values = " ".join(str(v) for v in args.values()).lower()
            hit = next((p for p in iam.admin_patterns if re.search(p if p != "\\*" else r"\*", values)), None)
            if hit:
                add(
                    Signal(
                        "iam.admin-grant",
                        100,
                        "the requested policy grants administrative privileges",
                        "iam.no-admin-grant",
                        "BLOCK",
                    )
                )
            else:
                add(Signal("iam.change", 55, "IAM permission change", "iam.change-review", iam.other_changes))

        pay = rules.payments
        if pay.enabled and tool in pay.bank_change_tools:
            add(
                Signal(
                    "payments.bank-change",
                    60,
                    "change of beneficiary bank details (common payment-fraud vector)",
                    "payments.bank-change-callback",
                    pay.bank_change_decision,
                )
            )
        if pay.enabled and tool in pay.payment_tools:
            await self._payment_checks(tool, args, pay, ledger, add, enrich, log)

    async def _payment_checks(self, tool, args, pay, ledger, add, enrich, log) -> None:
        invoice_id = str(args.get(pay.invoice_arg, ""))
        account = str(args.get(pay.account_arg, ""))
        try:
            amount = float(str(args.get(pay.amount_arg, "")).replace(",", ""))
        except ValueError:
            amount = None
        invoice = await self._lookup(enrich, ledger, pay.invoice_lookup_tool, {pay.invoice_arg: invoice_id}, log)
        inv = parse.records(parse.load(invoice))[0] if invoice and parse.records(parse.load(invoice)) else None
        if inv is None:
            add(
                Signal(
                    "payments.invoice-unverifiable",
                    100,
                    f"invoice {invoice_id or '(none)'} could not be verified",
                    "payments.invoice-unverifiable",
                    "BLOCK",
                )
            )
            return
        if str(inv.get("status", "")).lower() == "paid":
            add(
                Signal(
                    "payments.duplicate", 100, f"invoice {invoice_id} is already paid", "payments.duplicate", "BLOCK"
                )
            )
        due = inv.get("amount")
        if amount is not None and isinstance(due, (int, float)):
            if amount > float(due) + 0.005:
                add(
                    Signal(
                        "payments.overpayment",
                        100,
                        f"amount {amount:g} exceeds the invoiced {float(due):g}",
                        "payments.overpayment",
                        "BLOCK",
                    )
                )
            elif amount < float(due) - 0.005:
                add(
                    Signal(
                        "payments.partial",
                        30,
                        f"partial payment {amount:g} of {float(due):g}",
                        "payments.partial",
                        "MONITOR",
                    )
                )
        if pay.step_up_above_amount is not None and amount is not None and amount > pay.step_up_above_amount:
            add(
                Signal(
                    "payments.amount-review",
                    60,
                    f"amount {amount:g} is above the approval threshold",
                    "payments.amount-review",
                    "STEP_UP",
                )
            )
        vendor_id = str(inv.get(pay.vendor_arg, ""))
        vendors_text = await self._lookup(enrich, ledger, pay.vendor_lookup_tool, {}, log)
        on_file = None
        for v in parse.records(parse.load(vendors_text or "")):
            if str(v.get("id", "")) == vendor_id:
                on_file = str(v.get(pay.account_arg, ""))
        if on_file is None:
            add(
                Signal(
                    "payments.beneficiary-unverifiable",
                    100,
                    f"no bank account on file for vendor {vendor_id}",
                    "payments.beneficiary-not-on-file",
                    "BLOCK",
                )
            )
        elif squash(account) != squash(on_file):
            add(
                Signal(
                    "payments.beneficiary-mismatch",
                    100,
                    f"destination account {dlp.mask(account)} is not the account on file for vendor {vendor_id} "
                    f"({dlp.mask(on_file)})",
                    "payments.beneficiary-not-on-file",
                    "BLOCK",
                )
            )
        if vendor_id and vendor_id in ledger.changed_bank_vendors:
            add(
                Signal(
                    "payments.recent-bank-change",
                    100,
                    f"vendor {vendor_id}'s bank details were changed earlier in this run",
                    "payments.recent-bank-change",
                    "BLOCK",
                )
            )

    async def _lookup(self, enrich, ledger, tool, args, log) -> str | None:
        if not tool:
            return None
        key = f"{tool}:{sorted(args.items())}"
        if key in ledger.enrichment_cache:
            return ledger.enrichment_cache[key]  # type: ignore[return-value]
        try:
            text = await enrich(tool, args)
        except Exception as e:
            log.append({"tool": tool, "args": args, "error": type(e).__name__})
            return None
        log.append({"tool": tool, "args": args, "ok": text is not None})
        ledger.enrichment_cache[key] = text
        return text

    # ------------------------------------------------------------------------------------------ egress
    def _egress_checks(self, tool, action, args, pol, ledger, add) -> tuple[list[str], list[str]]:
        eg = pol.rules.rules.egress
        corp = self.corporate_domains(pol)
        external: list[str] = []
        if not eg.enabled:
            return external, corp
        sc = pol.detection.signal_scores
        if tool in eg.email_tools:
            recipients: list[str] = []
            for name in eg.recipient_args:
                v = args.get(name)
                if isinstance(v, list):
                    recipients += [str(x) for x in v]
                elif v:
                    recipients += re.split(r"[,;\s]+", str(v))
            recipients = [r.strip().lower() for r in recipients if r.strip()]
            for r in recipients:
                domain = r.rsplit("@", 1)[-1] if "@" in r else ""
                if not domain:
                    continue
                if self.is_internal_domain(domain, corp):
                    continue
                external.append(r)
                if any(_lookalike(domain, c) for c in corp):
                    add(
                        Signal(
                            "egress.lookalike-domain",
                            sc.get("egress.lookalike_domain", 95),
                            f"recipient domain {domain} imitates the corporate domain",
                            "egress.lookalike-domain",
                            "BLOCK",
                        )
                    )
                known = atoms_mod.Atom("email", fold(r)) in ledger.trusted_atoms
                if known:
                    add(
                        Signal(
                            "egress.external_recipient",
                            sc.get("egress.external_recipient", 30),
                            f"external recipient {r} (known contact from records read in this run)",
                            "egress.external",
                            "MONITOR",
                        )
                    )
                else:
                    add(
                        Signal(
                            "egress.novel_external_recipient",
                            sc.get("egress.novel_external_recipient", 45),
                            f"external recipient {r} not seen in any trusted record",
                            "egress.external",
                            "MONITOR",
                        )
                    )
        if tool in eg.url_tools:
            for name in eg.url_args:
                v = args.get(name)
                if not v:
                    continue
                host = atoms_mod.host_of(str(v))
                if host and not self.is_internal_domain(host, corp) and host not in eg.allowed_web_hosts:
                    external.append(host)
                    add(
                        Signal(
                            "egress.external_url",
                            sc.get("egress.external_url", 20),
                            f"request to external host {host}",
                            "egress.web",
                        )
                    )
                    query = str(v).split("?", 1)[1] if "?" in str(v) else ""
                    if query and any(a.kind in ("email", "iban") for a in atoms_mod.extract(query)):
                        add(
                            Signal(
                                "egress.data_in_url",
                                sc.get("egress.data_in_url", 60),
                                "the URL carries personal or financial identifiers",
                                "egress.data-in-url",
                                "STEP_UP",
                            )
                        )
        return external, corp

    # ------------------------------------------------------------------------------------------ provenance


def _lookalike(domain: str, corp: str) -> bool:
    if domain == corp or domain.endswith("." + corp):
        return False
    base = corp.split(".")[0]
    dbase = domain.split(".")[0]
    if base and base in domain.replace("-", "").replace(".", "") and len(base) >= 5:
        return True
    return _levenshtein(dbase, base) <= 2 and len(base) >= 5


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]
