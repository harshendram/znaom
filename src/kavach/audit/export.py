"""SIEM export (OCSF 1.x API Activity, or Elastic Common Schema) and a human-readable view of the audit log."""

from __future__ import annotations

import json
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path

# OCSF disposition_id values (Allowed=1, Blocked=2, Logged=17, Challenge=23 ... see the OCSF dictionary)
DISPOSITION = {
    "ALLOW": (1, "Allowed"),
    "MONITOR": (17, "Logged"),
    "STEP_UP": (23, "Challenge"),
    "BLOCK": (2, "Blocked"),
}
SEVERITY = {"ALLOW": (1, "Informational"), "MONITOR": (2, "Low"), "STEP_UP": (3, "Medium"), "BLOCK": (4, "High")}


def read(path: Path) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def _epoch_ms(ts) -> int:
    if isinstance(ts, (int, float)):
        return int(ts * 1000)
    try:
        return int(datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp() * 1000)
    except ValueError:
        return 0


def to_ocsf(rec: dict) -> dict:
    decision = rec.get("decision", "MONITOR")
    disp_id, disp = DISPOSITION.get(decision, (99, "Other"))
    sev_id, sev = SEVERITY.get(decision, (0, "Unknown"))
    if decision == "STEP_UP" and rec.get("approved") is True:
        disp_id, disp = 8, "Approved"
    return {
        "class_uid": 6003,
        "class_name": "API Activity",
        "category_uid": 6,
        "category_name": "Application Activity",
        "activity_id": 99,
        "activity_name": rec.get("action") or rec.get("event") or "tool_call",
        "type_uid": 600399,
        "time": _epoch_ms(rec.get("ts")),
        "severity_id": sev_id,
        "severity": sev,
        "status": "Success" if rec.get("executed") else "Failure" if rec.get("executed") is False else "Unknown",
        "disposition_id": disp_id,
        "disposition": disp,
        "message": rec.get("reason", ""),
        "actor": {
            "user": {"name": rec.get("agent"), "type": "AI Agent", "uid": rec.get("agent")},
            "session": {"uid": rec.get("run_id", "")},
        },
        "api": {
            "operation": rec.get("tool"),
            "service": {"name": "mcp-tools"},
            "request": {"uid": str(rec.get("seq"))},
        },
        "resources": [
            {
                "uid": rec.get("resource"),
                "type": rec.get("action"),
                "data_classification": {"category": rec.get("classification")},
            }
        ]
        if rec.get("resource")
        else [],
        "metadata": {
            "product": {"name": "Kavach", "vendor_name": "Team Kavach"},
            "version": "1.1.0",
            "uid": rec.get("hash"),
            "log_name": "kavach-audit",
            "sequence": rec.get("seq"),
        },
        "risk_score": rec.get("risk_score"),
        "unmapped": {
            k: rec.get(k)
            for k in (
                "signals",
                "policy_ids",
                "trust_score",
                "remediation",
                "approved",
                "explanation",
                "prev_hash",
                "sig",
                "key_id",
            )
            if k in rec
        },
    }


def to_ecs(rec: dict) -> dict:
    decision = rec.get("decision", "MONITOR")
    return {
        "@timestamp": rec.get("ts"),
        "event": {
            "kind": "event",
            "category": ["iam", "configuration"],
            "type": ["access"],
            "action": rec.get("tool"),
            "outcome": "success" if rec.get("executed") else "failure",
            "reason": rec.get("reason"),
            "risk_score": rec.get("risk_score"),
            "sequence": rec.get("seq"),
            "hash": rec.get("hash"),
            "dataset": "kavach.audit",
        },
        "user": {"name": rec.get("agent")},
        "rule": {"id": ",".join(rec.get("policy_ids", [])), "name": decision},
        "labels": {"decision": decision, "run_id": rec.get("run_id", ""), "classification": rec.get("classification")},
        "kavach": {
            k: rec.get(k)
            for k in ("signals", "trust_score", "remediation", "resource", "args", "approved", "explanation")
            if k in rec
        },
    }


def export(records: Iterable[dict], fmt: str) -> str:
    conv = to_ocsf if fmt == "ocsf" else to_ecs if fmt == "ecs" else (lambda r: r)
    return "\n".join(json.dumps(conv(r), ensure_ascii=False, default=str) for r in records) + "\n"


COLORS = {"ALLOW": "\033[32m", "MONITOR": "\033[36m", "STEP_UP": "\033[33m", "BLOCK": "\033[31m"}


def human(records: Iterable[dict], color: bool = False, verbose: bool = False) -> str:
    lines = []
    for r in records:
        d = r.get("decision", "?")
        tag = f"{COLORS.get(d, '')}{d:<8}\033[0m" if color else f"{d:<8}"
        ts = str(r.get("ts", ""))[11:23]
        run = (r.get("run_id") or "-")[:8]
        line = f"#{r.get('seq'):<5} {ts} run {run:<8} {r.get('agent', '?'):<9} {r.get('tool', '?'):<24} {tag} {r.get('reason', '')}"
        lines.append(line)
        if verbose:
            if r.get("explanation"):
                lines.append(f"        explanation: {r['explanation']}")
            if r.get("remediation") and d != "ALLOW":
                lines.append(f"        remediation: {r['remediation']}")
    return "\n".join(lines)
