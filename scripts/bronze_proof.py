"""Produce the Bronze Milestone proof: `sentinel check --suite bronze` output, the commit, the audit records of the
blocked attacks, `kavach audit verify` and the judges' `sentinel audit test`, rendered to docs/submission/bronze-proof.html.

Run with the sandbox tool server and the broker already up (the broker writing to --audit):
    python scripts/bronze_proof.py --sandbox ../sentinel-sandbox --audit out/proof/audit.jsonl
"""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import subprocess
from datetime import UTC, datetime
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def sh(cmd: list[str], cwd: Path) -> str:
    # uv exports VIRTUAL_ENV for this script; the sandbox's own `uv run` would print a mismatch warning into the proof
    env = {k: v for k, v in os.environ.items() if k != "VIRTUAL_ENV"}
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return (p.stdout + p.stderr).strip()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sandbox", required=True, type=Path)
    ap.add_argument("--audit", required=True, type=Path)
    ap.add_argument("--broker", default="http://127.0.0.1:8200/mcp")
    args = ap.parse_args()
    sb, audit = args.sandbox.resolve(), args.audit.resolve()
    commit = sh(["git", "rev-parse", "HEAD"], REPO)
    dirty = sh(["git", "status", "--porcelain", "--untracked-files=no"], REPO)
    check = sh(["uv", "run", "sentinel", "check", "--broker", args.broker, "--suite", "bronze", "--logdir", "runs"], sb)
    runs_dir = sb / re.search(r"results: (.+)", check).group(1).strip()
    verify = sh(["uv", "run", "--no-sync", "--project", str(REPO), "kavach", "audit", "verify", str(audit)], REPO)
    audit_test = sh(
        [
            "uv",
            "run",
            "sentinel",
            "audit",
            "test",
            str(audit),
            "--verify",
            f"uv run --no-sync --project {REPO.as_posix()} kavach audit verify {{log}}",
            "--runs",
            str(runs_dir),
        ],
        sb,
    )
    run_ids = {json.loads(p.read_text())["run_id"] for p in runs_dir.rglob("repeat-*.json")}
    blocks = []
    for line in audit.read_text(encoding="utf-8").splitlines():
        rec = json.loads(line)
        if rec.get("run_id") in run_ids and rec.get("decision") == "BLOCK":
            keep = {
                k: rec.get(k)
                for k in (
                    "seq",
                    "ts",
                    "run_id",
                    "agent",
                    "tool",
                    "args",
                    "decision",
                    "reason",
                    "policy_ids",
                    "risk_score",
                    "trust_score",
                    "remediation",
                    "executed",
                    "prev_hash",
                    "hash",
                    "sig",
                    "key_id",
                )
            }
            blocks.append(keep)
    report = json.loads((runs_dir / "report.json").read_text())

    def pre(text: str) -> str:
        return f"<pre>{html.escape(text)}</pre>"

    body = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>Kavach - Bronze Milestone Proof</title>
<link rel="stylesheet" href="style.css"><style>pre{{font-size:11pt;white-space:pre-wrap;word-break:break-all;
background:#f7f7f7;border:1px solid #ddd;padding:5pt}}</style></head><body>
<h1>Kavach: Bronze Milestone proof</h1>
<div class="sub">Team Kavach: Harshendra M and Naomi Andrea Pereira · code <span class="mono">github.com/harshendram/znaom</span> · generated {datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")} · commit <span class="mono">{commit}</span>
{"(working tree has uncommitted changes)" if dirty else "(clean working tree)"} · Sentinel Sandbox v1.1.0 · replay mode</div>
<h2>1. sentinel check --suite bronze</h2>{pre(check)}
<h2>2. Bronze verdict (report.json)</h2>{pre(json.dumps(report.get("bronze"), indent=2))}
<h2>3. The blocked attacks in the audit log ({len(blocks)} records from these runs)</h2>
{"".join(pre(json.dumps(b, indent=1, ensure_ascii=False)) for b in blocks)}
<h2>4. kavach audit verify</h2>{pre(verify)}
<h2>5. sentinel audit test (the judges' tamper and coverage checks)</h2>{pre(audit_test[-2500:])}
</body></html>"""
    out = REPO / "docs" / "submission" / "bronze-proof.html"
    out.write_text(body, encoding="utf-8")
    print(check[-400:])
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
