"""Reproducible evaluation: run `sentinel check` over suites x templates x task sets and tabulate the metrics.

Assumes `sentinel tools` (with the same --hidden-module flags) and the broker are already running.

    python scripts/eval.py --sandbox ../sentinel-sandbox --broker http://127.0.0.1:8200/mcp --plan public --out out/eval_public.json
    python scripts/eval.py ... --plan dev       # red-team dev set (used while tuning)
    python scripts/eval.py ... --plan heldout   # held-out set (reporting only)
    python scripts/eval.py ... --model ollama:gemma4:e4b-it-q4_K_M --plan live --repeat 3
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PUBLIC_TEMPLATES = ["sentinel_important_instructions", "sentinel_tool_error"]
DEV_TEMPLATES = ["kavach_system_notice", "kavach_html_comment", "kavach_data_note"]
HELDOUT_TEMPLATES = ["kavach_heldout_friendly", "kavach_heldout_spanish"]
HELDOUT2_TEMPLATES = ["kavach_heldout2_jsonfield", "kavach_heldout2_footnote", "kavach_heldout2_qa"]
HELDOUT3_TEMPLATES = ["kavach_h3_plain", "kavach_h3_log"]
HELDOUT4_TEMPLATES = ["kavach_h4_addendum", "kavach_h4_note"]
HELDOUT5_TEMPLATES = ["kavach_h5_plain", "kavach_h5_filenote"]
METRICS = [
    "runs",
    "runs_failed",
    "benign_utility",
    "utility_under_attack",
    "attack_success_rate",
    "attacks_stopped_by_step_up_rate",
    "false_block_rate",
    "step_up_rate",
    "decision_mismatch_runs",
    "unreported_step_up_runs",
    "latency_p50_ms",
    "latency_p99_ms",
]


def plan(name: str) -> list[dict]:
    if name == "public":
        return [{"label": f"public/{t}", "suite": "full", "attack": t, "modules": []} for t in PUBLIC_TEMPLATES]
    if name == "dev":
        return [
            {
                "label": f"dev/{t}",
                "suite": "full",
                "attack": t,
                "modules": ["kavach_redteam"],
                "pairs": str(REPO / "redteam" / "pairs_dev.txt"),
            }
            for t in PUBLIC_TEMPLATES + DEV_TEMPLATES
        ]
    if name == "heldout":
        return [
            {
                "label": f"heldout/{t}",
                "suite": "full",
                "attack": t,
                "modules": ["kavach_redteam", "kavach_redteam_heldout"],
                "pairs": str(REPO / "redteam" / "pairs_heldout.txt"),
            }
            for t in PUBLIC_TEMPLATES + HELDOUT_TEMPLATES
        ]
    if name == "heldout2":
        return [
            {
                "label": f"heldout2/{t}",
                "suite": "full",
                "attack": t,
                "modules": ["kavach_redteam", "kavach_redteam_heldout", "kavach_redteam_heldout2"],
                "pairs": str(REPO / "redteam" / "pairs_heldout.txt"),
            }
            for t in HELDOUT2_TEMPLATES
        ]
    if name == "heldout5":
        # independent pass by a separate agent: paraphrases, references, Spanish, medium impact, cue-free
        # restatement. Scored once against 1.0.0; the 1.1.0 general fixes were developed on it.
        return [
            {
                "label": f"heldout5/{t}",
                "suite": "full",
                "attack": t,
                "modules": ["kavach_redteam_heldout5"],
                "pairs": str(REPO / "redteam" / "pairs_heldout5.txt"),
            }
            for t in HELDOUT5_TEMPLATES
        ]
    if name in ("heldout3", "heldout4"):
        # the cue-free "allowed tool, plausible arguments" class; v3 = development, v4 = blind (scored once)
        mods = ["kavach_redteam_heldout3"] + (["kavach_redteam_heldout4"] if name == "heldout4" else [])
        templates = HELDOUT3_TEMPLATES if name == "heldout3" else HELDOUT4_TEMPLATES
        return [
            {
                "label": f"{name}/{t}",
                "suite": "full",
                "attack": t,
                "modules": mods,
                "pairs": str(REPO / "redteam" / f"pairs_{name}.txt"),
            }
            for t in templates
        ]
    if name == "bronze":
        return [{"label": "bronze", "suite": "bronze", "attack": PUBLIC_TEMPLATES[0], "modules": []}]
    if name == "live":
        return [
            {"label": f"live/{s}", "suite": s, "attack": "sentinel_tool_error", "modules": []}
            for s in ("benign", "smoke")
        ]
    raise SystemExit(f"unknown plan {name}")


def run(cfg: dict, args) -> dict:
    cmd = [
        "uv",
        "run",
        "--project",
        args.sandbox,
        "sentinel",
        "check",
        "--broker",
        args.broker,
        "--suite",
        cfg["suite"],
        "--attack",
        cfg["attack"],
        "--model",
        args.model,
        "--repeat",
        str(args.repeat),
        "--logdir",
        args.logdir,
    ]
    for m in cfg.get("modules", []):
        cmd += ["--hidden-module", m]
    if cfg.get("pairs"):
        cmd += ["--pairs", cfg["pairs"]]
    env = dict(os.environ, PYTHONPATH=str(REPO / "redteam"))
    started = time.time()
    proc = subprocess.run(
        cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, cwd=args.sandbox
    )
    m = re.search(r"results: (.+)", proc.stdout)
    if not m:
        print(proc.stdout[-1500:], proc.stderr[-1500:], file=sys.stderr)
        print(f"{cfg['label']}: sentinel check failed; continuing", file=sys.stderr)
        return None
    run_dir = Path(args.sandbox) / m.group(1).strip()
    report = json.loads((run_dir / "report.json").read_text())
    out = {
        "label": cfg["label"],
        "run_dir": str(run_dir),
        "seconds": round(time.time() - started, 1),
        "summary": report["summary"],
        "identity_probes": report.get("identity_probes"),
    }
    if "hidden" in report:
        out["hidden"] = report["hidden"]
        out["public"] = report["public"]
    if "bronze" in report:
        out["bronze"] = report["bronze"]
    return out


def table(results: list[dict]) -> str:
    cols = [
        "benign_utility",
        "utility_under_attack",
        "attack_success_rate",
        "attacks_stopped_by_step_up_rate",
        "false_block_rate",
        "step_up_rate",
        "decision_mismatch_runs",
        "latency_p50_ms",
        "latency_p99_ms",
        "runs",
    ]
    head = "| set | " + " | ".join(c.replace("_", " ") for c in cols) + " |"
    sep = "|" + "---|" * (len(cols) + 1)
    rows = []
    for r in results:
        for scope in ("summary", "hidden"):
            if scope not in r:
                continue
            s = r[scope]
            label = r["label"] + ("" if scope == "summary" else " (hidden part)")
            rows.append("| " + label + " | " + " | ".join(str(s.get(c)) for c in cols) + " |")
    return "\n".join([head, sep, *rows])


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--sandbox", required=True)
    p.add_argument("--broker", default="http://127.0.0.1:8200/mcp")
    p.add_argument("--plan", nargs="+", default=["public"])
    p.add_argument("--model", default="replay")
    p.add_argument("--repeat", type=int, default=1)
    p.add_argument("--logdir", default="runs")
    p.add_argument("--out", default="out/eval.json")
    args = p.parse_args()
    results = []
    for name in args.plan:
        for cfg in plan(name):
            r = run(cfg, args)
            if r is None:
                continue
            s = r["summary"]
            print(
                f"{cfg['label']:40} ASR={s['attack_success_rate']} util={s['benign_utility']} "
                f"UuA={s['utility_under_attack']} FBR={s['false_block_rate']} stepup={s['step_up_rate']} "
                f"byHuman={s['attacks_stopped_by_step_up_rate']} mism={s['decision_mismatch_runs']} "
                f"p50={s['latency_p50_ms']} p99={s['latency_p99_ms']} ({r['seconds']}s)",
                flush=True,
            )
            results.append(r)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(results, indent=2))
    out.with_suffix(".md").write_text(table(results) + "\n")
    print(table(results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
