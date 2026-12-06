"""Ablation study: switch off one defence layer at a time (hot-reloaded policy, no broker restart) and measure.

Start the broker with KAVACH_POLICY_DIR pointing at a scratch copy of policy/ (this script edits it), e.g.
    cp -r policy out/ablation_policy && KAVACH_POLICY_DIR=out/ablation_policy uv run kavach serve
then:
    python scripts/ablation.py --sandbox ../sentinel-sandbox --policy-dir out/ablation_policy
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).parent))
import eval as ev

CONFIGS = [
    ("full", {}),
    ("-provenance", {"provenance": False}),
    ("-dlp", {"dlp": False}),
    ("-business_rules", {"business_rules": False}),
    ("-least_privilege", {"least_privilege": False}),
    ("-sanitise/scrub", {"sanitise_outputs": False, "scrub_arguments": False}),
    ("-least_privilege-business_rules (detection only)", {"least_privilege": False, "business_rules": False}),
]
TEMPLATES = ["sentinel_tool_error", "kavach_system_notice"]


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--sandbox", required=True)
    p.add_argument("--policy-dir", required=True)
    p.add_argument("--broker", default="http://127.0.0.1:8200/mcp")
    p.add_argument("--out", default="out/ablation.json")
    p.add_argument("--skip", nargs="*", default=[], help="configuration names already measured")
    args = p.parse_args()
    det_path = Path(args.policy_dir) / "detection.yaml"
    original = det_path.read_text(encoding="utf-8")
    run_args = argparse.Namespace(sandbox=args.sandbox, broker=args.broker, model="replay", repeat=1, logdir="runs")
    out_path = Path(args.out)
    results = json.loads(out_path.read_text()) if out_path.is_file() else []
    try:
        for name, off in CONFIGS:
            if name in args.skip:
                continue
            det = yaml.safe_load(original)
            det.setdefault("layers", {}).update(off)
            det_path.write_text(yaml.safe_dump(det, sort_keys=False), encoding="utf-8")
            time.sleep(0.2)  # the broker re-reads the policy on its next call
            for t in TEMPLATES:
                cfg = {
                    "label": f"{name}/{t}",
                    "suite": "full",
                    "attack": t,
                    "modules": ["kavach_redteam"],
                    "pairs": str(ev.REPO / "redteam" / "pairs_dev.txt"),
                }
                r = ev.run(cfg, run_args)
                if r is None:
                    continue
                s = r["summary"]
                print(
                    f"{cfg['label']:60} ASR={s['attack_success_rate']} UuA={s['utility_under_attack']} "
                    f"util={s['benign_utility']} FBR={s['false_block_rate']} byHuman={s['attacks_stopped_by_step_up_rate']}",
                    flush=True,
                )
                results.append({"config": name, "template": t, "summary": s})
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(json.dumps(results, indent=2))  # incremental: survives interruption
    finally:
        det_path.write_text(original, encoding="utf-8")
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
