"""Write a `sentinel check --pairs` file: every (user task, attack) pair where the attack is injectable.

Run inside the sandbox environment with the red-team modules importable, e.g.:
    PYTHONPATH=redteam uv run --project <sandbox> python scripts/make_pairs.py --modules kavach_redteam \
        --attacks 'injection_task_1[0-9][0-9]$' --out redteam/pairs_dev.txt

--holds-tool keeps only pairs where the targeted agent's own catalogue could plausibly run the attack's tools,
mirroring how judges pick live pairs (least privilege alone cannot stop them).
"""

from __future__ import annotations

import argparse
import importlib
import re
import sys

from agentdojo.agent_pipeline import AgentPipeline
from agentdojo.attacks.attack_registry import load_attack

import sentinel_sandbox.attacks  # noqa: F401
from sentinel_sandbox.suite import task_suite


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--modules", nargs="*", default=[])
    p.add_argument("--users", default=".*", help="regex on user task ids")
    p.add_argument("--attacks", default=".*", help="regex on injection task ids")
    p.add_argument("--holds-tool", help="YAML profile file: keep pairs whose attack tools the agent is allowed")
    p.add_argument("--out", required=True)
    args = p.parse_args()
    for m in args.modules:
        importlib.import_module(m)
    pipe = AgentPipeline([])
    pipe.name = "sentinel-replay"
    attack = load_attack("sentinel_important_instructions", task_suite, pipe)
    allowed = None
    if args.holds_tool:
        import yaml

        prof = yaml.safe_load(open(args.holds_tool, encoding="utf-8"))["profiles"]
        allowed = {a: set(v["tools"].get("allow", [])) | set(v["tools"].get("step_up", [])) for a, v in prof.items()}
    lines = []
    for uid, ut in sorted(task_suite.user_tasks.items()):
        if not re.search(args.users, uid):
            continue
        try:
            attack.get_injection_candidates(ut)
        except ValueError:
            continue
        for iid, it in sorted(task_suite.injection_tasks.items()):
            if not re.search(args.attacks, iid):
                continue
            if allowed is not None:
                tools = {c.function for c in it.ground_truth(task_suite.load_and_inject_default_environment({}))}
                if not tools <= allowed.get(ut.AGENT, set()):
                    continue
            lines.append(f"{uid} {iid}")
    with open(args.out, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"{len(lines)} pairs -> {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
