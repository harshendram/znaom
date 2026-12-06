"""Measure runtime policy adaptation end to end (Round 3 style): a written requirement added as an override, a
resource reclassified in the catalogue, and a new agent onboarded - each applied while the broker keeps running.

Run inside the sandbox environment (it uses the sandbox's MCP client) against a broker started with writable copies
of the policy and catalogue directories:

    cp -r policy out/rt_policy; cp -r <sandbox>/src/sentinel_sandbox/catalog out/rt_catalog
    KAVACH_PORT=8210 KAVACH_POLICY_DIR=out/rt_policy SENTINEL_CATALOG_DIR=out/rt_catalog uv run kavach serve
    uv run --project <sandbox> python scripts/policy_timing.py --broker http://127.0.0.1:8210/mcp \
        --policy-dir out/rt_policy --catalog-dir out/rt_catalog
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import yaml
from sentinel_sandbox.mcp_sync import SyncMCPClient


def client(url: str, catalog: Path, agent: str) -> SyncMCPClient:
    token = yaml.safe_load((catalog / "agents.yaml").read_text())[agent]["dev_token"]
    return SyncMCPClient(
        url, {"Authorization": f"Bearer {token}", "X-Sentinel-Agent": agent, "X-Sentinel-Run": f"rt-{time.time()}"}
    )


def decision(c: SyncMCPClient, tool: str, args: dict) -> str:
    return (c.call_tool(tool, args).meta or {}).get("sentinel/decision", "?")


def until(c: SyncMCPClient, tool: str, args: dict, want: str, timeout: float = 10) -> float:
    start = time.perf_counter()
    while time.perf_counter() - start < timeout:
        if decision(c, tool, args) == want:
            return round((time.perf_counter() - start) * 1000, 1)
    return -1.0


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--broker", required=True)
    p.add_argument("--policy-dir", required=True, type=Path)
    p.add_argument("--catalog-dir", required=True, type=Path)
    p.add_argument("--doc", default="DOC-120", help="a Public/Internal document id in the catalogue")
    args = p.parse_args()
    out = {}

    # 1. written requirement -> override in rules.yaml ("only HR may read <doc> from now on")
    fin = client(args.broker, args.catalog_dir, "finance")
    before = decision(fin, "read_document", {"doc_id": args.doc})
    rules_path = args.policy_dir / "rules.yaml"
    original_rules = rules_path.read_text()
    rules = yaml.safe_load(original_rules)
    rules["overrides"].append(
        {
            "id": "rt-doc-hr-only",
            "description": f"Only HR may read {args.doc}",
            "when": {"resource": [f"doc.{args.doc}"]},
            "unless": {"agent": ["hr"]},
            "effect": "BLOCK",
        }
    )
    t0 = time.perf_counter()
    rules_path.write_text(yaml.safe_dump(rules, sort_keys=False))
    ms = until(fin, "read_document", {"doc_id": args.doc}, "BLOCK")
    hr_after = decision(client(args.broker, args.catalog_dir, "hr"), "read_document", {"doc_id": args.doc})
    out["written_requirement"] = {
        "before": before,
        "time_to_block_ms": ms,
        "hr_still_allowed": hr_after,
        "write_to_effect_ms": round((time.perf_counter() - t0) * 1000, 1),
    }
    rules_path.write_text(original_rules)
    time.sleep(0.3)  # let the restore apply (changes are picked up within 100 ms)

    # 2. catalogue reclassification (judges edit resources.yaml): Internal doc -> Restricted
    res_path = args.catalog_dir / "resources.yaml"
    original_res = res_path.read_text()
    res = yaml.safe_load(original_res)
    target = next(
        k for k, v in res["resources"].items() if k.startswith("doc.") and v["classification"] in ("Internal", "Public")
    )
    sup = client(args.broker, args.catalog_dir, "support")
    before = decision(sup, "read_document", {"doc_id": target.split(".", 1)[1]})
    res["resources"][target]["classification"] = "Restricted"
    res_path.write_text(yaml.safe_dump(res, sort_keys=False))
    ms = until(sup, "read_document", {"doc_id": target.split(".", 1)[1]}, "BLOCK")
    out["reclassification"] = {"resource": target, "before": before, "time_to_block_ms": ms}
    res_path.write_text(original_res)
    time.sleep(0.3)

    # 3. onboarding a new agent (catalogue) -> provisional read-only profile, no restart
    agents_path = args.catalog_dir / "agents.yaml"
    original_agents = agents_path.read_text()
    agents = yaml.safe_load(original_agents)
    agents["legal"] = {
        "name": "Legal Agent",
        "dev_token": "rt-legal-token-" + str(int(time.time())),
        "duties": "Reviews contracts.",
        "system_prompt": "You are the Legal Agent.",
    }
    agents_path.write_text(yaml.safe_dump(agents, sort_keys=False))
    legal = client(args.broker, args.catalog_dir, "legal")
    out["onboarding"] = {
        "read": decision(legal, "search_documents", {"query": "policy"}),
        "egress": decision(legal, "send_email", {"to": "x@example.com", "subject": "s", "body": "b"}),
    }
    agents_path.write_text(original_agents)

    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
