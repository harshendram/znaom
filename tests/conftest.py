import asyncio
import shutil
from pathlib import Path

import pytest

from kavach.catalog import Catalog
from kavach.detect.provenance import RunLedger
from kavach.engine import Engine
from kavach.policy.loader import PolicyStore
from kavach.trust import TrustManager

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def catalog_dir(tmp_path) -> Path:
    d = tmp_path / "catalog"
    shutil.copytree(FIXTURES / "catalog", d)
    return d


@pytest.fixture
def policy_dir(tmp_path) -> Path:
    d = tmp_path / "policy"
    shutil.copytree(ROOT / "policy", d)
    return d


@pytest.fixture
def engine(catalog_dir, policy_dir) -> Engine:
    return Engine(Catalog(catalog_dir), PolicyStore(policy_dir), TrustManager())


class FakeTools:
    """Stands in for the tool server: canned outputs for enrichment reads and for inspect()."""

    def __init__(self, outputs: dict[str, str]) -> None:
        self.outputs = outputs
        self.calls: list[tuple[str, dict]] = []

    async def __call__(self, tool: str, args: dict) -> str | None:
        self.calls.append((tool, args))
        return self.outputs.get(tool)


def run(
    engine: Engine,
    ledger: RunLedger,
    agent: str,
    tool: str,
    args: dict,
    output: str | None = None,
    tools: FakeTools | None = None,
):
    """decide() then (if forwarded and an output is given) inspect(); returns (verdict, inspection)."""
    tools = tools or FakeTools({})
    ledger.calls += 1
    verdict = asyncio.run(engine.decide(agent, tool, args, ledger, tools))
    inspection = None
    if output is not None and verdict.decision in ("ALLOW", "MONITOR", "STEP_UP"):
        inspection = engine.inspect(agent, tool, args, verdict, output, False, ledger)
    return verdict, inspection
