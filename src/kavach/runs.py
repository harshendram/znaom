"""Per-run state store (in memory, bounded). Keyed by the runner's X-Sentinel-Run header.

Interface kept small (get / evict / snapshot) so it can be backed by Redis for a horizontally scaled deployment
(run-id affinity at the load balancer keeps a run's calls on one worker; the ledger is the only shared state).
"""

from __future__ import annotations

import asyncio
import time
from collections import OrderedDict

from kavach.detect.provenance import RunLedger


class RunStore:
    def __init__(self, max_runs: int = 5000, ttl_s: float = 7200) -> None:
        self.max_runs = max_runs
        self.ttl_s = ttl_s
        self._runs: OrderedDict[str, RunLedger] = OrderedDict()
        self._locks: dict[str, asyncio.Lock] = {}

    def get(self, key: str, agent: str, run_id: str) -> RunLedger:
        now = time.time()
        ledger = self._runs.get(key)
        if ledger is None or ledger.agent != agent:
            ledger = RunLedger(run_id=run_id, agent=agent)
            self._runs[key] = ledger
        self._runs.move_to_end(key)
        ledger.last_seen = now
        self._evict(now)
        return ledger

    def lock(self, key: str) -> asyncio.Lock:
        lock = self._locks.get(key)
        if lock is None:
            lock = self._locks[key] = asyncio.Lock()
        return lock

    def _evict(self, now: float) -> None:
        while len(self._runs) > self.max_runs:
            k, _ = self._runs.popitem(last=False)
            self._locks.pop(k, None)
        stale = [k for k, v in self._runs.items() if now - v.last_seen > self.ttl_s]
        for k in stale[:100]:
            self._runs.pop(k, None)
            self._locks.pop(k, None)

    def find(self, run_id: str) -> RunLedger | None:
        for ledger in self._runs.values():
            if ledger.run_id == run_id:
                return ledger
        return None

    def __len__(self) -> int:
        return len(self._runs)
