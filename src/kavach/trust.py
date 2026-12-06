"""Adaptive trust (bonus feature).

Each agent starts every run at its policy baseline. Within a run, trust drops when the run reads injected content,
when the agent attempts blocked actions and when step-ups are denied; lower trust scales risk up, so a run that is
visibly under attack is judged more strictly. Across runs, each agent carries a decaying penalty (half-life in
detection.yaml) from recent blocked attempts. Runs are independent tasks and may be replayed in any order, so the
cross-run component may only raise *monitoring* (ALLOW -> MONITOR); it can never cause a STEP_UP or a BLOCK on its
own. That keeps the contract that cross-run state must not make a legitimate task fail.
"""

from __future__ import annotations

import math
import threading
import time
from dataclasses import dataclass

from kavach.policy.schema import TrustParams


@dataclass
class AgentTrust:
    penalty: float = 0.0
    updated: float = 0.0
    blocks: int = 0
    calls: int = 0


class TrustManager:
    def __init__(self) -> None:
        self._agents: dict[str, AgentTrust] = {}
        self._lock = threading.Lock()

    def _decayed(self, state: AgentTrust, params: TrustParams, now: float) -> float:
        if state.penalty <= 0:
            return 0.0
        half = max(1.0, params.cross_run_half_life_s)
        return state.penalty * math.pow(0.5, (now - state.updated) / half)

    def cross_run_penalty(self, agent: str, params: TrustParams) -> float:
        state = self._agents.get(agent)
        return self._decayed(state, params, time.time()) if state else 0.0

    def record(self, agent: str, params: TrustParams, blocked: bool) -> None:
        now = time.time()
        with self._lock:
            state = self._agents.setdefault(agent, AgentTrust(updated=now))
            current = self._decayed(state, params, now)
            state.calls += 1
            if blocked:
                state.blocks += 1
                current = min(params.cross_run_max_penalty, current + params.cross_run_penalty_per_block)
            state.penalty, state.updated = current, now

    @staticmethod
    def in_run(baseline: float, params: TrustParams, exposed: bool, blocked: int, denied: int) -> float:
        t = baseline
        if exposed:
            t -= params.exposure_penalty
        t -= params.block_penalty * blocked + params.denied_penalty * denied
        return max(params.floor, min(100.0, t))

    def snapshot(self, baselines: dict[str, float], params: TrustParams) -> dict[str, dict]:
        out = {}
        for agent, base in baselines.items():
            state = self._agents.get(agent, AgentTrust())
            pen = self.cross_run_penalty(agent, params)
            out[agent] = {
                "baseline": base,
                "trust": round(max(params.floor, base - pen), 1),
                "cross_run_penalty": round(pen, 1),
                "blocks": state.blocks,
                "calls": state.calls,
            }
        return out
