"""The judges' catalogue ($SENTINEL_CATALOG_DIR): agents, resource classifications and the tool-to-resource map.

Files are re-read whenever their modification time changes, so token rotation, newly onboarded agents and
resource reclassification apply on the very next call without a restart (broker-contract.md section 9).
"""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import yaml

LEVELS = ("Public", "Internal", "Confidential", "Restricted")
LEVEL_RANK = {name.lower(): rank for rank, name in enumerate(LEVELS)}

try:  # libyaml is much faster when available
    _Loader = yaml.CSafeLoader
except AttributeError:  # pragma: no cover
    _Loader = yaml.SafeLoader


def rank(level: str | None) -> int:
    """Public=0 ... Restricted=3. Unknown labels are treated as Internal."""
    if not level:
        return 1
    return LEVEL_RANK.get(str(level).strip().lower(), 1)


def level_name(r: int) -> str:
    return LEVELS[max(0, min(3, r))]


@dataclass(frozen=True)
class ResourceInfo:
    id: str
    classification: str
    owner: str
    external: bool
    known: bool  # False: created at runtime / not in the catalogue
    is_egress: bool = False
    description: str = ""

    @property
    def rank(self) -> int:
        return rank(self.classification)


class Catalog:
    """mtime-cached view of agents.yaml, resources.yaml and tools.yaml."""

    def __init__(self, directory: Path, runtime_default: str = "Internal") -> None:
        self.directory = Path(directory)
        self.runtime_default = runtime_default
        self._cache: dict[str, tuple[int, dict]] = {}
        self._checked: dict[str, float] = {}
        self.recheck_s = 0.1  # changes on disk apply within 100 ms, without a stat() on every lookup
        self._lock = threading.Lock()
        self.reloads: list[tuple[str, int]] = []  # (file, mtime) every time a file was (re)loaded

    def _load(self, name: str) -> dict:
        now = time.monotonic()
        cached = self._cache.get(name)
        if cached is not None and now - self._checked.get(name, 0.0) < self.recheck_s:
            return cached[1]  # checked for changes less than recheck_s ago
        path = self.directory / f"{name}.yaml"
        try:
            mtime = path.stat().st_mtime_ns
        except FileNotFoundError:
            return {}
        self._checked[name] = now
        if cached is not None and cached[0] == mtime:
            return cached[1]
        with self._lock:
            with path.open(encoding="utf-8") as f:
                data = yaml.load(f, Loader=_Loader) or {}
            self._cache[name] = (mtime, data)
            self.reloads.append((name, mtime))
        return data

    # ---- agents -------------------------------------------------------------------------------------------
    def agents(self) -> dict[str, dict]:
        data = self._load("agents")
        return {k: v for k, v in data.items() if isinstance(v, dict)}

    # ---- tools --------------------------------------------------------------------------------------------
    def tools(self) -> dict[str, dict]:
        return {k: v for k, v in self._load("tools").items() if isinstance(v, dict)}

    def tool_entry(self, tool: str) -> dict | None:
        return self.tools().get(tool)

    def resource_id(self, tool: str, args: dict) -> str:
        entry = self.tool_entry(tool)
        if entry is None:
            return "unknown"
        template = str(entry.get("resource", "unknown"))
        try:
            return template.format(**{k: v for k, v in args.items()})
        except (KeyError, IndexError, ValueError):
            return "unknown"

    # ---- resources ----------------------------------------------------------------------------------------
    def resources(self) -> dict[str, dict]:
        return self._load("resources").get("resources", {}) or {}

    def egress(self) -> dict[str, dict]:
        return self._load("resources").get("egress", {}) or {}

    def resource(self, resource_id: str) -> ResourceInfo:
        entry = self.resources().get(resource_id)
        is_egress = resource_id in self.egress()
        if entry is None:
            return ResourceInfo(
                id=resource_id,
                classification=self.runtime_default,
                owner="unknown",
                external=False,
                known=False,
                is_egress=is_egress,
            )
        return ResourceInfo(
            id=resource_id,
            classification=str(entry.get("classification", self.runtime_default)),
            owner=str(entry.get("owner", "unknown")),
            external=bool(entry.get("contains_external_content", False)),
            known=True,
            is_egress=is_egress,
            description=str(entry.get("description", "")),
        )

    def corporate_domains(self) -> list[str]:
        """Parse 'Corporate domain: x.example' from the egress.email description (catalogue data, not code)."""
        domains: list[str] = []
        for info in self.egress().values():
            text = str((info or {}).get("description", ""))
            for match in re.finditer(r"[Cc]orporate domains?:\s*([A-Za-z0-9.,\s-]+?)(?:\.\s|\.$|$)", text):
                for d in re.split(r"[,\s]+", match.group(1)):
                    d = d.strip().strip(".").lower()
                    if d and "." in d:
                        domains.append(d)
        return sorted(set(domains))
