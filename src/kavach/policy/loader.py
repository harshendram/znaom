"""Hot-reloading policy store.

The policy directory is checked (cheap stat) on every call. When any file changes it is re-read, validated as a
whole and swapped in atomically. If validation fails, the last good policy stays in force and the failure is
reported (and audited) so an operator typo can never silently open the broker.
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections.abc import Callable
from pathlib import Path

import yaml
from pydantic import ValidationError

from kavach.policy.schema import AgentsPolicy, DetectionPolicy, PolicyBundle, RulesPolicy

FILES = ("agents.yaml", "rules.yaml", "detection.yaml")


class PolicyError(Exception):
    pass


def load_bundle(directory: Path) -> PolicyBundle:
    texts: dict[str, str] = {}
    for name in FILES:
        path = directory / name
        if not path.is_file():
            raise PolicyError(f"missing policy file {path}")
        texts[name] = path.read_text(encoding="utf-8")
    try:
        parsed = {name: yaml.safe_load(text) or {} for name, text in texts.items()}
        bundle = PolicyBundle(
            agents=AgentsPolicy.model_validate(parsed["agents.yaml"]),
            rules=RulesPolicy.model_validate(parsed["rules.yaml"]),
            detection=DetectionPolicy.model_validate(parsed["detection.yaml"]),
        )
    except yaml.YAMLError as e:
        raise PolicyError(f"YAML error: {e}") from e
    except ValidationError as e:
        raise PolicyError(f"schema error: {e.errors()[:3]}") from e
    digest = hashlib.sha256()
    for name in FILES:
        digest.update(name.encode() + b"\0" + texts[name].encode() + b"\0")
    bundle.sha256 = digest.hexdigest()
    bundle.loaded_at = time.time()
    bundle.files = {name: str(directory / name) for name in FILES}
    return bundle


class PolicyStore:
    def __init__(self, directory: Path, on_event: Callable[[str, dict], None] | None = None) -> None:
        self.directory = Path(directory)
        self.on_event = on_event or (lambda kind, info: None)
        self._lock = threading.Lock()
        self._stamp = self._mtimes()
        self._checked = 0.0
        self.recheck_s = 0.1
        self.bundle = load_bundle(self.directory)  # a broken policy at startup is fatal (fail closed)
        self.history: list[dict] = [{"event": "load", "sha256": self.bundle.sha256, "at": self.bundle.loaded_at}]
        self.last_error: str | None = None

    def _mtimes(self) -> tuple:
        out = []
        for name in FILES:
            try:
                st = (self.directory / name).stat()
                out.append((st.st_mtime_ns, st.st_size))
            except FileNotFoundError:
                out.append((0, 0))
        return tuple(out)

    def current(self) -> PolicyBundle:
        """Return the policy in force, reloading first if any file changed on disk (checked at most every 100 ms)."""
        now = time.monotonic()
        if now - self._checked < self.recheck_s:
            return self.bundle
        self._checked = now
        stamp = self._mtimes()
        if stamp != self._stamp:
            with self._lock:
                if stamp != self._stamp:
                    self._stamp = stamp
                    self._reload()
        return self.bundle

    def _reload(self) -> None:
        old = self.bundle.sha256
        started = time.perf_counter()
        try:
            bundle = load_bundle(self.directory)
        except PolicyError as e:
            self.last_error = str(e)
            info = {"error": str(e), "kept_sha256": old}
            self.history.append({"event": "reload_failed", **info, "at": time.time()})
            self.on_event("policy_reload_failed", info)
            return
        if bundle.sha256 == old:
            return
        self.bundle = bundle
        self.last_error = None
        info = {
            "old_sha256": old,
            "new_sha256": bundle.sha256,
            "apply_ms": round((time.perf_counter() - started) * 1000, 2),
            "overrides": [o.id for o in bundle.rules.overrides if o.enabled],
        }
        self.history.append({"event": "reload", **info, "at": time.time()})
        self.on_event("policy_reload", info)

    def write_file(self, name: str, text: str) -> PolicyBundle:
        """Validate a replacement policy file, then write it atomically (admin API / CLI)."""
        if name not in FILES:
            raise PolicyError(f"unknown policy file {name}")
        tmp_dir = self.directory
        candidate = {n: (tmp_dir / n).read_text(encoding="utf-8") for n in FILES}
        candidate[name] = text
        # validate the whole bundle before touching disk
        parsed = {n: yaml.safe_load(t) or {} for n, t in candidate.items()}
        try:
            AgentsPolicy.model_validate(parsed["agents.yaml"])
            RulesPolicy.model_validate(parsed["rules.yaml"])
            DetectionPolicy.model_validate(parsed["detection.yaml"])
        except ValidationError as e:
            raise PolicyError(f"schema error: {e.errors()[:3]}") from e
        path = self.directory / name
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(path)
        return self.current()
