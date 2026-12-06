"""Runtime configuration, read only from environment variables.

The four SENTINEL_* variables are the judging contract (broker-contract.md section 8). Everything prefixed
KAVACH_ is optional and has a default that works inside the reference container.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _first(*names: str, default: str = "") -> str:
    for name in names:
        value = os.environ.get(name)
        if value:
            return value
    return default


def _default_policy_dir() -> Path:
    for candidate in (Path("/app/policy"), _REPO_ROOT / "policy"):
        if candidate.is_dir():
            return candidate
    return _REPO_ROOT / "policy"


def _broker_token() -> str:
    token = os.environ.get("SENTINEL_BROKER_TOKEN", "")
    if token:
        return token.strip()
    # Local development: the sandbox writes the credential to .sentinel/broker.token in its working directory.
    state = Path(_first("SENTINEL_STATE_DIR", default=".sentinel")) / "broker.token"
    return state.read_text().strip() if state.is_file() else ""


@dataclass(frozen=True)
class Settings:
    upstream_url: str = field(
        default_factory=lambda: _first("SENTINEL_UPSTREAM_URL", default="http://127.0.0.1:8100/mcp")
    )
    broker_token: str = field(default_factory=_broker_token)
    approver_url: str = field(
        default_factory=lambda: _first("SENTINEL_APPROVER_URL", default="http://127.0.0.1:8102/approve")
    )
    catalog_dir: Path = field(
        default_factory=lambda: Path(_first("SENTINEL_CATALOG_DIR", "KAVACH_CATALOG_DIR", default="catalog"))
    )
    host: str = field(default_factory=lambda: _first("KAVACH_HOST", "SENTINEL_BROKER_HOST", default="127.0.0.1"))
    port: int = field(default_factory=lambda: int(_first("KAVACH_PORT", "SENTINEL_BROKER_PORT", default="8200")))
    policy_dir: Path = field(
        default_factory=lambda: Path(_first("KAVACH_POLICY_DIR", default=str(_default_policy_dir())))
    )
    audit_path: Path = field(default_factory=lambda: Path(_first("KAVACH_AUDIT_PATH", default="audit/audit.jsonl")))
    audit_key_file: str = field(default_factory=lambda: _first("KAVACH_AUDIT_KEY_FILE"))
    audit_fsync: bool = field(default_factory=lambda: _first("KAVACH_AUDIT_FSYNC", default="1") not in ("0", "false"))
    admin_token: str = field(default_factory=lambda: _first("KAVACH_ADMIN_TOKEN"))
    soc_enabled: bool = field(default_factory=lambda: _first("KAVACH_SOC", default="1") not in ("0", "false"))
    soc_token: str = field(default_factory=lambda: _first("KAVACH_SOC_TOKEN"))
    approver_timeout: float = field(default_factory=lambda: float(_first("KAVACH_APPROVER_TIMEOUT", default="25")))
    upstream_timeout: float = field(default_factory=lambda: float(_first("KAVACH_UPSTREAM_TIMEOUT", default="20")))

    def public_view(self) -> dict:
        """Configuration safe to print or log: no secrets."""
        return {
            "upstream_url": self.upstream_url,
            "approver_url": self.approver_url,
            "catalog_dir": str(self.catalog_dir),
            "policy_dir": str(self.policy_dir),
            "audit_path": str(self.audit_path),
            "listen": f"{self.host}:{self.port}",
            "broker_token_set": bool(self.broker_token),
            "admin_api": bool(self.admin_token),
            "soc": self.soc_enabled,
        }
