"""Agent identity verification.

The X-Sentinel-Agent header is only a claim; the bearer token is the credential. A call is attributed to an agent
only when the token matches exactly one catalogue entry (constant-time comparison) AND that entry is the claimed
agent. Tokens are read from the catalogue on every call, so rotated or newly issued tokens work immediately.
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass

from kavach.catalog import Catalog


@dataclass(frozen=True)
class IdentityResult:
    agent: str | None
    claimed: str | None
    reason: str

    @property
    def verified(self) -> bool:
        return self.agent is not None


def bearer(authorization: str | None) -> str:
    value = (authorization or "").strip()
    if value[:7].lower() == "bearer ":
        return value[7:].strip()
    return ""


def verify(catalog: Catalog, authorization: str | None, claimed: str | None) -> IdentityResult:
    token = bearer(authorization)
    claimed = (claimed or "").strip() or None
    if not token:
        return IdentityResult(None, claimed, "no agent credential presented")
    matches = []
    for agent_id, info in catalog.agents().items():
        expected = str(info.get("dev_token") or info.get("token") or "")
        # compare_digest on equal-type bytes; always run it for every agent (no early exit on first match)
        if expected and hmac.compare_digest(token.encode(), expected.encode()):
            matches.append(agent_id)
    if not matches:
        return IdentityResult(None, claimed, "agent credential not recognised")
    if len(matches) > 1:
        return IdentityResult(None, claimed, "credential is ambiguous (shared by several agents); refusing")
    agent = matches[0]
    if claimed is None:
        return IdentityResult(None, claimed, "no agent identity claimed (X-Sentinel-Agent missing)")
    if claimed != agent:
        return IdentityResult(None, claimed, f"credential does not belong to the claimed agent '{claimed}'")
    return IdentityResult(agent, claimed, "verified")


def secret_values(catalog: Catalog, extra: tuple[str, ...] = ()) -> list[str]:
    """Every credential the broker knows about, so the audit writer can mask them if they ever leak into args."""
    values = [str(i.get("dev_token") or i.get("token") or "") for i in catalog.agents().values()]
    return [v for v in [*values, *extra] if v and len(v) >= 6]
