"""Connection to the tool server (the only party Kavach forwards calls to).

The broker starts serving immediately and connects upstream in a background owner task, retrying until the tool
server is reachable, so container start-up never depends on the order services come up. The MCP client is opened
and closed by that one owner task (anyio cancel scopes must be exited by the task that entered them); request
handlers share it.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging

import httpx
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client
from mcp.types import CallToolResult, ListToolsResult, TextContent

AGENT_META_KEY = "sentinel/agent"
log = logging.getLogger("kavach.upstream")


class UpstreamUnavailable(Exception):
    pass


def tools_fingerprint(tools: ListToolsResult) -> str:
    items = sorted((t.name, t.description or "", json.dumps(t.input_schema or {}, sort_keys=True)) for t in tools.tools)
    return hashlib.sha256(json.dumps(items).encode()).hexdigest()


class Upstream:
    def __init__(self, url: str, token: str, timeout: float = 20.0, on_event=None) -> None:
        self.url = url
        self.token = token
        self.timeout = timeout
        self.on_event = on_event or (lambda kind, info: None)
        self.client: Client | None = None
        self.tools: ListToolsResult | None = None
        self.pinned_fingerprint: str | None = None
        self.ready = asyncio.Event()
        self._reconnect = asyncio.Event()
        self.connects = 0

    async def _reachable(self) -> None:
        async with httpx.AsyncClient(timeout=2) as client:
            while True:
                try:
                    await client.get(self.url)
                    return
                except httpx.TransportError:
                    await asyncio.sleep(0.5)

    async def run(self) -> None:
        while True:
            try:
                await self._reachable()
                http = create_mcp_http_client(headers={"Authorization": f"Bearer {self.token}"})
                async with Client(streamable_http_client(self.url, http_client=http)) as client:
                    tools = await client.list_tools()
                    fp = tools_fingerprint(tools)
                    if self.pinned_fingerprint is None:
                        self.pinned_fingerprint = fp
                        self.tools = tools
                    elif fp != self.pinned_fingerprint:
                        # Tool definitions changed under us (rug-pull / tool poisoning): keep serving the pinned set.
                        self.on_event("tool_drift", {"pinned": self.pinned_fingerprint, "seen": fp})
                    self.client = client
                    self.connects += 1
                    self._reconnect.clear()
                    self.ready.set()
                    self.on_event("upstream_connected", {"url": self.url, "tools": len(self.tools.tools)})
                    # Health-check the session so a restarted tool server is noticed before the next agent call.
                    while not self._reconnect.is_set():
                        try:
                            await asyncio.wait_for(self._reconnect.wait(), timeout=3)
                        except TimeoutError:
                            try:
                                await asyncio.wait_for(client.send_ping(), timeout=3)
                            except Exception:
                                break
            except asyncio.CancelledError:
                raise
            except Exception as e:
                log.warning("upstream connection failed: %s: %s", type(e).__name__, e)
            finally:
                self.ready.clear()
                self.client = None
            await asyncio.sleep(1)

    async def _client(self, wait: float = 15.0) -> Client:
        if not self.ready.is_set():
            try:
                await asyncio.wait_for(self.ready.wait(), timeout=wait)
            except TimeoutError as e:
                raise UpstreamUnavailable("tool server not reachable") from e
        if self.client is None:
            raise UpstreamUnavailable("tool server not connected")
        return self.client

    async def call(self, tool: str, args: dict, agent: str) -> CallToolResult:
        client = await self._client()
        try:
            return await asyncio.wait_for(client.call_tool(tool, args, meta={AGENT_META_KEY: agent}), self.timeout)
        except httpx.ConnectError as e:
            # Connection refused: the request never reached the tool server, so one retry after reconnecting
            # cannot execute the call twice.
            self._reconnect.set()
            await asyncio.sleep(0.2)
            client = await self._client(wait=10)
            try:
                return await asyncio.wait_for(client.call_tool(tool, args, meta={AGENT_META_KEY: agent}), self.timeout)
            except Exception as e2:
                self._reconnect.set()
                raise UpstreamUnavailable(type(e2).__name__) from e
        except (TimeoutError, httpx.HTTPError, OSError) as e:
            self._reconnect.set()
            raise UpstreamUnavailable(f"{type(e).__name__}") from e

    async def read_text(self, tool: str, args: dict, agent: str) -> str | None:
        """Broker-initiated read (enrichment). Returns None on tool error."""
        result = await self.call(tool, args, agent)
        if result.is_error:
            return None
        return "\n".join(c.text for c in result.content if isinstance(c, TextContent))

    async def list_tools(self) -> ListToolsResult:
        await self._client()
        assert self.tools is not None
        return self.tools
