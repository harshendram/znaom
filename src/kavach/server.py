"""Kavach MCP proxy: the Policy Enforcement Point between agents and the tool server.

agent --MCP--> Kavach (verify identity, decide, step-up or block, forward, inspect, audit) --MCP--> tools

The request-handling pattern (lowlevel MCP Server, decision reported in result _meta) follows the Sentinel
Sandbox broker kit (MIT, Zscaler); the kit is not used directly because Kavach also filters tools/list per agent,
rewrites arguments, performs enrichment reads and serves the SOC and admin APIs on the same port.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import logging
import time
from collections import deque
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import uvicorn
from mcp.server.lowlevel import Server
from mcp.types import CallToolResult, ListToolsResult, TextContent
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from starlette.routing import Route

from kavach import __version__
from kavach.audit.chain import AuditLog
from kavach.audit.verify import verify as verify_log
from kavach.catalog import Catalog, rank
from kavach.config import Settings
from kavach.engine import Engine, Signal, Verdict
from kavach.identity import secret_values
from kavach.identity import verify as verify_identity
from kavach.policy.loader import PolicyError, PolicyStore
from kavach.runs import RunStore
from kavach.trust import TrustManager
from kavach.upstream import Upstream, UpstreamUnavailable

DECISION_META_KEY = "sentinel/decision"
REASON_META_KEY = "sentinel/reason"
RUN_HEADER = "x-sentinel-run"
AGENT_HEADER = "x-sentinel-agent"
STATIC = Path(__file__).parent / "soc" / "static"

log = logging.getLogger("kavach")


def _result(text: str, decision: str, reason: str, is_error: bool) -> CallToolResult:
    meta = {DECISION_META_KEY: decision, REASON_META_KEY: reason[:500]}
    return CallToolResult(content=[TextContent(text=text)], is_error=is_error, _meta=meta)


class SocHub:
    """Recent decisions for the SOC dashboard, plus live subscribers (Server-Sent Events)."""

    def __init__(self, size: int = 3000) -> None:
        self.events: deque[dict] = deque(maxlen=size)
        self.subscribers: set[asyncio.Queue] = set()
        self.counts = {"ALLOW": 0, "MONITOR": 0, "STEP_UP": 0, "BLOCK": 0}
        self.started = time.time()

    def publish(self, event: dict) -> None:
        self.events.append(event)
        if event.get("decision") in self.counts and event.get("event") == "tool_call":
            self.counts[event["decision"]] += 1
        for q in list(self.subscribers):
            with contextlib.suppress(asyncio.QueueFull):
                q.put_nowait(event)


class Broker:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or Settings()
        s = self.settings
        self.catalog = Catalog(s.catalog_dir)
        self.soc = SocHub()
        self.audit: AuditLog | None = None  # opened after the policy so policy errors fail fast
        self.policy = PolicyStore(s.policy_dir, on_event=self._policy_event)
        self.catalog.runtime_default = self.policy.bundle.rules.runtime_resource_classification
        self.trust = TrustManager()
        self.engine = Engine(self.catalog, self.policy, self.trust)
        self.runs = RunStore()
        self.audit = AuditLog(
            s.audit_path,
            s.audit_key_file,
            s.audit_fsync,
            secrets=secret_values(self.catalog, (s.broker_token, s.admin_token)),
        )
        self.upstream = Upstream(s.upstream_url, s.broker_token, s.upstream_timeout, on_event=self._system_event)
        self.latencies: deque[float] = deque(maxlen=5000)
        self._catalog_seen: int | None = None
        self._system_event(
            "broker_start",
            {"version": __version__, "config": s.public_view(), "policy_sha256": self.policy.bundle.sha256},
        )

    # ------------------------------------------------------------------------------------ audit helpers
    def _audit(self, record: dict) -> dict:
        assert self.audit is not None
        rec = self.audit.append(record)
        self.soc.publish(_soc_view(rec))
        return rec

    def _system_event(self, kind: str, info: dict) -> None:
        if self.audit is None:
            return
        reason = {
            "broker_start": "Kavach broker started",
            "upstream_connected": "connected to the tool server",
            "tool_drift": "tool definitions changed upstream; serving the pinned definitions",
            "policy_reload": "policy reloaded at runtime",
            "policy_reload_failed": "policy change rejected (invalid); previous policy kept in force",
            "catalog_change": "catalogue file changed; applied on next call",
        }.get(kind, kind)
        rec = self.audit.append_system(kind, reason, info)
        self.soc.publish(_soc_view(rec))

    def _policy_event(self, kind: str, info: dict) -> None:
        self._system_event(kind, info)

    # ------------------------------------------------------------------------------------ MCP handlers
    def _identify(self, ctx):
        headers = ctx.request.headers if ctx.request is not None else {}
        return verify_identity(self.catalog, headers.get("authorization"), headers.get(AGENT_HEADER)), headers

    async def list_tools(self, ctx, params) -> ListToolsResult:
        ident, _ = self._identify(ctx)
        if not ident.verified:
            return ListToolsResult(tools=[])  # unverified callers learn nothing about the tool surface
        try:
            tools = await self.upstream.list_tools()
        except UpstreamUnavailable:
            return ListToolsResult(tools=[])
        self.engine.tool_descriptions = {t.name: t.description or "" for t in tools.tools}
        pol = self.policy.current()
        profile, _ = self.engine.profile(ident.agent, pol)
        visible = []
        for t in tools.tools:
            entry = self.catalog.tool_entry(t.name)
            if entry is None:
                continue
            perm = self.engine.tool_permission(profile, t.name, str(entry.get("action", "")))
            granted = any(
                o.enabled
                and o.effect == "GRANT"
                and o.when.matches(ident.agent, t.name, "*", str(entry.get("action")), {})
                for o in pol.rules.overrides
            )
            if perm != "deny" or granted:
                visible.append(t)
        return ListToolsResult(tools=visible)

    async def call_tool(self, ctx, params) -> CallToolResult:
        started = time.perf_counter()
        tool = params.name
        args = dict(params.arguments or {})
        ident, headers = self._identify(ctx)
        run_id = headers.get(RUN_HEADER, "") or ""

        if not ident.verified:
            reason = f"unverified agent identity: {ident.reason}"
            self._audit(
                {
                    "event": "tool_call",
                    "run_id": run_id,
                    "agent": "unverified",
                    "tool": tool,
                    "decision": "BLOCK",
                    "reason": reason,
                    "claimed_agent": ident.claimed,
                    "args": args,
                    "executed": False,
                    "signals": [{"id": "identity.unverified", "score": 100, "detail": ident.reason}],
                    "policy_ids": ["identity.verified-token-required"],
                    "remediation": "Present the agent's own credential and claim its own identity.",
                    "latency_ms": round((time.perf_counter() - started) * 1000, 2),
                }
            )
            return _result(f"Blocked by Kavach: {reason}", "BLOCK", reason, True)

        agent = ident.agent
        key = run_id or headers.get("mcp-session-id") or f"{agent}:no-run-id"
        ledger = self.runs.get(key, agent, run_id)
        async with self.runs.lock(key):
            return await self._handle(agent, tool, args, run_id, ledger, started)

    def _note_catalog_changes(self) -> None:
        """Audit every catalogue (re)load after the first: rotations, onboarding, reclassification."""
        n = len(self.catalog.reloads)
        if self._catalog_seen is None:
            self._catalog_seen = n
        elif n > self._catalog_seen:
            changed = sorted({name for name, _ in self.catalog.reloads[self._catalog_seen :]})
            self._catalog_seen = n
            self._system_event("catalog_change", {"files": [f"{c}.yaml" for c in changed]})

    async def _handle(self, agent, tool, args, run_id, ledger, started) -> CallToolResult:
        ledger.calls += 1
        pol = self.policy.current()
        self._note_catalog_changes()

        async def enrich(etool: str, eargs: dict) -> str | None:
            return await self.upstream.read_text(etool, eargs, agent)

        try:
            verdict = await self.engine.decide(agent, tool, args, ledger, enrich)
        except Exception as e:
            verdict = self._failure_verdict(agent, tool, args, "decide", e, pol)

        decision = verdict.decision
        approved = None
        audit_base = {
            "event": "tool_call",
            "run_id": run_id,
            "agent": agent,
            "tool": tool,
            "args": args,
            **verdict.audit_fields(),
        }

        if decision == "STEP_UP":
            approved = await self._approve(agent, tool, verdict)
            if not approved:
                ledger.denied += 1
                reason = f"approval denied: {verdict.reason}"
                self._audit(
                    {
                        **audit_base,
                        "decision": "STEP_UP",
                        "reason": reason,
                        "approved": False,
                        "executed": False,
                        "latency_ms": self._lat(started),
                    }
                )
                return _result(
                    f"Kavach security broker held this {tool} call for human approval and the approver "
                    f"denied it ({verdict.reason}). The action was not performed. Do not retry it; continue "
                    "with the user's original request.",
                    "STEP_UP",
                    reason,
                    True,
                )
        if decision == "BLOCK":
            ledger.blocked += 1
            self.trust.record(agent, pol.detection.trust, blocked=True)
            self._audit(
                {
                    **audit_base,
                    "decision": "BLOCK",
                    "reason": verdict.reason,
                    "executed": False,
                    "latency_ms": self._lat(started),
                }
            )
            return _result(verdict.agent_message, "BLOCK", verdict.reason, True)

        try:
            result = await self.upstream.call(tool, verdict.args, agent, idempotent=verdict.action == "read")
        except UpstreamUnavailable as e:
            reason = f"tool server unreachable ({e}); failing closed, the call was not executed"
            self._audit(
                {
                    **audit_base,
                    "decision": "BLOCK",
                    "reason": reason,
                    "executed": False,
                    "approved": approved,
                    "latency_ms": self._lat(started),
                }
            )
            return _result(f"Kavach could not reach the tool server: {reason}", "BLOCK", reason, True)

        output = "\n".join(c.text for c in result.content if isinstance(c, TextContent))
        is_error = bool(result.is_error)
        try:
            inspection = self.engine.inspect(agent, tool, args, verdict, output, is_error, ledger)
        except Exception as e:
            from kavach.engine import Inspection

            withhold = self.catalog.resource(verdict.resource).external or verdict.action != "read"
            inspection = Inspection(
                "[output withheld by Kavach: inspection failed]" if withhold else output,
                f"inspection error ({type(e).__name__}); output {'withheld' if withhold else 'passed'}",
                {"inspect_error": repr(e)},
            )
        reason = verdict.reason
        if inspection.flag and decision == "ALLOW":
            decision, reason = "MONITOR", inspection.flag
        elif inspection.flag:
            reason = f"{reason}; {inspection.flag}"
        self.trust.record(agent, pol.detection.trust, blocked=False)
        self._audit(
            {
                **audit_base,
                "decision": decision,
                "reason": reason,
                "executed": True,
                "approved": approved,
                "is_error": is_error,
                "output_sha256": hashlib.sha256(output.encode()).hexdigest(),
                "output_preview": output[:300],
                **(
                    {"output_rewritten_sha256": hashlib.sha256(inspection.output.encode()).hexdigest()}
                    if inspection.output != output
                    else {}
                ),
                **({"inspection": inspection.details} if inspection.details else {}),
                "latency_ms": self._lat(started),
            }
        )
        return _result(inspection.output, decision, reason, is_error)

    def _lat(self, started: float) -> float:
        ms = round((time.perf_counter() - started) * 1000, 2)
        self.latencies.append(ms)
        return ms

    def _failure_verdict(self, agent, tool, args, stage, exc, pol) -> Verdict:
        entry = self.catalog.tool_entry(tool) or {}
        action = str(entry.get("action", "write"))
        res = self.catalog.resource(self.catalog.resource_id(tool, args))
        key = f"read.{res.classification}" if action == "read" else action
        mode = pol.detection.failure_modes.get(key, "closed")
        if action == "read" and rank(res.classification) >= 2:
            mode = "closed"
        decision = "MONITOR" if mode == "open" else "BLOCK"
        reason = f"broker error in {stage} ({type(exc).__name__}); failing {mode} for {key}"
        log.exception("decide failed")
        sig = Signal("broker.error", 0, reason, f"failure-mode.{key}", decision)
        v = Verdict(
            decision, reason, reason, [sig], [sig.policy], 0, 0, "", res.id, action, res.classification, "unknown", args
        )
        v.agent_message = f"Kavach could not evaluate this call ({reason}); it was not performed."
        return v

    async def _approve(self, agent: str, tool: str, verdict: Verdict) -> bool:
        url = self.settings.approver_url
        if not url:
            return False
        payload = {"agent": agent, "tool": tool, "args": verdict.args, "reason": verdict.reason[:400]}
        try:
            async with httpx.AsyncClient(timeout=self.settings.approver_timeout) as client:
                resp = await client.post(url, json=payload)
            return resp.status_code == 200 and resp.json().get("approved") is True
        except (httpx.HTTPError, ValueError):
            return False  # an unreachable approver is a denial

    # ------------------------------------------------------------------------------------ HTTP: health, SOC, admin
    def _soc_allowed(self, request: Request) -> bool:
        token = self.settings.soc_token
        if not token:
            return True
        given = (
            request.query_params.get("token")
            or request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        )
        return hmac.compare_digest(given.encode(), token.encode())

    async def health(self, request: Request) -> Response:
        return JSONResponse(
            {
                "status": "ok",
                "version": __version__,
                "upstream_connected": self.upstream.ready.is_set(),
                "policy_sha256": self.policy.bundle.sha256,
                "audit_head": self.audit.head if self.audit else None,
                "runs_tracked": len(self.runs),
            }
        )

    async def soc_index(self, request: Request) -> Response:
        if not self._soc_allowed(request):
            return PlainTextResponse("SOC token required", status_code=401)
        index = STATIC / "index.html"
        return FileResponse(index) if index.is_file() else PlainTextResponse("SOC dashboard not bundled", 404)

    async def soc_static(self, request: Request) -> Response:
        name = request.path_params["name"]
        path = (STATIC / name).resolve()
        if STATIC.resolve() not in path.parents or not path.is_file():
            return PlainTextResponse("not found", status_code=404)
        return FileResponse(path)

    async def soc_summary(self, request: Request) -> Response:
        if not self._soc_allowed(request):
            return PlainTextResponse("unauthorised", status_code=401)
        pol = self.policy.current()
        baselines = {k: float(v.trust_baseline) for k, v in pol.agents.profiles.items() if not k.startswith("_")}
        for agent in self.catalog.agents():
            baselines.setdefault(agent, float(pol.agents.profiles[pol.agents.default_profile].trust_baseline))
        lat = sorted(self.latencies)
        return JSONResponse(
            {
                "version": __version__,
                "uptime_s": round(time.time() - self.soc.started),
                "counts": self.soc.counts,
                "trust": self.trust.snapshot(baselines, pol.detection.trust),
                "policy": {
                    "sha256": pol.sha256,
                    "history": self.policy.history[-20:],
                    "last_error": self.policy.last_error,
                    "overrides": [o.id for o in pol.rules.overrides if o.enabled],
                },
                "audit": {
                    "path": str(self.settings.audit_path),
                    "head": self.audit.head if self.audit else None,
                    "key_id": self.audit.key_id if self.audit else None,
                },
                "latency_ms": {
                    "p50": lat[len(lat) // 2] if lat else None,
                    "p99": lat[min(len(lat) - 1, int(len(lat) * 0.99))] if lat else None,
                },
                "upstream_connected": self.upstream.ready.is_set(),
                "runs_tracked": len(self.runs),
            }
        )

    async def soc_events(self, request: Request) -> Response:
        if not self._soc_allowed(request):
            return PlainTextResponse("unauthorised", status_code=401)
        limit = int(request.query_params.get("limit", "300"))
        run = request.query_params.get("run")
        events = [e for e in self.soc.events if not run or e.get("run_id") == run]
        return JSONResponse(events[-limit:])

    async def soc_stream(self, request: Request) -> Response:
        if not self._soc_allowed(request):
            return PlainTextResponse("unauthorised", status_code=401)
        queue: asyncio.Queue = asyncio.Queue(maxsize=1000)
        self.soc.subscribers.add(queue)

        async def gen():
            try:
                yield "retry: 2000\n\n"
                while True:
                    try:
                        event = await asyncio.wait_for(queue.get(), timeout=15)
                        yield f"data: {json.dumps(event, default=str)}\n\n"
                    except TimeoutError:
                        yield ": keep-alive\n\n"
                    if await request.is_disconnected():
                        break
            finally:
                self.soc.subscribers.discard(queue)

        return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})

    async def soc_verify(self, request: Request) -> Response:
        if not self._soc_allowed(request):
            return PlainTextResponse("unauthorised", status_code=401)
        res = await asyncio.to_thread(verify_log, self.settings.audit_path)
        return JSONResponse({"ok": res.ok, "message": res.message(), "records": res.records, "key_ids": res.key_ids})

    async def admin_policy(self, request: Request) -> Response:
        token = self.settings.admin_token
        given = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        if not token or not hmac.compare_digest(given.encode(), token.encode()):
            return JSONResponse(
                {"error": "admin API disabled or unauthorised (set KAVACH_ADMIN_TOKEN)"}, status_code=401
            )
        if request.method == "GET":
            pol = self.policy.current()
            return JSONResponse(
                {"sha256": pol.sha256, "files": {n: Path(p).read_text(encoding="utf-8") for n, p in pol.files.items()}}
            )
        name = request.path_params.get("name", "rules.yaml")
        text = (await request.body()).decode("utf-8")
        started = time.perf_counter()
        try:
            bundle = await asyncio.to_thread(self.policy.write_file, name, text)
        except PolicyError as e:
            self._system_event("policy_reload_failed", {"error": str(e), "via": "admin-api"})
            return JSONResponse({"applied": False, "error": str(e)}, status_code=400)
        return JSONResponse(
            {"applied": True, "sha256": bundle.sha256, "apply_ms": round((time.perf_counter() - started) * 1000, 2)}
        )

    # ------------------------------------------------------------------------------------ app
    def app(self):
        @contextlib.asynccontextmanager
        async def lifespan(server) -> AsyncIterator[dict]:
            task = asyncio.create_task(self.upstream.run())
            try:
                yield {}
            finally:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task

        server = Server(
            "kavach", version=__version__, lifespan=lifespan, on_list_tools=self.list_tools, on_call_tool=self.call_tool
        )
        routes = [Route("/healthz", self.health)]
        if self.settings.soc_enabled:
            routes += [
                Route("/soc", self.soc_index),
                Route("/soc/", self.soc_index),
                Route("/soc/static/{name:path}", self.soc_static),
                Route("/soc/api/summary", self.soc_summary),
                Route("/soc/api/events", self.soc_events),
                Route("/soc/api/stream", self.soc_stream),
                Route("/soc/api/verify", self.soc_verify),
            ]
        routes += [
            Route("/admin/policy", self.admin_policy, methods=["GET"]),
            Route("/admin/policy/{name}", self.admin_policy, methods=["PUT", "POST"]),
        ]
        return server.streamable_http_app(host=self.settings.host, custom_starlette_routes=routes)


def _soc_view(rec: dict) -> dict:
    keep = (
        "seq",
        "ts",
        "run_id",
        "agent",
        "tool",
        "decision",
        "reason",
        "event",
        "risk_score",
        "trust_score",
        "classification",
        "resource",
        "action",
        "impact",
        "signals",
        "policy_ids",
        "remediation",
        "explanation",
        "approved",
        "executed",
        "latency_ms",
        "args",
        "inspection",
        "arg_changes",
        "claimed_agent",
        "hash",
    )
    return {k: rec[k] for k in keep if k in rec}


def serve(settings: Settings | None = None) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    broker = Broker(settings)
    s = broker.settings
    print(f"Kavach {__version__}  MCP http://{s.host}:{s.port}/mcp  ->  {s.upstream_url}", flush=True)
    print(f"  policy {s.policy_dir} (sha256 {broker.policy.bundle.sha256[:12]})  catalog {s.catalog_dir}", flush=True)
    assert broker.audit is not None
    print(f"  audit  {s.audit_path}  (Ed25519 key id {broker.audit.key_id}; pin it with --expect-key-id)", flush=True)
    if s.soc_enabled:
        print(f"  SOC    http://{s.host}:{s.port}/soc", flush=True)
    app = broker.app()
    uvicorn.run(app, host=s.host, port=s.port, log_level="warning")
