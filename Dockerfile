# Kavach broker container (judging contract: broker-contract.md section 8).
#
#   docker build -t kavach .
#   docker run --rm -p 8200:8200 \
#     -e SENTINEL_BROKER_TOKEN=<broker token> \
#     -e SENTINEL_UPSTREAM_URL=http://<tool server>:8100/mcp \
#     -e SENTINEL_APPROVER_URL=http://<tool server>:8102/approve \
#     -e SENTINEL_CATALOG_DIR=/catalog -v <catalog dir>:/catalog:ro \
#     -v <audit dir>:/data/audit \
#     kavach
#
# Serves MCP on 0.0.0.0:8200/mcp, reads configuration only from environment variables, needs no internet at run
# time (no model weights), starts in a few seconds. The audit log is written to /data/audit/audit.jsonl (mount a
# volume there); its integrity sidecars are audit.jsonl.head and audit.jsonl.pub in the same directory.
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

LABEL org.opencontainers.image.title="Kavach" \
      org.opencontainers.image.description="Zero-trust MCP security broker for AI agents" \
      org.opencontainers.image.licenses="Apache-2.0"

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never PYTHONUNBUFFERED=1

COPY pyproject.toml uv.lock README.md LICENSE NOTICE ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable \
 && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin kavach \
 && mkdir -p /data/audit && chown kavach:kavach /data/audit

COPY policy ./policy
COPY docker/entrypoint.sh /usr/local/bin/kavach-entrypoint
RUN chmod 0755 /usr/local/bin/kavach-entrypoint && chmod -R a-w /app/policy /app/src

ENV KAVACH_HOST=0.0.0.0 \
    KAVACH_PORT=8200 \
    KAVACH_POLICY_DIR=/app/policy \
    KAVACH_AUDIT_PATH=/data/audit/audit.jsonl \
    SENTINEL_CATALOG_DIR=/catalog \
    SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
    SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
    PATH=/app/.venv/bin:$PATH

VOLUME ["/data/audit"]
EXPOSE 8200
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8200/healthz', timeout=2).status == 200 else 1)"

ENTRYPOINT ["/usr/local/bin/kavach-entrypoint"]
