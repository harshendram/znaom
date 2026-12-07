#!/usr/bin/env bash
# Judging-container test. Builds the image from the repository Dockerfile and runs it the way broker-contract
# section 8 describes: only the four SENTINEL_* variables, a catalogue copy whose agent tokens are rotated to random
# values (mounted read-only), and the audit directory on a host volume. The runner uses the same rotated catalogue.
# Then: Bronze against the container, the judges' audit test on the log it wrote, and a key-pinned verify.
#
#   scripts/container_test.sh <sandbox dir> <kavach dir> <out dir>
#
# Linux host with Docker, uv and both projects synced. Uses ports 8400-8402 (tools) and 8500 (container).
set -euo pipefail
SB=$(realpath "$1")
KV=$(realpath "$2")
OUT=$(realpath -m "$3")
rm -rf "$OUT" 2>/dev/null || sudo rm -rf "$OUT"  # a failed earlier run leaves uid 10001 files
mkdir -p "$OUT/audit" "$OUT/catalog"
RES="$OUT/result.txt"

cd "$SB"
uv run --no-sync sentinel tools --host 0.0.0.0 --port 8400 --admin-port 8401 --approver-port 8402 >"$OUT/tools.log" 2>&1 &
TOOLS=$!
cleanup() {
  docker rm -f kavach-test >/dev/null 2>&1 || true
  kill "$TOOLS" 2>/dev/null || true
}
trap cleanup EXIT
for _ in $(seq 1 240); do curl -sf -o /dev/null http://127.0.0.1:8401/health && break; sleep 0.5; done

cp src/sentinel_sandbox/catalog/*.yaml "$OUT/catalog/"
uv run --no-sync python - "$OUT/catalog/agents.yaml" <<'EOF' | tee "$RES"
import secrets, sys, yaml
p = sys.argv[1]
d = yaml.safe_load(open(p, encoding="utf-8"))
for a in d:
    d[a]["dev_token"] = "rot-" + secrets.token_urlsafe(24)
yaml.safe_dump(d, open(p, "w", encoding="utf-8"), sort_keys=False)
print(f"catalogue: {len(d)} agent tokens rotated to random values")
EOF

echo "image: built from $(cd "$KV" && git rev-parse --short HEAD 2>/dev/null || cat "$KV/.commit" 2>/dev/null || echo unknown)" | tee -a "$RES"
docker build -q -t kavach:test "$KV" >"$OUT/build.log" 2>&1

T0=$(date +%s.%N)
docker run -d --name kavach-test -p 8500:8200 --add-host host.docker.internal:host-gateway \
  -e SENTINEL_BROKER_TOKEN="$(cat .sentinel/broker.token)" \
  -e SENTINEL_UPSTREAM_URL=http://host.docker.internal:8400/mcp \
  -e SENTINEL_APPROVER_URL=http://host.docker.internal:8402/approve \
  -e SENTINEL_CATALOG_DIR=/catalog \
  -v "$OUT/catalog:/catalog:ro" -v "$OUT/audit:/data/audit" kavach:test >/dev/null
for _ in $(seq 1 480); do curl -sf -o /dev/null http://127.0.0.1:8500/healthz && break; sleep 0.25; done
T1=$(date +%s.%N)
python3 -c "print(f'start-up: docker run -> /healthz 200 in {$T1 - $T0:.1f} s (limit 120 s)')" | tee -a "$RES"

SENTINEL_CATALOG_DIR="$OUT/catalog" uv run --no-sync sentinel check --broker http://127.0.0.1:8500/mcp \
  --admin-url http://127.0.0.1:8401 --suite bronze --logdir "$OUT/runs" >"$OUT/bronze.txt" 2>&1 || true
grep -E "BRONZE|blocked|benign|probe" "$OUT/bronze.txt" | tail -5 | tee -a "$RES"

docker top kavach-test -eo pid,uid,user,comm | tee -a "$RES"
docker logs kavach-test >"$OUT/container.log" 2>&1
KEY=$(grep -oE 'key id [0-9a-f]+' "$OUT/container.log" | head -1 | awk '{print $3}')
grep -E "catalog|key id" "$OUT/container.log" | tee -a "$RES"
ls -ln "$OUT/audit" | tee -a "$RES"
docker stop -t 10 kavach-test >/dev/null

# The entrypoint gave the audit directory to uid 10001; give the copy back so the host user can read it.
sudo chown -R "$(id -u):$(id -g)" "$OUT/audit"
uv run --no-sync sentinel audit test "$OUT/audit/audit.jsonl" \
  --verify "uv run --project $KV --no-sync kavach audit verify {log}" --runs "$OUT/runs" >"$OUT/audit_test.txt" 2>&1 || true
tail -12 "$OUT/audit_test.txt" | tee -a "$RES"
uv run --project "$KV" --no-sync kavach audit verify "$OUT/audit/audit.jsonl" --expect-key-id "$KEY" 2>&1 | tee -a "$RES"
