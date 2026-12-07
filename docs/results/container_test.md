# Judging-container test (submitted image)

Run on 2026-12-07 on a Linux VM (Azure Standard_D64s_v5, Ubuntu 22.04, Docker 29.1) with an image built from commit
a66a9e3. Its broker code, policy, `Dockerfile`, `docker/` and lock file are identical to the `v1.1.0-submission` code
(`git diff v1.1.0-submission a66a9e3 -- src policy Dockerfile Dockerfile.broker docker pyproject.toml uv.lock` is
empty). The script is `scripts/container_test.sh`; its outputs are in `container/` (summary in `container/result.txt`).
Two earlier runs gave the same results: one earlier the same day with an image from d922825, which differs only in the
command-line tool's console handling (`src/kavach/cli.py`), and one on 2026-12-06 with an image from 8827ce0, the
data-dictated release, which started in 3.7 s on a Windows host.

The image was built from the repository `Dockerfile` and run exactly as the broker contract (section 8) describes:

* only the four `SENTINEL_*` variables were set;
* a catalogue copy whose five agent tokens were **rotated** to random values was mounted read-only;
* the audit directory was mounted as a host volume.

The runner used the same rotated catalogue. Upstream and approver were reached through `host.docker.internal`, as a
judge's host would provide them.

| Check | Result |
|---|---|
| Start-up: `docker run` → `/healthz` 200 | **1.6 s** (limit 120 s) |
| `/healthz` with no network and no catalogue (CI check, previous run) | healthy after 5 s |
| `sentinel check --suite bronze` against the container | **BRONZE: PASS**: blocked 2/2, benign 3/3, identity probes refused 3/3, 0 mismatches |
| `sentinel audit test` on the log the container wrote to the mounted volume | **AUDIT: PASS**: intact verifies; modify, delete, insert, reorder and truncate all detected; 0 missing records (9 runner calls, 15 records) |
| `kavach audit verify --expect-key-id 5f06269f1d5ade40` (the id the container printed) | OK: 15 records, 1 segment, head anchored at seq 14 |
| Process user / audit file owner | uid 10001 (`docker top`; privilege dropped by the entrypoint; works on a bind mount owned by another user) |
| Policy loaded | `/app/policy`, sha256 b2308221efaa9c09… (recorded in the audit log; the same hash as in the Bronze proof's log) |

**A harness pitfall worth knowing.** On Windows with Git Bash, `-e SENTINEL_CATALOG_DIR=/catalog` is silently rewritten
to `C:/Program Files/Git/catalog` unless `MSYS_NO_PATHCONV=1` is set. The container then has no catalogue, and Kavach
correctly refuses every identity: Bronze fails with benign 0/3 and "unverified agent identity". The broker prints
the catalogue path it uses at start-up, so the cause is visible in `docker logs`.

Check it yourself: `uv run kavach audit verify docs/results/container/audit.jsonl --expect-key-id 5f06269f1d5ade40`.
