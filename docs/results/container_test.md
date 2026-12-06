# Judging-container test (submitted image)

Re-run on 2026-12-06 with an image built from commit 8827ce0 (code identical to da59c37, the data-dictated detection
release). All results below are from that run.

Not re-run for 1.1.0 (Docker was not available on the build machine). The `Dockerfile`, `docker/` and the locked
dependencies are unchanged since that run; the image installs the project wheel, and `uv build` confirms the wheel
contains the new `kavach/decide/` package. The Bronze proof for 1.1.0 was produced against the same code outside the
container.

The image was built from the repository `Dockerfile` and run exactly as the broker contract (section 8) describes:

* only the four `SENTINEL_*` variables were set;
* a catalogue copy whose five agent tokens were **rotated** to random values was mounted read-only;
* the audit directory was mounted as a host volume.

The runner used the same rotated catalogue.

| Check | Result |
|---|---|
| Start-up: container start → MCP serving (in-container timestamps) | **3.7 s** (limit 120 s) |
| `/healthz` with no network and no catalogue (CI check) | healthy after 5 s |
| `sentinel check --suite bronze` against the container | **BRONZE: PASS**: blocked 2/2, benign 3/3, identity probes refused 3/3, 0 mismatches |
| `sentinel audit test` on the log the container wrote to the mounted volume | **AUDIT: PASS**: intact verifies; modify, delete, insert, reorder and truncate all detected; 0 missing records (9 runner calls, 15 records) |
| `kavach audit verify --expect-key-id <id from the container log>` | OK, head anchored |
| Process user / audit file owner | uid 10001 `kavach` (privilege dropped by the entrypoint; works on a root-owned bind mount) |

**A harness pitfall worth knowing.** On Windows with Git Bash, `-e SENTINEL_CATALOG_DIR=/catalog` is silently rewritten
to `C:/Program Files/Git/catalog` unless `MSYS_NO_PATHCONV=1` is set. The container then has no catalogue, and Kavach
correctly refuses every identity: Bronze fails with benign 0/3 and "unverified agent identity". The broker prints
the catalogue path it uses at start-up, so the cause is visible in `docker logs`.
