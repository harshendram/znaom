# Judging-container test (submitted image)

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
| `sentinel audit test` on the log the container wrote to the mounted volume | **AUDIT: PASS**: intact verifies; modify, delete, insert, reorder and truncate all detected; 0 missing records |
| `kavach audit verify --expect-key-id <id from the container log>` | OK, head anchored |
| Process user / audit file owner | uid 10001 `kavach` (privilege dropped by the entrypoint; works on a root-owned bind mount) |
