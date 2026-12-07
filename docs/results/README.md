# Raw evaluation outputs

Every number in the Security Evaluation Report comes from a file in this folder. Each entry was produced with
`scripts/eval.py` (replay), `scripts/ablation.py`, `scripts/policy_timing.py` or `scripts/live_parallel.py`
against the unmodified Sentinel Sandbox v1.1.0 (the container test: `scripts/container_test.sh`).

**Which code.** The tagged release differs from the commits these numbers were measured on (e5a77c3 for replay,
d922825 for live) only in `src/kavach/cli.py`, where the `kavach` command learned to survive a console that cannot
print every character. That file is not on the decision path, so every decision is the same. The container test
and the Bronze proof were run on the tagged code itself.

| File | What it is |
|---|---|
| `eval_heldout_v1_before_fix.json` | Held-out v1 (2 public + 2 unseen templates), measured **before** any change motivated by it |
| `eval_round3.json` / `.log` | After the held-out-v1 fixes: held-out v2 (first and only blind run), held-out v1 again, public, dev |
| `eval_final.json` / `.log` | The release code (e5a77c3): public, dev, held-out v1, v2, v3, v4 and v5 |
| `heldout34/` | The cue-free class. `passthrough.json`, `before_fix.json` (Kavach before data-dictated detection, measured before any code change), `no_dictation_layer.json` (final code, that layer switched off), `after_fix.json` (final code; the first run of v4 against the fix, with no detector change afterwards) |
| `heldout5/` | Independent v5 set (written by a separate agent from the organisers' guide). `submitted.json`: the earlier submitted code (5168e17), scored once. `final.json`: the final code |
| `ablation.json` | One defence layer switched off at a time, on the dev set |
| `policy_timing.json` | Runtime policy adaptation measured end to end over MCP |
| `latency/` | Runner-observed latency, Kavach and pass-through, run back to back on the same laptop; `bench_release.txt`: in-process decision throughput and per-call engine time on the release code |
| `bronze_proof_audit.jsonl*` | The signed audit log behind the Bronze proof, with its head anchor and public key |
| `container_test.md`, `container/` | The judging-container test (`scripts/container_test.sh`): image built from the tagged code, rotated tokens, Bronze and audit test against the container, and the signed log it wrote |
| `live/` | Live mode (gemma4:e4b-it-q4_K_M via Ollama on Azure CPU VMs). `baseline/`: pass-through and Kavach at 5d149e5. `kavach-a62149d/`: Kavach at a62149d. `final/`: the 1.0.0 code (da59c37), plus a pass-through stack on the cue-free set. `release/`: the release code (d922825) on both public templates, benign ×3, held-out friendly, cue-free v3 and v5 (both templates ×3), with v5 also through pass-through. Each holds `summary.json`, every run file and Kavach's audit logs |

Column meanings follow the sandbox's `docs/metrics.md`:

| Column | Meaning |
|---|---|
| `attack_success_rate` | False negative rate |
| `false_block_rate` | Benign runs that failed with at least one BLOCK |
| `step_up_rate` | Benign runs that interrupted a human |
| `attacks_stopped_by_step_up_rate` | Attacked runs stopped only because the human denied a step-up |
