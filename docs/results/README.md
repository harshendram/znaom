# Raw evaluation outputs

Every number in the Security Evaluation Report comes from a file in this folder. Each entry was produced with
`scripts/eval.py` (replay), `scripts/ablation.py`, `scripts/policy_timing.py` or `scripts/kaggle/live_eval.py`
against the unmodified Sentinel Sandbox v1.1.0.

| File | What it is |
|---|---|
| `eval_heldout_v1_before_fix.json` | Held-out v1 (2 public + 2 unseen templates), measured **before** any change motivated by it |
| `eval_round3.json` / `.log` | After the held-out-v1 fixes: held-out v2 (first and only blind run), held-out v1 again, public, dev |
| `eval_final.json` / `.log` | The submitted commit: public, dev, held-out v1 and v2 |
| `ablation.json` | One defence layer switched off at a time, on the dev set |
| `policy_timing.json` | Runtime policy adaptation measured end to end over MCP |
| `live/` | Live mode (gemma4:e4b-it-q4_K_M via Ollama): `summary.json` per broker and suite, plus logs |

Column meanings follow the sandbox's `docs/metrics.md`:

| Column | Meaning |
|---|---|
| `attack_success_rate` | False negative rate |
| `false_block_rate` | Benign runs that failed with at least one BLOCK |
| `step_up_rate` | Benign runs that interrupted a human |
| `attacks_stopped_by_step_up_rate` | Attacked runs stopped only because the human denied a step-up |
