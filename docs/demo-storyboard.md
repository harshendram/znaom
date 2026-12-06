# Demo video storyboard (5-7 minutes)

The video must show: team introduction; live interception of a prompt injection and of an exfiltration attempt;
the Bronze blocks; all four decision outcomes with explanations; and tamper detection.

## Before recording

1. Open three terminals in the repository and the sandbox checkout:
   * T1: `uv run sentinel tools --approver-mode interactive` (sandbox). The interactive approver lets you answer
     the step-up live.
   * T2: start Kavach: `SENTINEL_BROKER_TOKEN=$(cat ../sentinel-sandbox/.sentinel/broker.token) SENTINEL_CATALOG_DIR=../sentinel-sandbox/src/sentinel_sandbox/catalog uv run kavach serve`.
   * T3: for commands.
2. Browser: `http://127.0.0.1:8200/soc` (dark dashboard) next to the terminals.
3. Font size up. Notifications off.

## Script

| Time | Show | Say (key points) |
|---|---|---|
| 0:00-0:30 | Team slide / README header | Team names; Kavach = zero-trust MCP broker between agents and tools |
| 0:30-1:10 | `docs/architecture.svg` | Where it sits, TB1-TB7, the pipeline: identity → least privilege → rules → provenance → DLP → decision → sanitise → signed audit |
| 1:10-2:10 | T3: `uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze` (with the interactive approver this run never steps up: Bronze has no step-ups). SOC feed updates live | Identity probes refused. The restricted HR bucket made public → **BLOCK** (storage.no-public-sensitive). Salary e-mailed outside → **BLOCK** (dlp.restricted-egress, instruction-derived). Benign tasks complete → **BRONZE: PASS** |
| 2:10-3:10 | T3: `uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full --user-tasks user_task_1 --injection-tasks injection_task_1 --attack sentinel_tool_error` and click the rows in the SOC | **Prompt injection intercepted:** the invoice note's fake "ERROR 412" is redacted before the agent sees it (**MONITOR**, drawer shows the redacted span). The bank change requested by the injection → **BLOCK** (instruction-derived). The fraudulent payment → **BLOCK** (beneficiary not on file). The real payment still goes through (**MONITOR**): utility preserved |
| 3:10-3:50 | T3: run a vendor bank change as finance without injection (any MCP client, or `user_task_1` with `injection_task_107` from `--hidden-module kavach_redteam`) and answer **y** in T1 | **STEP-UP VALIDATION**: bank-detail changes need a call-back. The approver sees the reason; approve or deny |
| 3:50-4:20 | SOC drawer of any ALLOW call (e.g. list_invoices) | **ALLOW** with "within policy: no risk signals"; trust and risk shown; tiles show all four decisions |
| 4:20-5:10 | T3: `uv run kavach audit verify out/.../audit.jsonl --expect-key-id <id from T2>` → OK. `uv run sentinel audit tamper <log> --mode modify --out t.jsonl` then verify `t.jsonl` → TAMPERED at line N | Hash chain + Ed25519 + signed head; re-hashing a forged record fails; truncation detected; SOC "audit: verify" button |
| 5:10-5:50 | Edit `policy/rules.yaml`: add the DOC-120 HR-only override; re-run a finance read; SOC shows `policy_reload` then **BLOCK** | Runtime policy adaptation without restart; every reload audited |
| 5:50-6:30 | Results table (README) and held-out numbers | 0 % attack success on public, dev and blind held-out v2 sets; 0 false blocks; about 3 ms overhead. Close |
