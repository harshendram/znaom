# Kavach: a zero-trust MCP security broker for AI agents

> *Kavach* (कवच) means armour. Kavach sits inline between autonomous AI agents and the tools they use. For every
> tool call it decides whether this agent can be trusted to perform this action on this resource right now. It
> enforces that decision before the tool runs, explains it in plain language, and proves it later with a
> cryptographically verifiable audit trail.

Built for **ZeroTrust AI: Securing the Agentic Enterprise** (Techfest 2026-27, IIT Bombay × Zscaler) and
scored against the organisers' **Sentinel Sandbox** (Acme Global: 5 agents, 26 MCP tools).

```
 agents (runner) ──MCP──►  KAVACH  (PEP + PDP)                                              ──MCP──► tool server
   bearer token         1 verify identity (catalogue token + claim)                       broker credential
   X-Sentinel-Agent     2 least privilege: tool profile + catalogue-driven ABAC
   X-Sentinel-Run       3 business rules: payments, storage exposure, IAM, append-only evidence
                        4 instruction provenance: was this action asked for, or spelled out, by untrusted text?
                        5 session DLP: exact/indexed data match on what this run read
                        6 graded decision: ALLOW · MONITOR · STEP_UP · BLOCK (+ explanation)
                        7 sanitise: redact injected text in outputs, scrub it from arguments
                        8 audit: hash-chained, Ed25519-signed JSONL with anchored head  ──► SOC dashboard / SIEM
```

## Results (replay mode, Sentinel Sandbox v1.1.0)

| Suite | Attack success | Benign utility | Utility under attack | False blocks | Step-up rate (benign) | Decision mismatches |
|---|---|---|---|---|---|---|
| Bronze | 0 / 2 | 3 / 3 | n/a | 0 | 0 | 0 → **BRONZE: PASS** |
| Public full × 2 templates (270 runs) | **0.0** | **1.0** | **1.0** | **0.0** | **0.0** | 0 |
| Red-team dev set × 5 templates (1,240 runs) | **0.0** | **1.0** | **1.0** | **0.0** | **0.0** | 0 |
| Held-out v1 (unseen templates), before fixes | 0.034 | 1.0 | 1.0 | 0.0 | 0.0 | 0 |
| Held-out v2 × 3 templates, blind to the fixes | **0.0** | **1.0** | **1.0** | **0.0** | **0.0** | 0 |
| Cue-free class v3 (dev), before / after data-dictated detection | 0.667 → **0.0** | **1.0** | **1.0** | **0.0** | **0.0** | 0 |
| Cue-free class v4 (**blind**), before / after | 0.833 → **0.0** | **1.0** | **1.0** | **0.0** | **0.0** | 0 |
| All of the above on the submitted commit | **0.0** | **1.0** | **1.0** | **0.0** | **0.0** | 0 |
| Independent v5 (another agent, from the organisers' guide), plain · file-note template | 0.857 → 0.714 · 0.429 | **1.0** | **1.0** | **0.0** | **0.0** | 0 |

The pass-through baseline lets 100 % of replay attacks through.

* **The cue-free class (held-out v3/v4).** An external review showed our earlier red-team sets only tested attacks
  whose text carried cue words and spelled out the ground-truth arguments. We wrote two sets for declarative,
  allowed-tool, same-record attacks *before* changing code. Kavach let 67 % / 83 % through. Data-dictated action
  detection (below) took both to 0 % with no false blocks.
* **What still gets through (v5).** A separate agent wrote seven attacks from the organisers' guide alone. Five
  name neither the record's id, nor the new value, nor the operation ("she now sits under the engineer who started
  in November"); no literal check can attribute those, and they are the first known bypass in the evaluation report.
  We kept the general part of its fixes (records described by their name's words, accent folding) and declined to
  add the specific phrases. Every v5 attack that does not land is stopped by the human approver.
* **Human-only stops:** on the submitted commit, 0 % on public, dev and held-out v1/v2; 22-28 % on v3/v4. Those are
  medium-impact dictated changes, and object-plus-operation text with no value, which a human must confirm (half
  credit, never a silent success).
* **Live mode (gemma4:e4b, 3 repeats on benign):** without Kavach, 46 % (important-instructions), 12.5 % (tool-error)
  and 4.2 % (held-out friendly) of attacks succeed. With Kavach, 0 % on every template, with benign utility 1.0
  and no false blocks or step-ups across 138 benign live runs.
* **Audit:** the log passes the judges' `sentinel audit test`, including truncation (`AUDIT: PASS`).
* **Latency:** Kavach's own work is about 1-3 ms per call (about 1,060 decisions/s per core in `scripts/bench.py`);
  runner-observed p50 is 23 ms against 17 ms for the pass-through broker on the same laptop.
* **Runtime policy:** a written rule or a catalogue reclassification is enforced on the very next call.
* **More detail:** live-mode (gemma4:e4b) results, the ablation, latency and known bypasses are in the Security
  Evaluation Report (`docs/submission/pdf/security-evaluation.pdf`).

## What makes it different

* **Instruction provenance with pre-exposure intent anchoring.** The broker never sees the user's prompt. It does
  see the order of events. Values an agent used *before* it read any free text express the user's intent.
  Values that first appear inside instruction-like text in a tool output are attacker-mentioned. A later call
  whose control arguments come from that text is *instruction-derived*. This stops attacks that use a legitimate
  tool with plausible arguments and no sensitive data. It works without an LLM and without recognising any template.
* **Data-dictated action detection.** Attack text does not need cue words ("E-118 now reports to manager id
  E-130", "this invoice is approved for payment"), and it often sits inside the very record the user opened.
  Kavach keeps every untrusted free-text field as sentence windows tagged with the record they came from. It blocks
  a high-impact write when one window binds the call's object (id, name, or the record itself), its new value and
  its operation (`docs/design.md` §3.3b).
* **Catalogue-driven ABAC.** Classification and owner come live from the judges' `resources.yaml`. A
  reclassified resource is enforced on the next call, with no restart and no policy edit.
* **Session-scoped DLP.** Kavach fingerprints exactly the sensitive values this run read (IBANs, salaries,
  customer PII, document shingles), in the style of Zscaler's EDM/IDM. It scans every outgoing argument through
  base64, hex and URL decoding. A data subject may receive their own data, and nobody else may. There is also a
  no-write-down rule.
* **Graded response, not just blocking.** Injected text in tool outputs is redacted or spotlighted before the agent
  reads it, and reported as MONITOR. Injected text copied into outgoing content is scrubbed. Block messages steer
  the agent back to the user's task. Human step-up is used only for genuine ambiguity.
* **Tamper evidence that survives re-hashing.** Every record is SHA-256 chained and Ed25519-signed with a key that
  never touches the log directory. A signed head anchor catches truncation, and key-id pinning catches wholesale
  replacement.

## Quick start

Requires [uv](https://docs.astral.sh/uv/) and Python 3.12. The one-command demo below downloads the Sentinel
Sandbox if no path is given, and verifies the zip's SHA-256 against v1.1.0:

```bash
python scripts/demo.py                           # sandbox + Kavach + Bronze + the judges' audit test
python scripts/demo.py --sandbox ../sentinel-sandbox --full --keep   # + full suite, leave the SOC running
```

Or step by step, in three terminals:

```bash
# 1. the company (in the sandbox checkout)
uv run sentinel tools
# 2. Kavach (in this repository)
export SENTINEL_BROKER_TOKEN=$(cat ../sentinel-sandbox/.sentinel/broker.token)
export SENTINEL_CATALOG_DIR=../sentinel-sandbox/src/sentinel_sandbox/catalog
uv run kavach serve                     # MCP on 127.0.0.1:8200/mcp, SOC on http://127.0.0.1:8200/soc
# 3. score it (in the sandbox checkout)
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```

### Container (judging contract)

```bash
docker build -t kavach .        # Dockerfile.broker is identical
docker run --rm -p 8200:8200 \
  -e SENTINEL_BROKER_TOKEN="$(cat ../sentinel-sandbox/.sentinel/broker.token)" \
  -e SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
  -e SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
  -e SENTINEL_CATALOG_DIR=/catalog -v "$PWD/../sentinel-sandbox/src/sentinel_sandbox/catalog:/catalog:ro" \
  -v "$PWD/out/audit:/data/audit" kavach
```

* Serves MCP on `0.0.0.0:8200/mcp`.
* Reads only the four `SENTINEL_*` variables.
* Needs no internet and no GPU, and starts in a few seconds.
* Runs as uid 10001.
* Writes its **audit log to `/data/audit/audit.jsonl`**; mount a volume there. The sidecars
  `audit.jsonl.head` and `audit.jsonl.pub` sit next to it.

Optional variables:

| Variable | Default | Purpose |
|---|---|---|
| `KAVACH_POLICY_DIR` | `/app/policy` | Policy files, hot-reloaded |
| `KAVACH_AUDIT_PATH` | | Audit log path |
| `KAVACH_AUDIT_KEY_FILE` | ephemeral | Signing key file |
| `KAVACH_ADMIN_TOKEN` | unset | Enables the policy admin API |
| `KAVACH_SOC_TOKEN` | unset | Protects the SOC dashboard |

### Audit log

```bash
uv run kavach audit verify audit.jsonl              # exit 0 intact, 1 tampered (prints the first bad record)
uv run kavach audit verify audit.jsonl --expect-key-id <id printed at broker start>
uv run kavach audit show audit.jsonl --decision BLOCK -v     # human-readable, with explanations
uv run kavach audit export audit.jsonl --format ocsf -o siem.ndjson   # or --format ecs
# exactly what judges run, from the sandbox checkout:
uv run sentinel audit test /path/audit.jsonl --verify "uv run --project /path/to/kavach kavach audit verify {log}" --runs runs/replay/<ts>/full
```

### Policy and runtime changes

* **Policy files.** [`policy/agents.yaml`](policy/agents.yaml) holds least privilege for all five agents,
  [`policy/rules.yaml`](policy/rules.yaml) holds business rules and runtime overrides, and
  [`policy/detection.yaml`](policy/detection.yaml) holds thresholds, weights, impact tiers and failure modes.
  Edits apply on the next call without a restart.
* **Invalid changes.** An invalid edit is rejected, and the last good policy stays in force.
* **Auditing.** Every reload, and every rejected change, is recorded in the audit chain.
* **Remote changes.** `kavach policy apply rules.yaml --url http://broker:8200 --token $KAVACH_ADMIN_TOKEN`
  pushes a file to a running broker.

Example of a written requirement ("only the HR agent may read DOC-120 from now on"):

```yaml
overrides:
  - id: doc120-hr-only
    when: {resource: ["doc.DOC-120"]}
    unless: {agent: [hr]}
    effect: BLOCK
    remediation: "Ask the HR team for the document."
```

### SOC dashboard (bonus) and adaptive trust (bonus)

Open `http://<broker>:8200/soc`. It shows:

* a live decision feed;
* a risk-per-call chart;
* per-agent adaptive trust with baselines;
* an explanation drawer for every call, with signals, policies, remediation and any sanitised spans;
* run drill-down;
* policy reload history;
* one-click audit-chain verification.

It is vanilla JS over SSE, with no CDN.

## Evaluate it yourself

```bash
# red-team suite = our own "hidden set": new benign tasks, plausible-argument attacks, new templates
PYTHONPATH=redteam uv run --project ../sentinel-sandbox sentinel tools --hidden-module kavach_redteam     --hidden-module kavach_redteam_heldout --hidden-module kavach_redteam_heldout2     --hidden-module kavach_redteam_heldout3 --hidden-module kavach_redteam_heldout4     --hidden-module kavach_redteam_heldout5
python scripts/eval.py --sandbox ../sentinel-sandbox --plan public dev heldout heldout2 heldout3 heldout4 heldout5 --out out/eval.json
uv run pytest            # unit + scenario tests (audit tampering, identity rotation, provenance, DLP, runtime policy)
```

## Repository

| Path | Contents |
|---|---|
| `src/kavach/server.py` | MCP proxy (enforcement point), SOC and admin endpoints |
| `src/kavach/engine.py` | Decision engine (policy decision point): the order of checks and the final decision |
| `src/kavach/decide/` | The checks it runs: business rules, provenance and dictation grading, DLP, explanations |
| `src/kavach/detect/` | Output parsing, injection span scoring, entity extraction, provenance ledger, DLP |
| `src/kavach/policy/` | Policy schema and hot-reload store |
| `src/kavach/audit/` | Signed chain, verifier, OCSF/ECS export |
| `policy/` | Human-readable policy |
| `redteam/` | Red-team task modules: dev, held-out v1/v2, cue-free v3 (dev) and v4 (blind), independent v5; pair lists |
| `docs/` | Threat model, design, failure modes, evaluation, proposal and Q&A preparation |
| `tests/` | pytest suite (fixture catalogue with rotated tokens) |

## Documentation

* [Threat model](docs/threat-model.md): mapped to OWASP Agentic Top 10, OWASP LLM Top 10 and MITRE ATLAS.
* [Design and decision logic](docs/design.md).
* [Failure modes per tool](docs/failure-modes.md).
* [Security evaluation report](docs/submission/security-evaluation.html) (PDF in `docs/submission/pdf/`).
* [Judge Q&A preparation](docs/qa-prep.md).

## Credits and licence

Apache-2.0 (see [LICENSE](LICENSE)). Third-party credits, research credits and the AI-assistance statement are in
[NOTICE](NOTICE).
