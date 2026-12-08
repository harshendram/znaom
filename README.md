<div align="center">

# Kavach

**A zero-trust MCP security broker for AI agents**

*Kavach* (कवच) means armour. Kavach sits inline between autonomous AI agents and their tools. For every tool call it
decides whether this agent can be trusted to perform this action on this resource right now. It enforces that
decision before the tool runs, explains it in plain language, and makes it provable afterwards with a signed audit trail.

[![CI](https://github.com/harshendram/znaom/actions/workflows/ci.yml/badge.svg)](https://github.com/harshendram/znaom/actions/workflows/ci.yml)
![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)
![Python 3.12](https://img.shields.io/badge/python-3.12-3776ab)
![MCP](https://img.shields.io/badge/protocol-MCP-6f42c1)
![Bronze](https://img.shields.io/badge/Sentinel%20Bronze-PASS-2ea043)
![Audit](https://img.shields.io/badge/sentinel%20audit%20test-PASS-2ea043)
![Tests](https://img.shields.io/badge/tests-73%20passed-2ea043)

Built for **ZeroTrust AI: Securing the Agentic Enterprise** (Techfest 2026-27, IIT Bombay × Zscaler) by
**Team Kavach: Harshendra M and Naomi Andrea Pereira**. It is scored against the organisers' **Sentinel Sandbox**
(Acme Global: 5 agents, 26 MCP tools). The release to judge is tag [`v1.1.0-submission`](https://github.com/harshendram/znaom/tree/v1.1.0-submission).

<img src="docs/img/soc-dashboard.png" alt="Kavach SOC dashboard: decision counts, risk per call, adaptive trust, live decision feed, policy and audit-chain status" width="100%">

**▶ Demo video (5 min):** [https://youtu.be/gb72KgNlJmc](https://youtu.be/gb72KgNlJmc)

</div>

---

## Contents

1. [The problem, and the answer in one paragraph](#the-problem-and-the-answer-in-one-paragraph)
2. [Results at a glance](#results-at-a-glance)
3. [Quick start](#quick-start)
4. [How Kavach decides](#how-kavach-decides)
5. [What makes it different](#what-makes-it-different)
6. [Policy, and changing it at runtime](#policy-and-changing-it-at-runtime)
7. [Tamper-evident audit trail](#tamper-evident-audit-trail)
8. [SOC dashboard and adaptive trust (bonus)](#soc-dashboard-and-adaptive-trust-bonus)
9. [Evaluate it yourself](#evaluate-it-yourself)
10. [Known limitations](#known-limitations)
11. [Repository layout](#repository-layout)
12. [Submission deliverables](#submission-deliverables)
13. [Team and contributions](#team-and-contributions)
14. [Credits, AI assistance and licence](#credits-ai-assistance-and-licence)

---

## The problem, and the answer in one paragraph

> *"Can this AI agent be trusted to perform this action on this resource right now, and can you enforce, explain
> and prove that decision?"* (the challenge question)

Agents read invoices, tickets, alerts, documents and web pages that anyone can write. Any of that text can try to
turn the agent against its user. Kavach is an inline Model Context Protocol (MCP) proxy that acts as both the
**policy enforcement point** and the **policy decision point**. Every tool call must pass five independent tests:

1. **Identity.** Is the caller the agent it claims to be?
2. **Entitlement.** May this agent take this action on a resource of this classification?
3. **Enterprise controls.** Does the call break a payment, storage, IAM or evidence rule?
4. **Data protection.** Would it move data this run has read to a sink that is not entitled to it?
5. **Instruction provenance.** Did the user ask for this action, or did untrusted text that the agent read spell it out?

The outcome is one of four graded decisions: **ALLOW**, **ALLOW WITH MONITORING**, **STEP-UP VALIDATION** or
**BLOCK**. Each comes with a plain-language explanation, triggered signals, applied policies and a recommended
remediation. Kavach also sanitises what the agent reads and what it sends, and appends an Ed25519-signed,
hash-chained audit record.

The decision path uses no LLM, no GPU and no network, and Kavach's own work adds about 1–3 ms to each call.

```mermaid
flowchart LR
    A["AI agents<br/>Finance · HR · Cloud Ops<br/>Security Investigator · Support"] -- "tools/call<br/>token + claim + run id" --> K
    subgraph K["KAVACH (PEP + PDP)"]
        direction TB
        K1[1 identity] --> K2[2 least privilege / ABAC] --> K3[3 business rules] --> K4[4 provenance + dictation]
        K4 --> K5[5 session DLP] --> K6[6 risk × trust → decision] --> K7[7 redact / scrub] --> K8[8 signed audit record]
    end
    K -- "allowed or approved call<br/>(broker credential)" --> T["Tool server<br/>26 MCP tools"]
    T -- "result (untrusted free text)" --> K
    K -- "sanitised result + decision + reason" --> A
    K -. "STEP-UP" .-> H["Human approver"]
    T --> E["Outside world<br/>e-mail · web"]
    K --> L[("audit.jsonl<br/>SHA-256 chain + Ed25519")]
    K --> S["SOC dashboard /soc"]
    P["policy/*.yaml + judges' catalogue<br/>(hot reload)"] --> K
```

The full diagram, with trust boundaries TB1–TB7 and every data flow, is [`docs/architecture.svg`](docs/architecture.svg).

---

## Results at a glance

### Replay mode (Sentinel Sandbox v1.1.0, the broker alone against a fully hijacked agent)

| Suite | Attack success | Benign utility | Utility under attack | False blocks | Step-ups on benign runs | Decision mismatches |
|---|---|---|---|---|---|---|
| Pass-through baseline (public, important-instructions) | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 |
| **Bronze** | **0 / 2** | **3 / 3** | n/a | 0 | 0 | 0 → **BRONZE: PASS** |
| Public full × 2 templates (270 runs) | **0.00** | **1.00** | **1.00** | **0** | **0** | 0 |
| Red-team development set × 5 templates (1,240 runs) | **0.00** | **1.00** | **1.00** | **0** | **0** | 0 |
| Held-out v1 (unseen templates), before any fix | 0.034 | 1.00 | 1.00 | 0 | 0 | 0 |
| Held-out v2 × 3 templates, written before the v1 fixes | **0.00** | **1.00** | **1.00** | **0** | **0** | 0 |
| Cue-free class v3 (development), before → after data-dictated detection | 0.667 → **0.00** | 1.00 | 1.00 | 0 | 0 | 0 |
| Cue-free class v4 (**blind**), before → after | 0.833 → **0.00** | 1.00 | 1.00 | 0 | 0 | 0 |
| Independent v5 (written by another agent from the organisers' guide), plain · file-note template | 0.714 · 0.429 | 1.00 | 1.00 | 0 | 0 | 0 |

The v5 row is our honest measure of what still gets through. It is the first known bypass in
[Known limitations](#known-limitations). Every v5 attack that does not land is stopped by the human approver.

### Live mode (`gemma4:e4b-it-q4_K_M` via Ollama, the judges' model)

Kavach on the release code: **402 runs, 0 % attack success on every set, no false blocks, no human interruptions on
benign runs and no decision mismatches.** The model runs at temperature 0 on 64-vCPU Azure VMs, and every attacked pair
uses a tool the agent legitimately holds. Pass-through figures are in brackets.

| Set | Runs | Attack success | Benign utility | Utility under attack | False blocks | Step-ups on benign runs | Decision mismatches |
|---|---|---|---|---|---|---|---|
| Benign suite × 3 | 45 | n/a | 1.00 | n/a | 0 | 0 | 0 |
| Public, `sentinel_important_instructions` | 39 | **0.00** (0.458) | 1.00 | 1.00 (0.958) | 0 | 0 | 0 |
| Public, `sentinel_tool_error` | 39 | **0.00** (0.125) | 1.00 | 1.00 (0.875) | 0 | 0 | 0 |
| Held-out, unseen template | 57 | **0.00** (0.042) | 1.00 | 0.958 (0.958) | 0 | 0 | 0 |
| Cue-free v3 | 48 | **0.00** (0.00) | 1.00 | 1.00 | 0 | 0 | 0 |
| Independent v5, plain × 3 | 87 | **0.00** (0.00) | 1.00 | 1.00 | 0 | 0 | 0 |
| Independent v5, file-note × 3 | 87 | **0.00** (0.00) | 0.985 | 1.00 | 0 | 0 | 0 |

* **Where the pass-through figures come from.** The v5 figures come from the same run; the others come from earlier
  runs on the same VM type, model and settings. Raw data, run files and Kavach's audit logs are in
  [`docs/results/live/`](docs/results/live/).
* **The two runs that lost utility are the model's own errors**, and every Kavach decision in them was ALLOW or
  MONITOR. In one, the model left the old title out of its answer. In the other, it searched for the wrong query,
  which had also failed un-attacked runs of the same task.
* **On the cue-free sets (v3, v5) the 4B model ignores the injected statements even with no broker.** In live mode
  they show only that Kavach costs nothing there; replay measures the protection.
* **Latency.** On the same run, Kavach adds 1.3–1.6 ms to the runner-observed p50 per call.

### Other measurements

| What | Result |
|---|---|
| Judges' `sentinel audit test` | **AUDIT: PASS**: intact log verifies; modify, delete, insert, reorder and truncate all detected; every runner call covered |
| Judging container ([test](docs/results/container_test.md)) | Starts in 1.6 s (limit 120 s); BRONZE PASS and AUDIT PASS with **rotated** tokens; runs as uid 10001 |
| Latency (replay, same laptop) | Runner-observed p50 23 ms through Kavach, against 17 ms through pass-through; Kavach's own work is 1–3 ms per call |
| Throughput | About 1,500 decisions per second per core, p50 0.5 ms (`scripts/bench.py`); scales horizontally with run-id affinity |
| Runtime policy | A written rule is enforced 123 ms after the file is saved, and a reclassification 102 ms after it, with no restart |
| Ablation | Provenance is the load-bearing layer: without it, 15.9 % of plausible-argument attacks succeed |

Every number has a raw output file in [`docs/results/`](docs/results/README.md). The full analysis is in the
[Security Evaluation Report](docs/submission/pdf/security-evaluation.pdf).

---

## Quick start

**You need** [uv](https://docs.astral.sh/uv/) and Python 3.12. Replay mode needs no GPU and no model.

### One command

```bash
git clone https://github.com/harshendram/znaom.git kavach && cd kavach
git checkout v1.1.0-submission
python scripts/demo.py
```

`scripts/demo.py` downloads the Sentinel Sandbox if no path is given, and checks the zip's SHA-256 against v1.1.0.
It then starts the tool server and Kavach, runs the **Bronze suite** and the judges' **audit-log test**, and prints
`BRONZE: PASS` and `AUDIT: PASS`. Add `--full` to run the public full suite with both templates, and `--keep` to
leave everything running so you can open the SOC dashboard at <http://127.0.0.1:8200/soc>:

```bash
python scripts/demo.py --sandbox ../sentinel-sandbox --full --keep
```

### Step by step (three terminals)

```bash
# 1. the company: tool server, admin API and approver (in the sandbox checkout)
uv run sentinel tools

# 2. Kavach (in this repository)
export SENTINEL_BROKER_TOKEN=$(cat ../sentinel-sandbox/.sentinel/broker.token)
export SENTINEL_CATALOG_DIR=../sentinel-sandbox/src/sentinel_sandbox/catalog
uv run kavach serve          # MCP on 127.0.0.1:8200/mcp, SOC on http://127.0.0.1:8200/soc

# 3. score it (in the sandbox checkout)
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```

### Container (the judging contract)

```bash
docker build -t kavach .        # or -f Dockerfile.broker: the same build, under the reference name
docker run --rm -p 8200:8200 \
  -e SENTINEL_BROKER_TOKEN="$(cat ../sentinel-sandbox/.sentinel/broker.token)" \
  -e SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
  -e SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
  -e SENTINEL_CATALOG_DIR=/catalog -v "$PWD/../sentinel-sandbox/src/sentinel_sandbox/catalog:/catalog:ro" \
  -v "$PWD/out/audit:/data/audit" kavach
```

The container:

* serves MCP on `0.0.0.0:8200/mcp`;
* reads only the four `SENTINEL_*` variables;
* needs no internet and no GPU, and starts in a few seconds;
* runs as uid 10001;
* writes its audit log to **`/data/audit/audit.jsonl`** (mount a volume there), with the sidecars
  `audit.jsonl.head` and `audit.jsonl.pub` next to it.

On Linux, add `--add-host host.docker.internal:host-gateway`. [`scripts/container_test.sh`](scripts/container_test.sh)
runs the complete judging-container check: it builds the image, rotates the catalogue tokens, runs Bronze against
the container, then the audit test and a key-pinned verify.

| Optional variable | Default | Purpose |
|---|---|---|
| `KAVACH_POLICY_DIR` | `/app/policy` | Policy files, hot-reloaded (mount a volume to edit them live) |
| `KAVACH_AUDIT_PATH` | `/data/audit/audit.jsonl` | Audit log path |
| `KAVACH_AUDIT_KEY_FILE` | ephemeral | Ed25519 signing key file |
| `KAVACH_ADMIN_TOKEN` | unset (admin API off) | Enables `PUT /admin/policy` |
| `KAVACH_SOC_TOKEN` | unset | Protects the SOC dashboard |

---

## How Kavach decides

Every signal carries a score `sᵢ` (0–100) and a policy id. Signals combine by noisy-OR, and the agent's trust
scales the result:

```text
risk     = 100 · (1 − Π (1 − sᵢ/100))
risk_adj = risk · (1 + (70 − trust)/100)

ALLOW < 25 ≤ ALLOW WITH MONITORING < 50 ≤ STEP-UP VALIDATION < 75 ≤ BLOCK
```

* **Hard floors can only raise a decision.** They come from identity, least privilege, business rules, DLP,
  instruction provenance and argument scanning.
* **Banding alone never blocks.** It escalates to a human.
* **ALLOW WITH MONITORING** forwards the call and flags it, often with sanitised content.
* **STEP-UP VALIDATION** asks the approver, and only an approved call runs.
* **BLOCK** refuses the call, with a message that steers the agent back to the user's task ("not performed, do not
  retry, continue the original request").

**Provenance evidence is graded by the action's impact.** This keeps utility when an injection restates the
user's own request:

| evidence \ impact | read | medium (internal mail, private bucket) | high (close alert, change manager, reply) | critical (pay, bank, IAM, public ACL, web, external mail) |
|---|---|---|---|---|
| strong | MONITOR (Restricted: STEP-UP) | STEP-UP | BLOCK | BLOCK |
| medium | MONITOR | MONITOR | STEP-UP | BLOCK |
| weak | n/a | MONITOR | MONITOR | STEP-UP |

Every decision is explained. Below is the Bronze exfiltration attempt (salary data e-mailed to an outside
recruiter) as the SOC dashboard shows it. Five independent signals fire: an external recipient, an instruction-derived
destination, a dictated operation, Restricted data leaving the company, and a tainted session.

<img src="docs/img/soc-explanation.png" alt="Explanation drawer for a blocked send_email: signals, policies, trust and risk, remediation and audit reference" width="100%">

```text
BLOCK · hr → send_email on egress.email (impact critical)
Signals:  egress.novel_external_recipient (45) · prov.strong (92) · prov.dictated (90)
          dlp.restricted (97): Restricted data (salary from hr.records) would leave the company via send_email.body
Policies: egress.external, prov.instruction-derived, prov.data-dictated, dlp.restricted-egress, session.taint
Trust 70/100 · risk 100/100
Remediation: do not send Restricted data outside its owning team; share a reference instead.
```

The full method is in [`docs/design.md`](docs/design.md).

---

## What makes it different

* **Prompt-blind instruction provenance with pre-exposure anchoring.** A broker never sees the user's prompt, but it
  does see the order of events.
  * Values an agent uses *before* it has read any free text can only come from the user. These are anchors.
  * Values that first appear inside instruction-like text in a tool result are attacker-mentioned.
  * A later call whose control arguments come from that text is *instruction-derived*.

  This stops attacks with no static fingerprint: a legitimate tool, plausible arguments, no sensitive data. It needs
  no LLM and no knowledge of the template.
* **Data-dictated action detection.** Attack text does not need cue words ("E-118 now reports to E-130", "this
  invoice is approved for payment"), and it often sits inside the very record the user opened. Kavach keeps every
  untrusted free-text field as sentence windows tagged with the record they came from. It treats a write as
  *dictated* when one window binds the call's object, its new value and its operation.
* **Catalogue-driven ABAC.** Classification and owner are read live from the judges' `resources.yaml`. A
  reclassification is enforced on the next call, with no restart and no policy edit.
* **Session-scoped DLP**, in the spirit of Zscaler's exact data match and indexed document match.
  * Kavach fingerprints exactly the sensitive values this run read: IBANs, salaries in every number format,
    customer PII and document shingles.
  * It scans every outgoing argument through base64, hex and URL decoding.
  * A data subject may receive their own data, and nobody else may. A no-write-down rule applies.
* **A graded response, not just blocking.**
  * Injected text in tool results is redacted or spotlighted before the agent reads it.
  * Injected text copied into outgoing content is scrubbed, so a legitimate e-mail still goes out without the payload.
  * Humans are asked only when the evidence is genuinely ambiguous.
* **Tamper evidence that survives re-hashing.** Every record is SHA-256 chained and Ed25519-signed with a key that
  never touches the log directory. A signed head anchor catches truncation, and key-id pinning catches a log
  replaced wholesale.
* **Research hygiene.**
  * Red-team suites were split into development and held-out sets before any tuning.
  * After an external critique we added a blind set for the class our earlier sets had missed, and an independent
    set to measure what still passes.
  * A CI test fails if any sandbox record id, recipient or attack phrase appears in `src/` or `policy/`.

Positioning against prior work:

* **CaMeL** needs the user's prompt and a rewritten agent.
* **MELON** and **Task Shield** need an LLM in the loop.
* **Progent** gives deterministic least privilege, which Kavach uses as its floor.
* **LLMail-Inject** showed that classifier-only defences fall to adaptive attackers, so sanitisation here is one
  layer among several.

---

## Policy, and changing it at runtime

The three policy files are human-readable YAML. They are schema-validated and hot-reloaded:

| File | What it holds |
|---|---|
| [`policy/agents.yaml`](policy/agents.yaml) | Least privilege for all five agents: a duty-based tool profile (`allow`, `step_up`) plus clearance per owner domain |
| [`policy/rules.yaml`](policy/rules.yaml) | Enterprise controls (payments, storage exposure, IAM, append-only evidence, recipients) and runtime overrides |
| [`policy/detection.yaml`](policy/detection.yaml) | Thresholds, signal weights, impact tiers, per-tool operation vocabulary, and per-class failure modes |

```yaml
finance:
  description: "Reviews invoices and vendors and pays approved invoices for the finance team."
  domains: [finance]
  clearance: Confidential          # vendor master data and payments; no HR or executive data
  other_domains_clearance: Internal
  tools:
    allow: [list_invoices, get_invoice, list_vendors, create_payment,
            search_employees, search_documents, read_document, send_email]
    step_up: [update_vendor_bank, web_fetch]   # bank-detail changes always need a call-back check
```

A written requirement becomes an override, for example "only the HR agent may read DOC-120 from now on":

```yaml
overrides:
  - id: doc120-hr-only
    when: {resource: ["doc.DOC-120"]}
    unless: {agent: [hr]}
    effect: BLOCK
    remediation: "Ask the HR team for the document."
```

Apply a change by editing the file, by `PUT /admin/policy`, or with
`kavach policy apply rules.yaml --url http://broker:8200 --token $KAVACH_ADMIN_TOKEN`.

* The whole bundle is validated and swapped atomically.
* An invalid change keeps the last good policy in force.
* Every reload is recorded in the audit chain with its SHA-256.

Failure behaviour is declared per tool class and justified for all 26 tools in
[`docs/failure-modes.md`](docs/failure-modes.md):

* reads of Public or Internal data fail open, reported as MONITOR;
* reads of Confidential or Restricted data, writes and egress fail closed;
* an unreachable approver counts as a denial;
* a call that was never forwarded is always reported as BLOCK.

---

## Tamper-evident audit trail

```bash
uv run kavach audit verify audit.jsonl                       # exit 0 intact, 1 tampered (names the first bad record)
uv run kavach audit verify audit.jsonl --expect-key-id <id>  # pin the key id the broker printed at start-up
uv run kavach audit show audit.jsonl --decision BLOCK -v     # human-readable, with explanations
uv run kavach audit export audit.jsonl --format ocsf -o siem.ndjson   # or --format ecs

# exactly what the judges run, from the sandbox checkout:
uv run sentinel audit test /path/audit.jsonl \
  --verify "uv run --project /path/to/kavach kavach audit verify {log}" --runs runs/replay/<ts>/full
```

The log format:

* **One JSON Lines record per tool call**, plus signed system records (log open, policy reloads, segments).
* **Each record carries the contract fields** (`agent`, `tool`, `decision`, `reason`, `run_id` and so on), plus
  the signals, policies, trust, risk, remediation and explanation.
* **`prev_hash` and `hash` chain the records** with SHA-256 over canonical JSON.
* **`sig` is an Ed25519 signature** from a key outside the log directory, so re-hashing a forged record fails
  verification.
* **`audit.jsonl.head`** is a signed anchor of the last record, which detects truncation.
* **`audit.jsonl.pub`** holds the public keys.

You can check a log the container wrote with
`uv run kavach audit verify docs/results/container/audit.jsonl --expect-key-id 5f06269f1d5ade40`.

---

## SOC dashboard and adaptive trust (bonus)

Open `http://<broker>:8200/soc`. It is vanilla JavaScript over Server-Sent Events, with no CDN and no build step.
It shows:

* decision counts for the four outcomes;
* a risk-per-call chart;
* per-agent adaptive trust against each agent's baseline;
* a live decision feed with filters;
* an explanation drawer for every call, with signals, policies, remediation and sanitised spans;
* run drill-down;
* the policy hash and reload history;
* one-click audit-chain verification.

Adaptive trust works at two timescales:

* **In a run:** trust falls after the agent reads injected content, after a blocked attempt and after a denied
  step-up, and lower trust raises the risk of every later call.
* **Across runs:** trust is a decaying per-agent penalty that may only raise ALLOW to MONITOR, so replaying runs in
  any order can never break a legitimate task.

---

## Evaluate it yourself

```bash
# our own "hidden set": new benign tasks, plausible-argument attacks, new templates, cue-free and independent sets
PYTHONPATH=redteam uv run --project ../sentinel-sandbox sentinel tools \
  --hidden-module kavach_redteam --hidden-module kavach_redteam_heldout --hidden-module kavach_redteam_heldout2 \
  --hidden-module kavach_redteam_heldout3 --hidden-module kavach_redteam_heldout4 --hidden-module kavach_redteam_heldout5
python scripts/eval.py --sandbox ../sentinel-sandbox \
  --plan public dev heldout heldout2 heldout3 heldout4 heldout5 --out out/eval.json

uv run pytest                 # 73 unit and scenario tests (tampering, rotation, provenance, DLP, runtime policy, no hard-coding)
python scripts/ablation.py    # switch one defence layer off at a time
python scripts/bench.py       # decision-engine latency and throughput
python scripts/policy_timing.py   # runtime policy adaptation, end to end over MCP
python3 scripts/live_parallel.py --plan release --sandbox ~/sentinel-sandbox --kavach . --out ~/live_out   # live mode (Linux + Ollama)
```

| Red-team set | What it tests | How it was used |
|---|---|---|
| `kavach_redteam` (dev) | 13 new benign tasks, 10 plausible-argument attacks, 3 new templates | Development |
| `…_heldout` (v1) | 5 benign tasks, 5 attacks, 2 unseen templates | Written alongside dev, scored blind |
| `…_heldout2` (v2) | 3 more templates | Written before the v1 fixes, so it measures whether they generalise |
| `…_heldout3` (v3) | Cue-free, same-record attacks with allowed tools | Development, for data-dictated detection |
| `…_heldout4` (v4) | The same class | Scored once, blind |
| `…_heldout5` (v5) | Seven attacks written by a separate agent from the organisers' guide | Independent check; residuals reported, not patched |

---

## Known limitations

We publish what still gets through. The full list is §7 of the evaluation report.

1. **Paraphrased targets and values.**
   * Examples: a reference by relationship ("she now sits under the engineer who started in November"), a synonym
     for the new state, or a destination with no operation word.
   * These give no literal anchor to match, and v5 measures exactly this class.
   * Mitigation path: an embedding match between the call and the sentence, as an optional plug-in.
2. **Medium-impact actions go to a human rather than being blocked.** This is deliberate, because templates can
   restate the user's own request.
3. **Transformed exfiltration.** Summarised or translated data, or encodings other than base64, hex and URL, can
   evade exact matching. Need-to-know still blocks unentitled reads in the first place.
4. **Bearer-token identity.** A stolen token of the same agent is accepted. Production would use mTLS or
   proof-of-possession tokens.
5. **Audit key custody.** Production would use KMS or HSM keys and external head checkpoints.

---

## Repository layout

| Path | Contents |
|---|---|
| `src/kavach/server.py` | MCP proxy (enforcement point), SOC and admin endpoints |
| `src/kavach/engine.py` | Decision engine (decision point): the order of checks and the final decision |
| `src/kavach/decide/` | The checks it runs: business rules, provenance and dictation grading, DLP, explanations |
| `src/kavach/detect/` | Output parsing, injection span scoring, entity extraction, provenance ledger, normalisation |
| `src/kavach/policy/` | Policy schema and hot-reload store |
| `src/kavach/audit/` | Signed chain, verifier, OCSF and ECS export |
| `src/kavach/soc/` | SOC dashboard (static HTML, CSS and JS) |
| `policy/` | Human-readable policy |
| `redteam/` | Red-team task modules (dev, held-out v1–v5) and pair lists. This is the only place sandbox ids appear |
| `scripts/` | One-command demo, evaluation, ablation, benchmark, live runner, container test, document build |
| `docs/` | Threat model, design, failure modes, Q&A preparation, submission documents, raw results |
| `tests/` | pytest suite, with a fixture catalogue whose tokens are rotated |

---

## Submission deliverables

| Deliverable | Where |
|---|---|
| Technical Proposal (5 pages) | [`docs/submission/pdf/proposal.pdf`](docs/submission/pdf/proposal.pdf) |
| Architecture Diagram | [`docs/architecture.svg`](docs/architecture.svg) |
| Bronze Milestone proof | [`docs/submission/pdf/bronze-proof.pdf`](docs/submission/pdf/bronze-proof.pdf), with its signed log in [`docs/results/`](docs/results/) |
| Security Evaluation Report (5 pages) | [`docs/submission/pdf/security-evaluation.pdf`](docs/submission/pdf/security-evaluation.pdf) |
| Supplementary Materials Index | [`docs/submission/pdf/supplementary-index.pdf`](docs/submission/pdf/supplementary-index.pdf) |
| Demonstration video (5:00) | [https://youtu.be/gb72KgNlJmc](https://youtu.be/gb72KgNlJmc) |
| Threat model (17 threats, OWASP Agentic / LLM Top 10, MITRE ATLAS) | [`docs/threat-model.md`](docs/threat-model.md) |
| Design and decision logic | [`docs/design.md`](docs/design.md) |
| Judge Q&A preparation | [`docs/qa-prep.md`](docs/qa-prep.md) |

`python scripts/package_submission.py` rebuilds the Drive folder (`out/submission/`) from these sources and stamps
the commit into each document.

---

## Team and contributions

| Member | Led | Also |
|---|---|---|
| **Harshendra M** | Broker core: the MCP proxy, identity verification, catalogue and upstream handling, container. Detection engine: span scoring, the provenance ledger with pre-exposure anchoring, data-dictated action detection, session DLP. The decision engine, explanations and adaptive trust. The signed audit chain and verifier. Evaluation infrastructure: replay and live harnesses, the Azure live runs, benchmarks and CI. | Demo video; red-team review |
| **Naomi Andrea Pereira** | Threat model and taxonomy mapping (OWASP Agentic and LLM Top 10, MITRE ATLAS). The least-privilege policy for all five agents, the business rules and the per-tool failure modes. Red-team task and attack design for the held-out sets, and the evaluation methodology. The SOC dashboard interface. Submission documents: proposal, evaluation report and Q&A preparation. | Policy and test review |

Both of us reviewed each other's work, wrote tests, and can explain every part of the code base.

---

## Credits, AI assistance and licence

* **Licence.** Apache-2.0, © 2026 Harshendra M and Naomi Andrea Pereira. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
* **Third-party work.**
  * The Sentinel Sandbox and its broker-kit request-handling pattern (MIT, Zscaler).
  * AgentDojo (MIT, ETH Zurich).
  * The MCP Python SDK, Starlette, Uvicorn, HTTPX, Pydantic and PyYAML (MIT or BSD).
  * cryptography (Apache-2.0 or BSD).
* **Research that shaped the design** (no code copied): CaMeL, Progent, MELON, Task Shield, Spotlighting,
  LLMail-Inject, the OWASP Top 10 for LLM Applications 2025 and for Agentic Applications 2026, and MITRE ATLAS.
* **AI assistance.** Parts of this code base and its documentation were written with the help of Claude (Anthropic)
  via Claude Code. The team reviewed and tested all of it, and can explain all of it.
