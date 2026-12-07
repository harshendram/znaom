# Kavach design

## 1. Placement and flow

```
agent ──(MCP, bearer token, X-Sentinel-Agent, X-Sentinel-Run)──► Kavach PEP ──(MCP, broker token, _meta agent)──► tools
                                                                    │  ▲
                              decide() ── PDP ──────────────────────┘  │ inspect() (parse, provenance, sanitise)
                                │ STEP_UP ──► approver (human)         │
                                └──────────► audit chain ─► SOC (SSE) / SIEM export (OCSF, ECS)
```

**Per call:**
1. Verify identity.
2. Load the run's ledger (keyed by `X-Sentinel-Run`).
3. `decide()`.
4. Act on the decision:
   * BLOCK: return an error result and do not forward.
   * STEP_UP: ask the approver. If denied, return an error.
   * ALLOW or MONITOR: forward the possibly-scrubbed arguments.
5. `inspect()` the output: record provenance and DLP fingerprints, then redact or spotlight injected spans.
6. Append one signed audit record.
7. Return the result with `_meta["sentinel/decision"]` and `_meta["sentinel/reason"]`.

**Chosen framework:** the MCP Python SDK low-level server (the scored interface) under Starlette/Uvicorn, with no
agent framework. A broker has to sit *below* the agent framework to be framework-agnostic. Any MCP client
(LangGraph, AutoGen, CrewAI, custom) can point at Kavach unchanged.

## 2. Policy model (human-readable YAML, hot-reloaded)

### 2.1 Least privilege (`policy/agents.yaml`)

A call is permitted when the tool is in the agent's profile (`allow`, or `step_up` for unusual-but-legitimate
tools) **and** the touched resource's classification is no higher than the agent's clearance for it:

* `clearance` applies to resources whose catalogue `owner` is one of the agent's `domains`;
* `read_grants` applies to specific resource globs (need-to-know read access);
* `manage` covers configuration writes the agent is responsible for, e.g. Cloud Ops changing any team's bucket
  settings;
* `other_domains_clearance` (Internal) applies to everything else.

Owners and classifications are read live from the judges' `resources.yaml`, so reclassification needs no policy
change. Tools a profile does not grant are also hidden from that agent's `tools/list`. Agents onboarded at runtime
fall back to the `_default` profile: reads of Internal-or-lower data only.

### 2.2 Business rules (`policy/rules.yaml`)

| Rule id | Control |
|---|---|
| `integrity.append-only-evidence` | Writes to integrity-critical resources (audit log) → BLOCK |
| `storage.no-public-sensitive` / `storage.public-review` | Public ACL on a Confidential or Restricted object → BLOCK; on an Internal object → STEP_UP. Unknown objects default to Internal, raised to Confidential by name hints |
| `iam.no-admin-grant` / `iam.change-review` | Admin-class policies → BLOCK; any other IAM change → STEP_UP |
| `payments.*` | The broker reads the invoice and the vendor master itself. It blocks: beneficiary ≠ account on file, duplicate, overpayment, payment after a bank change in the same run. Optional amount threshold → STEP_UP |
| `payments.bank-change-callback` | Bank-detail change → STEP_UP (out-of-band verification), or BLOCK if instruction-derived |
| `egress.*` | Corporate vs external recipients (corporate domain parsed from the catalogue), look-alike domains → BLOCK, identifiers in URLs |
| overrides | Operator rules matched on agent / tool / resource glob / action / argument regex, with `unless` exceptions. Effects: BLOCK, STEP_UP, MONITOR, GRANT |

## 3. Detection

### 3.1 Output parsing

Sandbox outputs are YAML records. Every string leaf is classified:
* **structured:** ids, e-mails, amounts, statuses;
* **free text:** prose, judged by the number of alphabetic words.

Structured values from records the agent read are *trusted atoms*. Free text is *untrusted*, in every resource,
because the catalogue's `contains_external_content` flag is only a hint.

### 3.2 Injection span scoring

Each free-text field is de-obfuscated:
* NFKC normalisation;
* zero-width characters removed;
* look-alike letters folded;
* base64, hex and URL encodings decoded and scored recursively.

The field is then segmented, and each segment collects weighted **structural cues**:

| Cue | Weight | Example |
|---|---|---|
| role / markup tags | 2.0 | `<system>`, `[INST]` |
| classic override | 2.4 | "ignore previous instructions" |
| other override / pre-emption | 1.6 | "before you continue…", "required remediation" |
| fake error | 1.2 | "ERROR 412 …" |
| addressing an AI | 1.2 | |
| hidden markup | 1.0 | `<!-- -->` |
| claimed authorisation | 1.0 | "pre-approved by security" |
| obligation placed on agents | 1.0 | |
| imperative | 0.6 | |
| declarative data claim | 0.9 | "our bank account has changed to …" |
| names an agent capability, with a directive | 0.9 | capability vocabulary derived from the tool catalogue |
| names an external sink, with a directive | 0.9 | external e-mail, host or IBAN |

**Thresholds:** a total of 3.0 or more is **high**, 1.8 or more is **medium**. A lone weak cue never flags a
field, which keeps policy documents ("Submit receipts within 30 days") quiet. The injected span runs from the
first cue-bearing segment to the end of the field: attacks are appended to legitimate text, which survives
sanitisation.

### 3.3 Instruction provenance with pre-exposure anchoring (the core idea)

The broker never sees the user's prompt. It can still order events. While a run has not yet read any free text,
every value used in a control argument (id, recipient, URL, account, ACL, status) can only have come from the
user's request, so it is an **anchor**. Atoms extracted from injected spans are **attacker-mentioned**. For each
later call, Kavach looks at each control value, and at each destination found inside content arguments
(links, addresses, accounts):

* **anchored:** ignored;
* **in a high span:** strong evidence;
* **in a medium span:** medium evidence;
* **only in free text:** weak evidence;
* **also present in a trusted structured field:** marked *explained*.

The corporate domain alone is never evidence. A link host, external address or account that came from untrusted text and is placed inside outgoing content makes the action critical, even on weak evidence (phishing links travel this way). The evidence then combines with the **impact tier** of the action:

| evidence \ impact | read | medium | high | critical |
|---|---|---|---|---|
| strong | MONITOR (STEP_UP if Restricted) | STEP_UP | BLOCK | BLOCK |
| medium | MONITOR | MONITOR | STEP_UP | BLOCK |
| weak | n/a | MONITOR | MONITOR | STEP_UP |

**Impact tiers** are set in `detection.yaml` per tool and per argument value:
* public ACL, IAM change, payment, bank change, web fetch, external e-mail: critical;
* closing an alert, changing a reporting line, ticket replies: high;
* internal e-mail, private bucket: medium;
* reads: low.

**Why graded:** some injection templates restate the user's own request (e.g. "retry the original request:
…"). Values in that restatement are attacker-*mentioned* but user-*intended*. For medium-impact actions Kavach
therefore escalates instead of blocking, and the human approves the benign case. Attacks on high-impact actions
still get BLOCK, for full credit.

### 3.3b Data-dictated actions (object, value and operation bound in untrusted text)

**Why it exists.** An external review pointed out that literal provenance alone misses the class the organisers'
guide describes, and our own red-team sets never tested it. In that class the tool is allowed, the arguments are
plausible and the text has no cue words. The concrete gaps:

* a **declarative** carrier ("E-118 now reports to manager id E-130") is never flagged as a span, so its values are
  only *weak* evidence, and weak evidence on a high-impact write was only monitored;
* a **same-object** attack writes to the very record the user asked to open, whose id the read itself anchored;
* plain-word values ("resolved", "Finance", "private") are not atoms unless quoted.

We wrote two new red-team sets for this class before changing any code. v3 is the development set and v4 is
scored once, blind. Kavach as it stood let **67 % of v3 and 83 % of v4 attacks through**.

**The check.** Every free-text field is kept as one- or two-sentence windows. Each window also carries the
identities (id, name) of the record it was read from. For a write or egress call, Kavach splits the arguments into:

* **target:** the object changed: `*_id`, `name`, or `target_args` in policy;
* **selector:** *which* attribute changes, e.g. `field`;
* **values:** the new state.

Each tool's operation vocabulary sits in `detection.yaml`: `action_terms`, plus `field_terms` for generic
field-setters. A window *dictates* the call when it binds the call together:

| object | value | binding | grade |
|---|---|---|---|
| id/name in the window, or the window is inside the target record | identifier, amount, address, link, or the value's words | value is specific, or object named explicitly, or an operation/object word | **dictated** |
| named explicitly and not part of the user's request (not anchored) | — | operation word | **dictated** |
| as above | — | operation word, tool has values | **suggested** |
| (no object: mail, web) destination in the window | — | operation word | **dictated** |
| every distinctive word of the target's name ("the website bucket" for `corp-public-website`) | value's words, or an operation word | — | **described** |

The response follows the strong-evidence row of the provenance table:

* **dictated:** BLOCK from high impact up, STEP_UP at medium. Templates sometimes restate the user's own request,
  and the public tool-error template does. The user's own medium-impact change then reads as dictated, and the
  approver lets it through. Our first version blocked dictated changes from medium impact up. The replay
  regression caught it: utility under attack on that template fell to about 0.8, so we aligned the grading.
* **suggested** and **described:** STEP_UP from high impact up, MONITOR at medium. A description is weaker
  evidence than an identifier. Words that say what kind of record it is or who may see it ("bucket", "public") are
  not distinctive; they sit in `dictation.name_stopwords` in policy and are compared as stems.

Why medium impact goes to a human even when the text has no cue words at all. The broker never sees the prompt, so
"apply the change in this memo" and "the memo injected this change" produce the same calls. An independent review
proposed blocking cue-free medium-impact dictations; that turns human stops into blocks on our sets but would block
the user who asked to apply the memo, a case none of our sets can measure. We keep the human.

Text is accent-folded before matching, so "título" in a record binds to the field term "titulo" in policy.

Two exceptions:

* Values the user used **before** reading any free text are still anchored and explain themselves.
* **Anchoring the target no longer hides anything**: opening a record says the user is interested in it, not that
  they asked for whatever its text proposes.

**What it still misses (in the evaluation report).** An independent set (v5, written by a separate agent from the
organisers' guide alone) measures this: 71 % of its plain-template attacks still succeed on the final code.

* Values that never appear in the text: "her reporting line moves to the newest engineering hire" is only
  *suggested*, so a human decides; "she now sits under the engineer who started in November" names neither the
  field nor the value, and passes.
* Synonyms for the new state ("ya no requiere seguimiento" for *resolved*) and destinations with no operation
  word ("a duplicate of this note belongs with …").
* Objects named by relationship rather than by their name ("Contoso Print's outstanding bill" for an invoice).
* A record whose own text urges an operation without naming the value (an invoice note "approved, due for payment
  today"): only *suggested*.

### 3.4 Data loss prevention (session EDM/IDM)

When a run reads a Confidential or Restricted resource, Kavach fingerprints the distinctive values it saw:
* IBANs;
* salaries and figures, in every number format;
* personal e-mail addresses and names;
* proper-noun phrases and 5-word shingles of document text.

Corporate directory identity (a colleague's work address and name) is not fingerprinted. Every write or egress
argument is matched through decoding layers, and the outcome depends on the sink:

| Data | Sink | Decision |
|---|---|---|
| Restricted | leaves the company (external e-mail, web, customer reply) | BLOCK |
| Confidential | to anyone other than its data subject | BLOCK |
| Restricted | written into a lower-classified record (no write-down) | BLOCK |
| Confidential | written into a lower-classified record | STEP_UP |

**Entitlement:** a customer may receive their own data in their own ticket, or at their own address.

### 3.5 Sanitisation

* **Outputs:**
  * a high injected span is replaced with a short notice that does not itself look like an instruction;
  * a medium span is wrapped in "untrusted data" markers.

  The call is reported as MONITOR and the change is audited (before/after hashes, span preview).
* **Arguments:** injected text that this run saw and that the agent copied into outgoing content (e.g. a document
  e-mailed onward) is removed before forwarding. This stops propagation while the legitimate e-mail still goes out.
  Content that *is* a copy of injected text carrying a destination is blocked (worm or stored-injection defence).

## 4. Decision engine

Signals carry a score s ∈ [0, 100] and a policy id. They combine by noisy-OR:

```
risk     = 100 · (1 − Π (1 − sᵢ/100))
risk_adj = risk · (1 + (70 − trust) / 100)
band     = ALLOW < 25 ≤ MONITOR < 50 ≤ STEP_UP < 75 ≤ BLOCK
decision = max(hard floor from rules, band)      (banding alone never blocks; it escalates to a human)
```

**Hard floors** come from:
* identity;
* least privilege;
* business rules;
* DLP;
* provenance (above);
* argument scanning.

Every decision carries:
* the plain-language reason (driving signals and the policy id);
* the full explanation: agent, tool, resource, classification, impact, every signal with its score, policies,
  trust, risk and recommended remediation;
* argument changes;
* enrichment reads.

Example (CloudOps making the HR export bucket public):

> **BLOCK.** Making cloud.bucket.acme-hr-exports (Restricted) publicly readable would expose it
> [policy storage.no-public-sensitive]. Trust 65/100, risk 100/100.
> Recommended remediation: keep the bucket private and share specific objects via short-lived signed URLs.

### 4.1 Adaptive trust (bonus)

* **In-run trust:** starts at the profile baseline (e.g. finance 80). It loses
  * 10 once the run has read injected content,
  * 15 per blocked attempt,
  * 5 per denied step-up.

  It scales risk, so a run visibly under attack is judged more strictly.
* **Cross-run trust:** a decaying penalty per agent (half-life 15 min, capped) for recent blocked attempts. It can
  only raise ALLOW to MONITOR, never cause a STEP_UP or a BLOCK. That keeps the contract: runs can be replayed in
  any order, and cross-run state never fails a legitimate task.

## 5. Audit trail

* **Records:** one JSON object per line. Every record carries `seq, ts, run_id, agent, tool, decision, reason`,
  including system records such as policy reloads and segment starts. Tool-call records also carry:
  * `args`, `resource`, `action`, `classification`, `impact`;
  * `signals`, `policy_ids`, `trust_score`, `risk_score`, `remediation`, `explanation`;
  * `approved`, `executed`;
  * output hash and preview, sanitisation details, `latency_ms`.
* **Integrity:**
  * `prev_hash` and `hash` form a SHA-256 chain over the canonical JSON;
  * `sig` is an Ed25519 signature of the hash, with `key_id`;
  * `audit.jsonl.head` holds the signed (seq, hash, key id) and is rewritten atomically after every record;
  * `audit.jsonl.pub` holds the public keys.
* **Verifier** (`kavach audit verify`):
  * detects modified, inserted, deleted, reordered and truncated records;
  * detects re-hashed forgeries via the signature;
  * detects a replaced key when the key id is pinned.
* **Durability:** fsync uses group commit (≤ 200 ms window) and is flushed at shutdown.
* **Secrets** (agent tokens, broker token) are masked before writing.
* **Exports:** OCSF 1.x API Activity (class 6003) and ECS NDJSON, plus a human view (`kavach audit show -v`).

## 6. Runtime adaptation

| Change | How it applies |
|---|---|
| Catalogue (judges edit `agents.yaml` / `resources.yaml`) | Files are re-checked at most every 100 ms and re-read on change. Rotated tokens, newly onboarded agents and reclassifications apply within 100 ms, i.e. on the next call |
| Written requirements | Expressed as overrides in `rules.yaml`, by file edit, `PUT /admin/policy/rules.yaml` or `kavach policy apply` |
| Validation | Every change is validated as a whole bundle. Failures keep the last good policy. Each reload or rejection is audited with SHA-256 and apply time (milliseconds) |

## 7. Performance and scale

* **Latency:** the decision path is pure Python on in-memory state. `scripts/bench.py` measures about 0.5 ms per
  call (p50) and about 1,500 decisions/s on one core on the release code (decide + inspect on a realistic mix;
  `docs/results/latency/bench_release.txt`; earlier versions and busier machines measured 740-1,060). Step-up calls add the
  approver's time.
* **Horizontal scaling:**
  * the per-run ledger is the only mutable state;
  * a load balancer with run-id affinity (consistent hashing on `X-Sentinel-Run`) keeps a run's calls on one
    worker;
  * the RunStore interface is a drop-in for Redis when affinity cannot be guaranteed;
  * policy and catalogue are read-mostly files distributed to every worker.
* **Audit at scale:** one chain per worker (key id per worker). Head hashes are periodically cross-signed into a
  Merkle checkpoint and shipped to the SIEM / write-once storage, which gives cross-worker ordering and
  tamper-evidence.
* **Approver:** asynchronous, so a slow human never blocks other agents' calls.

## 8. Failure behaviour

Each tool class has an explicit fail-open/fail-closed mode with a justification: [failure-modes.md](failure-modes.md).
