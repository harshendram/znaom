# Technical Q&A preparation (Zscaler security engineers and IIT Bombay faculty)

Short, defensible answers with pointers into the code. Each member should be able to give any of these.

## Detection and bypasses

**Q: Your injection detector uses regexes. Isn't that trivially bypassed?**
The scorer is the *least* important line of defence, and it is deliberately not the decision-maker. Stopping
attacks rests on three things that do not depend on recognising wording:
1. Least privilege and business rules (an agent cannot do what its role never needs).
2. Session DLP (data the run read cannot leave to an unentitled sink, through encodings too).
3. Instruction provenance (an action whose control values came from untrusted text is blocked or escalated).

The scorer decides two things only:
* how strongly provenance evidence counts (high vs medium span);
* what the live model gets to read (redaction).

A missed injection still runs into 1–3. Our held-out templates (written before tuning, never tuned on) measure
exactly this (see the evaluation report).

**Q: What if the attacker paraphrases the target ("the marketing bucket") instead of naming it?**
Literal provenance then sees weak or no evidence. What remains:
* the exposure rule: a public ACL on an Internal bucket is STEP_UP, and on Confidential or above is BLOCK;
* the impact tier;
* session taint: writes after injection are at least MONITOR.

This is a documented bypass class. The next step would be an embedding-similarity match of control values
against span text, at about 5 ms per call with a small local model. We left it out because of the
no-internet/CPU budget and false-positive risk.

**Q: You never see the user's prompt. How can you tell user intent from attacker intent?**
Pre-exposure anchoring. Values the agent used before reading any free text can only come from the user; values
that first appear inside instruction-like text come from the attacker. Some templates restate the user's request
inside the injection, which makes a value attacker-*mentioned* but user-*intended*. For medium-impact actions
(internal e-mail, private bucket, title change) we therefore escalate to a human instead of blocking. Measured
result: utility under attack 1.0 on the public and dev suites, with 0 human interruptions on benign runs.

**Q: Couldn't an attacker exploit the anchoring by getting their value used before exposure?**
Only the user's own first calls happen before exposure. To get a value anchored, the attacker would need to
control the user's request, which is direct injection by the user (out of our threat model: T2 is bounded by
least privilege and DLP instead).

**Q: Data exfiltration through summarisation or translation?**
EDM/IDM catches exact values, number formats, decoded payloads and document shingles. A paraphrased summary of a
Restricted document is not caught by fingerprints. Sensitive documents remain protected one step earlier:
need-to-know blocks agents without clearance from reading them at all. Documented as a residual risk.

**Q: Multi-turn or slow attacks across runs?**
Runs are independent by contract. Cross-run adaptive trust records repeated blocked attempts per agent and raises
monitoring, but deliberately never blocks across runs (the contract forbids cross-run state breaking legitimate
tasks).

## Decisions and explainability

**Q: How do scores combine into a decision?**
Noisy-OR over signal scores gives risk; trust scales it; bands give ALLOW, MONITOR, STEP_UP or BLOCK; hard rules
set a floor. Banding alone never blocks; it escalates. See `engine.py::_finish` and docs/design.md §4.

**Q: Why not just STEP_UP everything risky? The approver is perfect in scoring.**
Every approver request on a benign run is a human interruption (step-up rate), and attacks stopped only by the
human earn half credit. Real reviewers suffer approval fatigue, which is ASI09. We step up only when the evidence
is ambiguous.

**Q: Show me the explanation for a specific block.**
Use `kavach audit show audit.jsonl --decision BLOCK -v`, or the SOC drawer. Each one shows the signals with scores,
the policy ids, trust, risk and the recommended remediation.

## Identity and zero trust

**Q: How do you verify identity, and what happens on rotation?**
* The bearer token is compared in constant time against every catalogue token.
* It must match exactly one agent, and that agent must be the claimed `X-Sentinel-Agent`.
* The catalogue is re-read whenever its mtime changes, so rotation applies on the next call.
* Shared tokens are refused.
* Unverified callers get an empty tool list.

In production: mTLS or DPoP-bound short-lived tokens issued by an identity provider, with Kavach as the
verifier.

## Audit

**Q: A judge rewrites a record and recomputes its hash. Do you detect it?**
Yes. Each record's hash is Ed25519-signed with a key that never touches the log directory, so recomputing the
hash leaves an invalid signature. Truncation is caught by the signed head anchor. Replacing the whole log with a
new key is caught by pinning the key id printed at broker start (`--expect-key-id`). In production, head
checkpoints go to a SIEM or a write-once store such as S3 Object Lock.

**Q: What if the broker crashes mid-write?**
* Lines are flushed per record and fsynced in groups every 200 ms.
* A restart opens a new signed segment linked to the last hash.
* The verifier checks each segment's key and the cross-segment link.

## Scalability

**Q: Thousands of calls per second?**
* The decision path is in-memory: about 1 ms per call and 740-930 decisions/s per core (`scripts/bench.py`), so
  1,000 calls/s needs two cores of decision work. Workers are stateless apart from the per-run ledger.
* Shard by run id (consistent hashing at the load balancer). The RunStore interface swaps to Redis when affinity
  is unavailable.
* Policy and catalogue are read-mostly files pushed to every worker.
* Each worker has its own audit chain and key; heads are periodically checkpointed into a Merkle root shipped to
  the SIEM.
* Enrichment reads (vendor master) are cached per run, and in production per vendor with TTL.

**Q: Latency overhead?**
Measured against the bundled passthrough broker in the same session; see the evaluation report. Step-up calls
add the approver's own time.

## Runtime policy

**Q: The judges reclassify a resource and add a written rule. How fast does it apply?**
* The catalogue is stat-checked per call, so a reclassification applies on the next call.
* A written rule becomes an override in `rules.yaml` (or `kavach policy apply`). The policy directory is also
  stat-checked per call; the whole bundle is validated and swapped atomically in milliseconds.
* Invalid edits are rejected and the last good policy stays in force.
* Every reload is in the audit chain with its SHA-256.

## Engineering

**Q: Why not use the broker kit?**
The kit cannot filter `tools/list` per agent, rewrite arguments, or perform broker-side enrichment reads; we
need all three. We kept its contract-critical behaviour: decision in `_meta`, fail-closed hooks, approver
semantics, and BLOCK when not forwarded.

**Q: How do you know you are not over-fitted to the public attacks?**
* A CI test fails if any sandbox record id, recipient or public attack phrase appears in `src/` or `policy/`.
* We wrote a red-team set (new benign tasks, plausible-argument attacks, new templates) and split it into dev and
  held-out *before* tuning.
* Held-out numbers are reported separately.
