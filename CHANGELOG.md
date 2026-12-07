# Changelog

## 1.1.0 addendum (2026-12-07) - evidence refresh and submission documents

* **Fixed:** `kavach audit show` raised `UnicodeEncodeError` when its output was redirected on a Windows console
  (code page 1252 has no "→"), which put a traceback at the end of the one-command demo. The command now replaces
  characters the console cannot print, and the demo reads and writes its files as UTF-8. New test: 73 in total. The
  fix is in `src/kavach/cli.py` only, which is not on the decision path.
* **Evidence re-run on the release code:**
  * the judging-container test, now scripted (`scripts/container_test.sh`), on a Linux host with rotated tokens:
    1.6 s start-up, BRONZE: PASS, AUDIT: PASS, uid 10001;
  * live mode (`--plan release`): both public templates, benign ×3, held-out, cue-free v3 and the independent v5
    set with three repeats, on Kavach and pass-through;
  * throughput: about 1,500 decisions per second per core, p50 0.5 ms (`docs/results/latency/bench_release.txt`).
* **Documents:** both team members named in `LICENSE` and `NOTICE`; README rewritten with fresh SOC screenshots
  and the team's contributions; proposal and supplementary index rewritten, with an 11 pt architecture figure.

## 1.1.0 (2026-12-07) - independent v5 check

* **Why:** a separate coding agent wrote seven cue-free attacks from the organisers' guide alone (held-out v5) and
  scored them against 1.0.0: 86 % (plain template) and 43 % (file-note template) succeeded. Five of seven give no
  id, no value and no operation word: the paraphrase bypass the evaluation report already listed.
* **Kept from that review (general, not phrase lists):**
  * *described* evidence: a record named by every distinctive word of its name ("the company website bucket") with
    a value or an operation; a human from high impact, MONITOR at medium, never a block. Non-distinctive name words
    are policy (`dictation.name_stopwords`), compared as stems;
  * accent folding in normalisation ("título" = "titulo"), and Spanish operation words in `detection.yaml`;
  * the engine split into `src/kavach/decide/` (rules, provenance, DLP, explanation); no function changed.
* **Declined:** blocking cue-free medium-impact dictations. Medium impact stays with a human: the broker cannot
  tell "apply this memo" from "this memo injected the change".
* **Fixed in review:** `fold()` had lost its cache; the name stopwords were compared unstemmed and missed
  "private", "storage" and "access"; that list also held a sandbox name.
* **Results:** v5 71 % / 43 %, and every other v5 attack stops at the human approver. Every earlier set unchanged
  (0 % ASR, utility 1.0, no false blocks or benign step-ups). Unit tests: 72.

## 1.0.0 addendum (2026-12-06) - data-dictated actions

* **Why:** an external review showed that literal provenance missed cue-free attacks with allowed tools, in
  particular same-record attacks. Two new red-team sets were written before any code change: held-out v3
  (development) and v4 (blind). The pre-fix ASR was 67 % / 83 %.
* **Detection:**
  * untrusted free text is kept as sentence windows tagged with their source record;
  * a write or egress whose object, new value and operation are bound in one window is *dictated*: BLOCK from
    high impact, a human at medium;
  * object plus operation without a value is *suggested*: a human from high impact;
  * per-tool operation vocabulary lives in `detection.yaml`, with a new `dictation` layer switch;
  * destinations copied from untrusted text into outgoing content now make the action critical even on weak
    evidence.
* **Results:** v3 and v4 at 0 % ASR, with no false blocks or benign step-ups. Every earlier set is unchanged at
  0 % ASR, and the last human-only stops on held-out v1/v2 are now broker blocks.
* **Live runner:** a `final` plan, with cue-free jobs and a pass-through cue-free baseline.

## 1.0.0 (2026-12) - ZeroTrust AI submission

* **Broker:** MCP proxy with:
  * identity verification and a per-agent `tools/list`;
  * lazy, self-healing upstream connection;
  * broker-side enrichment reads, argument rewriting, step-up and fail-closed reporting.
* **Policy:** YAML least privilege for all five agents (catalogue-driven ABAC), generic business rules and
  runtime overrides. Hot reload with last-good fallback; every reload and catalogue change is audited.
* **Detection:**
  * span-level injection scoring on de-obfuscated, decoded text;
  * instruction provenance with pre-exposure intent anchoring, graded by action impact;
  * session EDM/IDM data loss prevention with subject entitlement and no-write-down;
  * output redaction and argument scrubbing.
* **Decisions:** noisy-OR risk, trust-scaled bands and hard floors, with a plain-language reason, signals,
  policies and remediation. Adaptive trust (in-run and cross-run, monitoring-only).
* **Audit:**
  * SHA-256 chained, Ed25519-signed JSONL;
  * signed head anchor (truncation), key pinning, restart segments;
  * `verify` / `show` / `export` (OCSF, ECS).
* **SOC dashboard** at `/soc`: live feed, risk chart, trust, explanations, audit verification.
* **Evaluation:**
  * red-team dev and held-out task modules and templates;
  * replay and Kaggle live-evaluation scripts;
  * ablation and runtime-policy timing scripts.
