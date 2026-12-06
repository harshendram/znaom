# Changelog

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
