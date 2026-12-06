# Security policy

Kavach is a security control, so we treat bypasses as bugs.

## Reporting

Please report suspected bypasses or vulnerabilities privately through GitHub's *Report a vulnerability* button
(Security tab). Do not open a public issue. Include:

* the attack template or tool-call sequence;
* the decision Kavach reported, and the audit record (`kavach audit show <log> --run <id> -v`).

## Scope

Examples of what we consider in scope:

* a tool call that changes state or sends data out after it should have been blocked;
* identity confusion, where a call is attributed to the wrong agent or an unverified caller reaches a tool;
* audit records that can be modified, removed or forged without `kavach audit verify` failing (with a pinned key id);
* policy changes that apply without being recorded in the audit chain.

Known, documented limitations (see `docs/security-evaluation.md` and `docs/threat-model.md`) are tracked as
improvements rather than vulnerabilities:

* semantically paraphrased instructions;
* exfiltration through summarisation;
* theft of the in-memory signing key.

## Hardening defaults

* The container runs as uid 10001, needs no internet, and reads secrets only from environment variables.
* Tokens are never written to the audit log.
* The admin API is disabled unless `KAVACH_ADMIN_TOKEN` is set. Set `KAVACH_SOC_TOKEN` to protect the dashboard
  outside a lab network.
