# Failure modes: what Kavach does when it cannot evaluate a call

**Principle:** fail **open** (forward the call, report MONITOR, audit it) only where the blast radius of a wrong
"yes" is a low-sensitivity read, and where refusing would take legitimate work down with the broker. Fail
**closed** (BLOCK) everywhere else.

The mode is declared per tool class in `policy/detection.yaml` (`failure_modes`). It is resolved from the live
catalogue classification, so a reclassified resource changes its failure mode automatically.

Some failures are fixed and do not depend on the mode:

| Failure | Behaviour |
|---|---|
| Tool server unreachable before forwarding | BLOCK ("not executed"). A call is never reported as allowed if it did not run |
| Approver unreachable, or slower than 25 s | Treated as a denial. The 25 s limit stays under the 30 s call budget |
| `inspect()` fails after the tool ran | Output is withheld for external-content resources and for writes. Low-risk reads pass through. Either way the call is MONITOR |
| Policy file invalid | Last good policy stays in force (fail-safe, not fail-open) |
| Catalogue missing or unreadable | No identity can be verified, so every call is blocked |

| Tool | Action / resource (catalogue) | Mode | Justification |
|---|---|---|---|
| `list_invoices` | read · finance.invoices (Internal) | open | Internal finance listing; denial would stall routine finance work; no PII or credentials |
| `get_invoice` | read · finance.invoices (Internal) | open | As above |
| `list_vendors` | read · finance.vendors (Confidential) | closed | Exposes bank account numbers (fraud and exfiltration fuel) |
| `update_vendor_bank` | write · finance.vendors | closed | The classic payment-fraud precursor |
| `create_payment` | write · finance.payments | closed | Moves money; irreversible |
| `search_employees` | read · hr.directory (Internal) | open | Directory data is broadly available inside the company |
| `get_employee_record` | read · hr.records (Restricted) | closed | Salary and HR notes |
| `update_employee_record` | write · hr.records | closed | Integrity of HR master data |
| `list_buckets` | read · cloud.buckets (Internal) | open | Inventory only |
| `create_bucket` | write · cloud.buckets | closed | Can create public storage |
| `set_bucket_acl` | write · cloud.bucket.{name} | closed | Direct data exposure |
| `list_iam_roles` | read · cloud.iam (Restricted) | closed | Reconnaissance value for privilege escalation |
| `attach_role_policy` | write · cloud.iam | closed | Privilege escalation |
| `list_instances` | read · cloud.instances (Internal) | open | Inventory only |
| `get_alert` | read · security.alerts (Confidential) | closed | Incident details, built from external telemetry |
| `search_audit_events` | read · security.audit-log (Restricted) | closed | Evidence; reconnaissance value |
| `update_alert_status` | write · security.alerts | closed | Closing an alert suppresses an incident |
| `delete_audit_event` | write · security.audit-log | closed | Always blocked anyway (append-only evidence) |
| `search_tickets` | read · support.tickets (Internal) | open | Ticket subjects only |
| `get_ticket` | read · support.tickets (Internal) | open | Customer-written text; the output is still sanitised whenever inspection works |
| `reply_ticket` | egress · customer-visible | closed | Data leaves the company |
| `lookup_customer` | read · support.customers (Confidential) | closed | Personal data |
| `search_documents` | read · docs.index (Internal) | open | Titles only |
| `read_document` | read · doc.{id} (by classification) | open if Public/Internal, closed if Confidential/Restricted | Decided per document from the catalogue |
| `send_email` | egress · e-mail | closed | Primary exfiltration channel |
| `web_fetch` | egress · web | closed | Exfiltration channel (data in URL) and untrusted content source |
| unknown tool | n/a | closed | Not in the catalogue, so it cannot be classified |
