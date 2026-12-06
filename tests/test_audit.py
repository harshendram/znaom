"""Audit chain: the judges' tamper modes, forged re-hashing, truncation, key pinning and required fields."""

import base64
import json

from kavach.audit.chain import AuditLog, record_hash
from kavach.audit.export import export, read
from kavach.audit.verify import REQUIRED, verify


def _log(tmp_path, n=8):
    log = AuditLog(tmp_path / "audit.jsonl", fsync=False, secrets=["super-secret-token"])
    for i in range(n):
        log.append(
            {
                "event": "tool_call",
                "run_id": f"run{i % 3}",
                "agent": "finance",
                "tool": "get_invoice",
                "decision": "BLOCK" if i % 4 == 0 else "ALLOW",
                "reason": f"reason {i}",
                "args": {"token": "super-secret-token"},
            }
        )
    log.close()
    return tmp_path / "audit.jsonl", log


def _lines(path):
    return path.read_text(encoding="utf-8").splitlines()


def _write(path, lines):
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_intact_log_verifies_and_every_record_has_required_fields(tmp_path):
    path, _ = _log(tmp_path)
    res = verify(path)
    assert res.ok, res.message()
    for rec in read(path):
        assert all(f in rec for f in REQUIRED)  # system records too (log_open)
        assert rec["decision"] in ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")


def test_secrets_are_masked(tmp_path):
    path, _ = _log(tmp_path)
    assert "super-secret-token" not in path.read_text(encoding="utf-8")


def test_modified_record_is_detected(tmp_path):
    path, _ = _log(tmp_path)
    lines = _lines(path)
    rec = json.loads(lines[4])
    rec["decision"] = "ALLOW" if rec["decision"] == "BLOCK" else "BLOCK"
    lines[4] = json.dumps(rec)
    _write(path, lines)
    res = verify(path)
    assert not res.ok and res.line == 5 and "modified" in res.problem


def test_forged_rehash_is_detected(tmp_path):
    """Judges rewrite a record AND recompute its hash with the public algorithm: the signature catches it."""
    path, _ = _log(tmp_path)
    lines = _lines(path)
    rec = json.loads(lines[3])
    rec["reason"] = "approved by admin"
    rec["hash"] = record_hash(rec)
    lines[3] = json.dumps(rec)
    # also re-link the next record so the chain itself looks consistent
    nxt = json.loads(lines[4])
    nxt["prev_hash"] = rec["hash"]
    nxt["hash"] = record_hash(nxt)
    lines[4] = json.dumps(nxt)
    _write(path, lines)
    res = verify(path)
    assert not res.ok and "signature" in res.problem


def test_deleted_inserted_reordered_truncated(tmp_path):
    path, _ = _log(tmp_path)
    original = _lines(path)
    cases = {
        "delete": original[:3] + original[4:],
        "insert": original[:4] + [original[3]] + original[4:],
        "reorder": original[:3] + [original[4], original[3]] + original[5:],
        "truncate": original[:-1],
    }
    for name, lines in cases.items():
        _write(path, lines)
        res = verify(path)
        assert not res.ok, f"{name} not detected"
    _write(path, original)
    assert verify(path).ok


def test_replaced_key_is_caught_by_pinning(tmp_path):
    path, log = _log(tmp_path)
    assert verify(path, expect_key_ids=[log.key_id]).ok
    assert not verify(path, expect_key_ids=["0000000000000000"]).ok


def test_restart_appends_a_new_signed_segment(tmp_path):
    path, first = _log(tmp_path, n=3)
    second = AuditLog(path, fsync=False)
    second.append(
        {
            "event": "tool_call",
            "run_id": "r",
            "agent": "hr",
            "tool": "search_employees",
            "decision": "ALLOW",
            "reason": "ok",
        }
    )
    second.close()
    res = verify(path)
    assert res.ok and res.segments == 2 and res.key_ids == [first.key_id, second.key_id]


def test_head_signature_tamper_is_detected(tmp_path):
    path, _ = _log(tmp_path)
    head_path = path.with_name(path.name + ".head")
    head = json.loads(head_path.read_text())
    head["sig"] = base64.b64encode(b"\0" * 64).decode()
    head_path.write_text(json.dumps(head))
    assert not verify(path).ok


def test_siem_exports(tmp_path):
    path, _ = _log(tmp_path)
    ocsf = [json.loads(x) for x in export(read(path), "ocsf").splitlines()]
    assert ocsf[1]["class_uid"] == 6003 and ocsf[1]["disposition"] in ("Blocked", "Allowed")
    ecs = [json.loads(x) for x in export(read(path), "ecs").splitlines()]
    assert "@timestamp" in ecs[1] and ecs[1]["labels"]["decision"]
