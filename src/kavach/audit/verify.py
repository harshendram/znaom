"""Verify a Kavach audit log. Exit 0 if intact, 1 if tampered, 2 on usage errors.

Checks, in order, for every line: valid JSON, required fields, seq == position, prev_hash == hash of the previous
record, recomputed hash == stored hash, Ed25519 signature valid under the key announced for its segment. Then the
signed head sidecar: signature valid, and it must point at the last record (otherwise records were removed from
the end, or appended without the broker's key). The first problem found is reported with its line and seq.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from kavach.audit.chain import GENESIS_PREV, head_message, load_public, record_hash

REQUIRED = ("seq", "ts", "run_id", "agent", "tool", "decision", "reason")
DECISIONS = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")


@dataclass
class VerifyResult:
    ok: bool
    records: int = 0
    segments: int = 0
    key_ids: list[str] = field(default_factory=list)
    problem: str = ""
    line: int | None = None
    seq: int | None = None
    head: str = "not checked"
    warnings: list[str] = field(default_factory=list)

    def message(self) -> str:
        if self.ok:
            return (
                f"OK: {self.records} records, {self.segments} segment(s), keys {', '.join(self.key_ids)}; "
                f"head {self.head}"
            )
        where = f"line {self.line}" + (f" (seq {self.seq})" if self.seq is not None else "")
        return f"TAMPERED at {where}: {self.problem}"


def _fail(res: VerifyResult, line: int, seq, problem: str) -> VerifyResult:
    res.ok, res.line, res.seq, res.problem = False, line, seq, problem
    return res


def verify(path: Path, expect_key_ids: list[str] | None = None, require_head: bool = False) -> VerifyResult:
    path = Path(path)
    res = VerifyResult(ok=True)
    if not path.is_file():
        return _fail(res, 0, None, f"log file {path} not found")
    pub_sidecar = path.with_name(path.name + ".pub")
    sidecar_keys: dict[str, str] = {}
    if pub_sidecar.is_file():
        try:
            for k in json.loads(pub_sidecar.read_text(encoding="utf-8")).get("keys", []):
                sidecar_keys[k["key_id"]] = k["pubkey"]
        except (ValueError, KeyError, OSError):
            res.warnings.append("public-key sidecar unreadable; using keys announced in the log")

    keys: dict[str, object] = {}
    prev = GENESIS_PREV
    last_hash, last_seq = None, -1
    lines = path.read_text(encoding="utf-8").splitlines()
    n = 0
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            return _fail(res, lineno, None, "line is not valid JSON")
        if not isinstance(rec, dict):
            return _fail(res, lineno, None, "line is not a JSON object")
        seq = rec.get("seq")
        missing = [f for f in REQUIRED if f not in rec]
        if missing:
            return _fail(res, lineno, seq, f"missing required field(s): {', '.join(missing)}")
        if rec["decision"] not in DECISIONS:
            return _fail(res, lineno, seq, f"invalid decision {rec['decision']!r}")
        if seq != n:
            kind = "inserted, deleted or reordered record" if isinstance(seq, int) else "bad seq"
            return _fail(res, lineno, seq, f"expected seq {n}, found {seq}: {kind}")
        if rec.get("prev_hash") != prev:
            return _fail(
                res,
                lineno,
                seq,
                "prev_hash does not match the previous record: chain broken "
                "(a record before this one was deleted, inserted or reordered)",
            )
        if record_hash(rec) != rec.get("hash"):
            return _fail(res, lineno, seq, "record content does not match its hash: the record was modified")
        kid = rec.get("key_id")
        # A segment's first record announces its key; it is signed by that same key.
        if rec.get("event") in ("log_open", "segment_start") and rec.get("pubkey"):
            announced = rec["pubkey"]
            if kid in sidecar_keys and sidecar_keys[kid] != announced:
                return _fail(res, lineno, seq, "public key in the log differs from the published key sidecar")
            if expect_key_ids and kid not in expect_key_ids:
                return _fail(
                    res, lineno, seq, f"segment signed by unexpected key {kid} (pinned: {', '.join(expect_key_ids)})"
                )
            try:
                keys[kid] = load_public(announced)
            except (ValueError, TypeError):
                return _fail(res, lineno, seq, "announced public key is malformed")
            res.segments += 1
            res.key_ids.append(kid)
        if kid not in keys:
            return _fail(res, lineno, seq, f"record signed by key {kid} that no segment announced")
        try:
            keys[kid].verify(base64.b64decode(rec.get("sig", "")), bytes.fromhex(rec["hash"]))  # type: ignore[attr-defined]
        except (InvalidSignature, ValueError, TypeError):
            return _fail(
                res, lineno, seq, "signature invalid: the record was forged or re-hashed without the broker key"
            )
        prev = rec["hash"]
        last_hash, last_seq = rec["hash"], seq
        n += 1
    res.records = n
    if n == 0:
        return _fail(res, 0, None, "log is empty")

    head_path = path.with_name(path.name + ".head")
    if head_path.is_file():
        try:
            head = json.loads(head_path.read_text(encoding="utf-8"))
            hk = keys.get(head["key_id"])
            if hk is None:
                return _fail(res, n, last_seq, f"head is signed by unknown key {head.get('key_id')}")
            hk.verify(base64.b64decode(head["sig"]), head_message(int(head["seq"]), head["hash"], head["key_id"]))  # type: ignore[attr-defined]
        except (ValueError, KeyError, InvalidSignature, TypeError):
            return _fail(res, n, last_seq, "head anchor signature invalid")
        if int(head["seq"]) > last_seq:
            return _fail(
                res,
                n,
                last_seq,
                f"log truncated: the signed head records seq {head['seq']} but the log ends at seq {last_seq}",
            )
        if int(head["seq"]) < last_seq or head["hash"] != last_hash:
            return _fail(res, n, last_seq, "records after the signed head were not written by the broker")
        res.head = f"anchored at seq {head['seq']}"
    elif require_head:
        return _fail(res, n, last_seq, "head anchor missing (truncation cannot be ruled out)")
    else:
        res.head = "no anchor file: truncation not checked"
        res.warnings.append(res.head)
    return res
