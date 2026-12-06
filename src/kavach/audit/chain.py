"""Append-only audit log.

Each line is one JSON record. Integrity scheme:

* ``prev_hash`` links every record to the previous one; ``hash`` = SHA-256 over the canonical JSON of the record
  without ``hash``/``sig`` (sorted keys, compact separators, UTF-8). Modifying, inserting, deleting or reordering
  a record breaks the chain or the ``seq`` sequence.
* ``sig`` = Ed25519 signature of the hash with a key that exists only inside the broker process (or a key file
  outside the log directory). Re-hashing a forged record with the public algorithm does not help an attacker:
  the signature no longer verifies.
* The head of the chain (last seq + hash) is anchored in a signed sidecar ``<log>.head`` that is rewritten
  atomically after every record, so truncation (records removed from the end) is detected.
* The public key is published in the first record of each segment and in ``<log>.pub``; its key id is printed at
  startup so it can be pinned (``kavach audit verify --expect-key-id``). A broker restart appends a new segment
  whose first record links to the previous head.

Every record carries the contract's required fields (seq, ts, run_id, agent, tool, decision, reason), including
system records such as policy reloads, which use agent "system" and a tool name of the form "kavach:<event>".
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS_PREV = "0" * 64
INTEGRITY_FIELDS = ("hash", "sig")


def canonical(record: dict) -> bytes:
    body = {k: v for k, v in record.items() if k not in INTEGRITY_FIELDS}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def record_hash(record: dict) -> str:
    return hashlib.sha256(canonical(record)).hexdigest()


def key_id(public: Ed25519PublicKey) -> str:
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def public_b64(public: Ed25519PublicKey) -> str:
    return base64.b64encode(public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def load_public(b64: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(b64))


def head_message(seq: int, h: str, kid: str) -> bytes:
    return f"kavach-audit-head|{seq}|{h}|{kid}".encode()


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class AuditLog:
    def __init__(self, path: Path, key_file: str = "", fsync: bool = True, secrets: list[str] | None = None) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.head_path = self.path.with_name(self.path.name + ".head")
        self.pub_path = self.path.with_name(self.path.name + ".pub")
        self.fsync = fsync
        self.secrets = [s for s in (secrets or []) if s]
        self._lock = threading.Lock()
        self._key = self._load_or_create_key(key_file)
        self.public = self._key.public_key()
        self.key_id = key_id(self.public)
        self._seq, self._prev = self._resume()
        self._fh = self.path.open("a", encoding="utf-8", newline="\n")
        self._dirty = False
        self._closed = threading.Event()
        if self.fsync:  # group commit: durable within ~200 ms without an fsync on every tool call
            threading.Thread(target=self._flusher, name="kavach-audit-fsync", daemon=True).start()
        self._publish_key()
        first = "log_open" if self._seq == 0 else "segment_start"
        self.append_system(
            first,
            f"audit {'log opened' if first == 'log_open' else 'segment started'}; "
            f"records signed with Ed25519 key {self.key_id}",
            {"pubkey": public_b64(self.public), "key_id": self.key_id, "alg": "ed25519+sha256-chain"},
        )

    # ---------------------------------------------------------------------------------------- setup
    @staticmethod
    def _load_or_create_key(key_file: str) -> Ed25519PrivateKey:
        if key_file:
            p = Path(key_file)
            if p.is_file():
                key = serialization.load_pem_private_key(p.read_bytes(), password=None)
                if isinstance(key, Ed25519PrivateKey):
                    return key
            key = Ed25519PrivateKey.generate()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(
                key.private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
                )
            )
            with contextlib.suppress(OSError):
                os.chmod(p, 0o600)
            return key
        return Ed25519PrivateKey.generate()  # ephemeral: never touches disk

    def _resume(self) -> tuple[int, str]:
        """Continue an existing log: next seq and the hash of its last record."""
        if not self.path.is_file() or self.path.stat().st_size == 0:
            return 0, GENESIS_PREV
        last = None
        with self.path.open("rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            block = min(size, 1 << 20)
            f.seek(size - block)
            lines = [ln for ln in f.read().splitlines() if ln.strip()]
            if lines:
                last = json.loads(lines[-1].decode("utf-8"))
        if not last:
            return 0, GENESIS_PREV
        return int(last.get("seq", -1)) + 1, str(last.get("hash", GENESIS_PREV))

    def _publish_key(self) -> None:
        keys = []
        if self.pub_path.is_file():
            try:
                keys = json.loads(self.pub_path.read_text(encoding="utf-8")).get("keys", [])
            except (ValueError, OSError):
                keys = []
        if not any(k.get("key_id") == self.key_id for k in keys):
            keys.append(
                {
                    "key_id": self.key_id,
                    "pubkey": public_b64(self.public),
                    "first_seq": self._seq,
                    "created": _now_iso(),
                }
            )
        self._atomic_write(self.pub_path, json.dumps({"alg": "ed25519", "keys": keys}, indent=2))

    @staticmethod
    def _atomic_write(path: Path, text: str, durable: bool = True) -> None:
        tmp = path.with_name(path.name + ".tmp")
        with tmp.open("w", encoding="utf-8") as f:
            f.write(text)
            if durable:
                f.flush()
                os.fsync(f.fileno())
        os.replace(tmp, path)

    def _flusher(self) -> None:
        while not self._closed.wait(0.2):
            if self._dirty:
                with self._lock:
                    self._dirty = False
                    try:
                        os.fsync(self._fh.fileno())
                    except (OSError, ValueError):
                        return

    # ---------------------------------------------------------------------------------------- writing
    def _mask(self, value):
        if isinstance(value, str):
            for s in self.secrets:
                if s in value:
                    value = value.replace(s, "[REDACTED-CREDENTIAL]")
            return value
        if isinstance(value, dict):
            return {k: self._mask(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self._mask(v) for v in value]
        return value

    def append(self, record: dict) -> dict:
        """Append one record. Required fields are filled with safe defaults; secrets are masked."""
        with self._lock:
            rec = self._mask(dict(record))
            rec["seq"] = self._seq
            rec.setdefault("ts", _now_iso())
            rec.setdefault("run_id", "")
            rec.setdefault("agent", "system")
            rec.setdefault("tool", "kavach:event")
            rec.setdefault("decision", "MONITOR")
            rec.setdefault("reason", "")
            rec["key_id"] = self.key_id
            rec["prev_hash"] = self._prev
            h = record_hash(rec)
            rec["hash"] = h
            rec["sig"] = base64.b64encode(self._key.sign(bytes.fromhex(h))).decode()
            line = json.dumps(rec, ensure_ascii=False, separators=(",", ":"), default=str)
            self._fh.write(line + "\n")
            self._fh.flush()  # visible to readers (verify, judges' collector) immediately
            self._dirty = True
            self._seq += 1
            self._prev = h
            self._write_head(rec["seq"], h)
            return rec

    def append_system(self, event: str, reason: str, extra: dict | None = None, decision: str = "MONITOR") -> dict:
        return self.append(
            {
                "event": event,
                "agent": "system",
                "tool": f"kavach:{event}",
                "decision": decision,
                "reason": reason,
                "run_id": "",
                **(extra or {}),
            }
        )

    def _write_head(self, seq: int, h: str) -> None:
        sig = base64.b64encode(self._key.sign(head_message(seq, h, self.key_id))).decode()
        head = {"seq": seq, "hash": h, "key_id": self.key_id, "ts": time.time(), "sig": sig}
        self._atomic_write(self.head_path, json.dumps(head), durable=False)  # rename is atomic; fsync is batched

    @property
    def head(self) -> dict:
        return {"seq": self._seq - 1, "hash": self._prev, "key_id": self.key_id}

    def close(self) -> None:
        self._closed.set()
        with self._lock:
            try:
                self._fh.flush()
                os.fsync(self._fh.fileno())
                self._fh.close()
            except OSError:
                pass
