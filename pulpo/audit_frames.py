"""Audit frame dual-read (Preview harvest Stage 1, 2026-12-25).

Additive, read-only: exports the SQLite audit chain to main-line
frames and verifies frames against the exact Preview record
formula. SQLite remains authority in Stage 1; frames are a
derived, rebuildable copy. No state.py behavior changes.

Frame: [payload_len uint32 BE][body canonical bytes][hash 32]
body = {"event":...,"payload":...,"previous_hash":...,
        "timestamp_ns":...} canonical JSON, exactly the bytes
state._audit_record_with_payload_bytes hashes.
hash = sha256(body), stored hash must match.
Verify hashes carried bytes; decode only to check previous_hash
linkage at the edge. Torn tail PASS_WITH_BOUNDARIES, tamper
FAIL, never silent repair."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import struct
from pathlib import Path

_LEN = struct.Struct(">I")
GENESIS_HEX = "0" * 64
_ENCODER = json.JSONEncoder(sort_keys=True, separators=(",", ":"))


def _body(event, payload_json, previous_hash, timestamp_ns) -> bytes:
    return (
        b'{"event":' + _ENCODER.encode(event).encode()
        + b',"payload":' + payload_json.encode()
        + b',"previous_hash":' + _ENCODER.encode(previous_hash).encode()
        + b',"timestamp_ns":' + _ENCODER.encode(timestamp_ns).encode()
        + b'}'
    )


def export_audit_frames(sqlite_path, frames_path) -> dict:
    """Read-only export. Refuses rows whose stored hash does not
    recompute; export is evidence copy, never repair."""
    uri = Path(sqlite_path).absolute().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    try:
        rows = conn.execute(
            "SELECT sequence, event, payload_json, previous_hash,"
            " timestamp_ns, hash FROM audit ORDER BY sequence"
        ).fetchall()
    finally:
        conn.close()
    blobs = []
    prev = GENESIS_HEX
    for sequence, event, payload_json, previous_hash, ts, stored in rows:
        if previous_hash != prev:
            raise ValueError(
                f"audit linkage broken at sequence {sequence}")
        body = _body(event, payload_json, previous_hash, ts)
        digest = hashlib.sha256(body).hexdigest()
        if digest != stored:
            raise ValueError(
                f"audit hash mismatch at sequence {sequence}")
        blobs.append(_LEN.pack(len(body)) + body
                     + bytes.fromhex(stored))
        prev = stored
    Path(frames_path).write_bytes(b"".join(blobs))
    return {"records": len(rows), "head": prev}


def verify_audit_frames(frames_path) -> dict:
    data = Path(frames_path).read_bytes()
    offset = 0
    checked = 0
    prev = GENESIS_HEX
    while offset < len(data):
        if len(data) - offset < _LEN.size:
            return {"verdict": "PASS_WITH_BOUNDARIES",
                    "records_checked": checked, "head": prev,
                    "boundary": "torn tail"}
        (length,) = _LEN.unpack_from(data, offset)
        end = offset + _LEN.size + length + 32
        if end > len(data):
            return {"verdict": "PASS_WITH_BOUNDARIES",
                    "records_checked": checked, "head": prev,
                    "boundary": "torn tail"}
        body = data[offset + _LEN.size:end - 32]
        digest = data[end - 32:end].hex()
        if hashlib.sha256(body).hexdigest() != digest:
            return {"verdict": "FAIL", "records_checked": checked,
                    "head": prev, "boundary": "hash mismatch"}
        marker = b'"previous_hash":"'
        at = body.rfind(marker)
        if at < 0:
            return {"verdict": "FAIL", "records_checked": checked,
                    "head": prev, "boundary": "malformed body"}
        previous = body[at + len(marker):at + len(marker) + 64]
        if previous.decode("ascii", "replace") != prev:
            return {"verdict": "FAIL", "records_checked": checked,
                    "head": prev, "boundary": "linkage broken"}
        prev = digest
        checked += 1
        offset = end
    return {"verdict": "PASS", "records_checked": checked,
            "head": prev}


def _checkpoint_hash(body: dict) -> str:
    return hashlib.sha256(_ENCODER.encode(body).encode()).hexdigest()


def write_checkpoint(frames_path, checkpoint_path, records, head,
                     prev_checkpoint=None) -> dict:
    """Checkpoint after frames file is complete on disk.
    Unkeyed: integrity anchor, not authority. Rollback needs
    an externally pinned head."""
    body = {"records": records, "head": head,
            "frames_size": Path(frames_path).stat().st_size,
            "prev_checkpoint": prev_checkpoint}
    body["checkpoint_hash"] = _checkpoint_hash(body)
    tmp = Path(str(checkpoint_path) + ".tmp")
    tmp.write_text(_ENCODER.encode(body))
    tmp.replace(checkpoint_path)
    return body


def export_with_checkpoint(sqlite_path, frames_path,
                           checkpoint_path) -> dict:
    result = export_audit_frames(sqlite_path, frames_path)
    checkpoint = write_checkpoint(
        frames_path, checkpoint_path, result["records"],
        result["head"])
    return {**result, "checkpoint": checkpoint}


def verify_from_checkpoint(frames_path, checkpoint_path) -> dict:
    """Routine verify: segment after checkpoint only.
    Pre-checkpoint records are not rechecked; full audit
    remains verify_audit_frames. PASS_WITH_BOUNDARIES."""
    try:
        checkpoint = json.loads(Path(checkpoint_path).read_text())
    except (OSError, ValueError):
        return {"verdict": "UNKNOWN", "records_checked": 0,
                "boundary": "checkpoint unreadable"}
    stored = checkpoint.pop("checkpoint_hash", None)
    if stored != _checkpoint_hash(checkpoint):
        return {"verdict": "FAIL", "records_checked": 0,
                "boundary": "checkpoint hash mismatch"}
    offset = checkpoint["frames_size"]
    with open(frames_path, "rb") as handle:
        handle.seek(0, 2)
        size = handle.tell()
        if size < offset:
            return {"verdict": "UNKNOWN", "records_checked": 0,
                    "boundary": "frames shrank below checkpoint; "
                                "rollback class, full audit owed"}
        handle.seek(offset)
        data = handle.read()
    offset = 0
    if False:
        return {"verdict": "UNKNOWN", "records_checked": 0,
                "boundary": "frames shrank below checkpoint; "
                            "rollback class, full audit owed"}
    prev = checkpoint["head"]
    checked = 0
    while offset < len(data):
        if len(data) - offset < _LEN.size:
            return {"verdict": "PASS_WITH_BOUNDARIES",
                    "records_checked": checked, "head": prev,
                    "boundary": "torn tail"}
        (length,) = _LEN.unpack_from(data, offset)
        end = offset + _LEN.size + length + 32
        if end > len(data):
            return {"verdict": "PASS_WITH_BOUNDARIES",
                    "records_checked": checked, "head": prev,
                    "boundary": "torn tail"}
        body = data[offset + _LEN.size:end - 32]
        digest = data[end - 32:end].hex()
        if hashlib.sha256(body).hexdigest() != digest:
            return {"verdict": "FAIL", "records_checked": checked,
                    "head": prev, "boundary": "hash mismatch"}
        marker = b'"previous_hash":"'
        at = body.rfind(marker)
        if at < 0 or body[at + len(marker):
                          at + len(marker) + 64].decode(
                              "ascii", "replace") != prev:
            return {"verdict": "FAIL", "records_checked": checked,
                    "head": prev, "boundary": "linkage broken"}
        prev = digest
        checked += 1
        offset = end
    return {"verdict": "PASS_WITH_BOUNDARIES",
            "records_checked": checked, "head": prev,
            "checkpoint_records": checkpoint["records"],
            "boundary": "pre-checkpoint not rechecked; "
                        "full audit owed on schedule"}


def audit_frames_reading(frames_path=None, checkpoint_path=None):
    """Control Center Evidence row reading. Absence is UNKNOWN,
    never a pass."""
    import os
    frames_path = frames_path or os.environ.get("PULPO_AUDIT_FRAMES")
    checkpoint_path = checkpoint_path or os.environ.get(
        "PULPO_AUDIT_CHECKPOINT")
    if not frames_path or not checkpoint_path:
        return ("Unknown",
                "Unknown · Record checking is not set up on "
                "this machine yet")
    result = verify_from_checkpoint(frames_path, checkpoint_path)
    if result["verdict"] == "PASS_WITH_BOUNDARIES":
        total = (result.get("checkpoint_records", 0)
                 + result["records_checked"])
        if total == 0:
            # An empty chain verifies trivially; calling that
            # Recorded would dress absence up as a pass.
            return ("Unknown",
                    "Unknown · No audit records on this "
                    "machine yet")
        return ("Recorded",
                f"Recorded · {total} records on file, "
                f"{result['records_checked']} checked since "
                f"the last seal; older records not rechecked "
                f"this time")
    if result["verdict"] == "FAIL":
        return ("Attention",
                f"! Record check failed · "
                f"{result.get('boundary', 'unknown')}")
    return ("Unknown",
            f"Unknown · {result.get('boundary', '')}")


def append_audit_frames(sqlite_path, frames_path,
                        checkpoint_path) -> dict:
    """Append records after checkpoint to frames file.
    Checkpoint itself is not advanced; sealing a new
    checkpoint is a separate stated act."""
    checkpoint = json.loads(Path(checkpoint_path).read_text())
    uri = Path(sqlite_path).absolute().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    try:
        rows = conn.execute(
            "SELECT sequence, event, payload_json, previous_hash,"
            " timestamp_ns, hash FROM audit WHERE sequence > ?"
            " ORDER BY sequence", (checkpoint["records"],)
        ).fetchall()
    finally:
        conn.close()
    blobs = []
    prev = checkpoint["head"]
    for sequence, event, payload_json, previous_hash, ts, stored in rows:
        if previous_hash != prev:
            raise ValueError(
                f"audit linkage broken at sequence {sequence}")
        body = _body(event, payload_json, previous_hash, ts)
        if hashlib.sha256(body).hexdigest() != stored:
            raise ValueError(
                f"audit hash mismatch at sequence {sequence}")
        blobs.append(_LEN.pack(len(body)) + body
                     + bytes.fromhex(stored))
        prev = stored
    with open(frames_path, "ab") as handle:
        handle.write(b"".join(blobs))
    return {"appended": len(rows), "head": prev}
