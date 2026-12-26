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
