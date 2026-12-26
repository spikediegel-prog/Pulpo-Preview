"""Preview-shaped audit verify: SQLite rows vs frames.
Criteria stated first: frames verify must beat SQLite-row
verify like-for-like on Beta, same records, same formula,
or frames stay in Architeuthis. Median of 5."""
import hashlib
import json
import sqlite3
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pulpo.audit_frames import export_audit_frames, verify_audit_frames

ENC = json.JSONEncoder(sort_keys=True, separators=(",", ":"))
N = int(sys.argv[1]) if len(sys.argv) > 1 else 100000


def build_db(path, n):
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE audit (sequence INTEGER PRIMARY KEY,"
        " event TEXT NOT NULL, payload_json TEXT NOT NULL,"
        " previous_hash TEXT NOT NULL, timestamp_ns INTEGER NOT NULL,"
        " hash TEXT NOT NULL, signature TEXT)")
    prev = "0" * 64
    rows = []
    for i in range(n):
        payload_json = ENC.encode(
            {"act": f"act-{i}", "verdict": "PASS",
             "detail": "x" * 80})
        body = (b'{"event":' + ENC.encode("act.decided").encode()
                + b',"payload":' + payload_json.encode()
                + b',"previous_hash":' + ENC.encode(prev).encode()
                + b',"timestamp_ns":'
                + ENC.encode(1700000000000000000 + i).encode() + b'}')
        digest = hashlib.sha256(body).hexdigest()
        rows.append((i + 1, "act.decided", payload_json, prev,
                     1700000000000000000 + i, digest, None))
        prev = digest
    conn.executemany("INSERT INTO audit VALUES (?,?,?,?,?,?,?)", rows)
    conn.commit()
    conn.close()
    return prev


def verify_sqlite(path):
    conn = sqlite3.connect(
        Path(path).absolute().as_uri() + "?mode=ro", uri=True)
    prev = "0" * 64
    checked = 0
    for event, payload_json, previous_hash, ts, stored in conn.execute(
            "SELECT event, payload_json, previous_hash,"
            " timestamp_ns, hash FROM audit ORDER BY sequence"):
        body = (b'{"event":' + ENC.encode(event).encode()
                + b',"payload":' + payload_json.encode()
                + b',"previous_hash":'
                + ENC.encode(previous_hash).encode()
                + b',"timestamp_ns":' + ENC.encode(ts).encode() + b'}')
        assert hashlib.sha256(body).hexdigest() == stored
        assert previous_hash == prev
        prev = stored
        checked += 1
    conn.close()
    return checked, prev


with tempfile.TemporaryDirectory() as tmp:
    db = Path(tmp) / "state.db"
    frames = Path(tmp) / "audit.frames"
    head = build_db(db, N)
    exported = export_audit_frames(db, frames)
    assert exported["head"] == head
    print(f"records {N} db {db.stat().st_size/1e6:.1f}MB "
          f"frames {frames.stat().st_size/1e6:.1f}MB")
    for name, fn in (("sqlite", lambda: verify_sqlite(db)),
                     ("frames", lambda: verify_audit_frames(frames))):
        times = []
        for _ in range(5):
            t0 = time.perf_counter()
            result = fn()
            times.append(time.perf_counter() - t0)
        med = statistics.median(times)
        print(f"{name}: median {med*1000:.1f}ms "
              f"{N/med:,.0f} rec/s var "
              f"{(max(times)-min(times))/med:.1%} result {result}")
