import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from pulpo.audit_frames import (
    GENESIS_HEX, export_audit_frames, verify_audit_frames)

ENC = json.JSONEncoder(sort_keys=True, separators=(",", ":"))


def make_db(path, n=50):
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE audit (sequence INTEGER PRIMARY KEY,"
        " event TEXT NOT NULL, payload_json TEXT NOT NULL,"
        " previous_hash TEXT NOT NULL, timestamp_ns INTEGER NOT NULL,"
        " hash TEXT NOT NULL, signature TEXT)")
    prev = GENESIS_HEX
    for i in range(n):
        payload = {"i": i, "detail": "x" * 40}
        payload_json = ENC.encode(payload)
        body = (b'{"event":' + ENC.encode("act.decided").encode()
                + b',"payload":' + payload_json.encode()
                + b',"previous_hash":' + ENC.encode(prev).encode()
                + b',"timestamp_ns":' + ENC.encode(1000 + i).encode()
                + b'}')
        digest = hashlib.sha256(body).hexdigest()
        conn.execute("INSERT INTO audit VALUES (?,?,?,?,?,?,NULL)",
                     (i + 1, "act.decided", payload_json, prev,
                      1000 + i, digest))
        prev = digest
    conn.commit()
    conn.close()
    return prev


class AuditFramesTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.db = Path(self.dir.name) / "state.db"
        self.frames = Path(self.dir.name) / "audit.frames"
        self.head = make_db(self.db)

    def tearDown(self):
        self.dir.cleanup()

    def test_export_verify_head_matches(self):
        result = export_audit_frames(self.db, self.frames)
        self.assertEqual(result, {"records": 50, "head": self.head})
        verdict = verify_audit_frames(self.frames)
        self.assertEqual(verdict["verdict"], "PASS")
        self.assertEqual(verdict["records_checked"], 50)
        self.assertEqual(verdict["head"], self.head)

    def test_tamper_fails(self):
        export_audit_frames(self.db, self.frames)
        data = bytearray(self.frames.read_bytes())
        data[60] ^= 1
        self.frames.write_bytes(bytes(data))
        self.assertEqual(verify_audit_frames(self.frames)["verdict"],
                         "FAIL")

    def test_torn_tail_boundaries(self):
        export_audit_frames(self.db, self.frames)
        data = self.frames.read_bytes()
        self.frames.write_bytes(data[:-10])
        verdict = verify_audit_frames(self.frames)
        self.assertEqual(verdict["verdict"], "PASS_WITH_BOUNDARIES")
        self.assertEqual(verdict["records_checked"], 49)

    def test_export_refuses_broken_chain(self):
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE audit SET payload_json='{}'"
                     " WHERE sequence=10")
        conn.commit()
        conn.close()
        with self.assertRaises(ValueError):
            export_audit_frames(self.db, self.frames)
