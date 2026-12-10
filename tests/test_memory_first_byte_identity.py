"""Byte-identity regression tests for the memory-first narrow slice (A).

Layer 1 (single-serialization append): the record hash and the stored
payload_json must be byte-identical to the old two-dump path. The oracle
below is the old implementation written out (canonical body dump), so
these tests fail if the single-dump assembly ever diverges — including
on adversarial payloads (lone surrogates, non-ASCII, emoji, big ints).

Layers 2 and 3 extend this file with the verify-path and hex-check
equivalence tests; each layer's tests live with the layer that needs them.
"""
import hashlib
import json
import random
import tempfile
import unittest
from pathlib import Path

from pulpo import GovernanceKernel, Policy, SQLiteKernelState
from pulpo._audit_calculation import digest_body
from pulpo.audit_parallel import AuditVerificationEngine, audit_row_has_valid_types
from pulpo.state import (
    AuditSigner,
    _audit_record,
    _audit_record_with_payload_bytes,
    _canonical,
)

KERNEL_SECRET = b"memory-first-test-secret-0123456789abcdef"
NOW = 3_000_000
POLICY = Policy(allowed_actions=frozenset({"wire.transfer"}), max_cost=1000)

ADVERSARIAL_PAYLOADS = [
    {},
    {"a": 1},
    {"z": 1, "a": 2, "m": {"y": 1, "b": 2}},
    {"s": "héllo wörld"},
    {"s": "日本語テスト"},
    {"s": "emoji 🎉🔥"},
    {"s": "lone surrogate \ud800 here"},
    {"s": "paired \ud83d\ude00 ok"},
    {"s": "escapes \n\t\"\\ / \u0001"},
    {"s": "ﬁ ligature"},
    {"n": 0},
    {"n": -1},
    {"n": 2 ** 63},
    {"n": 2 ** 64},
    {"n": 1.5},
    {"n": 1e300},
    {"n": 0.1},
    {"b": True},
    {"b": False},
    {"x": None},
    {"list": [1, "two", {"three": 3}, [4, 5], None, True]},
    {"deep": {"a": {"b": {"c": {"d": [1, 2, {"e": "f"}]}}}}},
    {"key with spaces": 1, "UPPER": 2, "under_score": 3, "123": 4},
    {"s": "a" * 5000},
    {"s": "µ" * 1000},
    {"mixed": [{"k": "v"}, 42, "s", None]},
]


def oracle_hash(previous_hash, event, payload, timestamp_ns):
    """The old two-dump path, written out: canonical body dump + SHA-256."""
    body = {
        "event": event,
        "payload": payload,
        "previous_hash": previous_hash,
        "timestamp_ns": timestamp_ns,
    }
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def synthetic_payloads(count):
    return [
        {"index": i, "nested": {"b": i % 7, "a": "x" * (i % 13)}, "flag": i % 2 == 0}
        for i in range(count)
    ]


class SingleSerializationTests(unittest.TestCase):
    def test_helper_matches_oracle_across_adversarial_corpus(self):
        previous = "0" * 64
        for index, payload in enumerate(ADVERSARIAL_PAYLOADS):
            record, payload_bytes = _audit_record_with_payload_bytes(
                previous, "event", payload, 10_000 + index
            )
            self.assertEqual(
                oracle_hash(previous, "event", payload, 10_000 + index),
                record["hash"],
                "hash diverged for payload %r" % (payload,),
            )
            self.assertEqual(_canonical(payload), payload_bytes)
            self.assertEqual(_canonical(payload).decode(), payload_bytes.decode())
            # The wrapper must agree with the helper, record for record.
            self.assertEqual(
                _audit_record(previous, "event", payload, 10_000 + index),
                record,
            )
            previous = record["hash"]

    def test_helper_matches_oracle_across_synthetic_corpus(self):
        previous = "0" * 64
        for index, payload in enumerate(synthetic_payloads(1000)):
            record, payload_bytes = _audit_record_with_payload_bytes(
                previous, "event", payload, index + 1
            )
            self.assertEqual(
                oracle_hash(previous, "event", payload, index + 1), record["hash"]
            )
            self.assertEqual(_canonical(payload), payload_bytes)
            previous = record["hash"]

    def test_helper_signs_the_same_hash(self):
        signer = AuditSigner(b"single-dump-signer-secret")
        record, _payload_bytes = _audit_record_with_payload_bytes(
            "0" * 64, "event", {"s": "héllo \ud800"}, 42, signer=signer
        )
        self.assertEqual(
            oracle_hash("0" * 64, "event", {"s": "héllo \ud800"}, 42),
            record["hash"],
        )
        self.assertEqual(signer.sign(record["hash"]), record["signature"])
        self.assertTrue(signer.verify(record["hash"], record["signature"]))

    def test_sqlite_append_stores_canonical_bytes_and_verifies(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "audit.db")
            state = SQLiteKernelState(path)
            self.addCleanup(state.close)
            previous = "0" * 64
            expected_payloads = []
            for index, payload in enumerate(
                ADVERSARIAL_PAYLOADS + synthetic_payloads(50)
            ):
                state.append("event", payload, NOW + index)
                expected_payloads.append(payload)
            rows = state.audit_verification_rows()
            self.assertEqual(len(expected_payloads), len(rows))
            for row, payload in zip(rows, expected_payloads):
                _event, payload_json, _previous, _ts, _digest = row
                self.assertEqual(_canonical(payload).decode(), payload_json)
            engine = AuditVerificationEngine(workers=0, cache_size=0)
            try:
                self.assertTrue(engine.verify_rows(rows))
            finally:
                engine.close()
            kernel = GovernanceKernel(
                POLICY, secret=KERNEL_SECRET, clock=lambda: NOW, state=state
            )
            self.assertTrue(kernel.verify_audit())


def oracle_digest_body(key):
    """The old digest_body, written out: parse + rebuild + canonical dump."""
    event, payload_json, previous_hash, timestamp_ns = key
    body = {
        "event": event,
        "payload": json.loads(payload_json),
        "previous_hash": previous_hash,
        "timestamp_ns": timestamp_ns,
    }
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def build_rows(payloads, event="event", start_ts=1):
    """Canonical rows chained from payloads, digests via the oracle."""
    rows = []
    previous = "0" * 64
    for index, payload in enumerate(payloads):
        payload_json = _canonical(payload).decode()
        key = (event, payload_json, previous, start_ts + index)
        rows.append((*key, oracle_digest_body(key)))
        previous = rows[-1][4]
    return rows


class BytesOnlyDigestTests(unittest.TestCase):
    def test_digest_matches_oracle_across_adversarial_corpus(self):
        previous = "0" * 64
        for index, payload in enumerate(ADVERSARIAL_PAYLOADS):
            key = ("event", _canonical(payload).decode(), previous, 10_000 + index)
            self.assertEqual(oracle_digest_body(key), digest_body(key))
            previous = oracle_digest_body(key)

    def test_digest_matches_oracle_across_synthetic_corpus(self):
        previous = "0" * 64
        for index, payload in enumerate(synthetic_payloads(1000)):
            key = ("event", _canonical(payload).decode(), previous, index + 1)
            self.assertEqual(oracle_digest_body(key), digest_body(key))
            previous = oracle_digest_body(key)

    def test_non_canonical_payload_json_fails_closed(self):
        # A row whose stored payload JSON is valid and hash-consistent
        # over its canonical form, but not itself canonical, must fail:
        # digest_body hashes the bytes as stored and never normalizes.
        # No in-repo writer can produce such a row (both writers store
        # _canonical bytes); this pins the contract change.
        payload = {"b": 2, "a": 1}
        canonical_digest = oracle_digest_body(
            ("event", _canonical(payload).decode(), "0" * 64, 1)
        )
        for payload_json in ('{"b": 2, "a": 1}', '{"b":2,"a":1}', '{"a": 1, "b": 2}'):
            row = ("event", payload_json, "0" * 64, 1, canonical_digest)
            engine = AuditVerificationEngine(workers=0, cache_size=0)
            try:
                self.assertFalse(engine.verify_rows([row]), payload_json)
            finally:
                engine.close()
        # Control: the canonical spelling of the same row verifies.
        engine = AuditVerificationEngine(workers=0, cache_size=0)
        try:
            self.assertTrue(
                engine.verify_rows(
                    [("event", _canonical(payload).decode(), "0" * 64, 1, canonical_digest)]
                )
            )
        finally:
            engine.close()

    def test_tampered_payload_still_fails(self):
        rows = build_rows([{"index": 0}, {"index": 1}])
        tampered = (rows[1][0], _canonical({"index": 999}).decode(), *rows[1][2:])
        engine = AuditVerificationEngine(workers=0, cache_size=0)
        try:
            self.assertTrue(engine.verify_rows(rows))
            self.assertFalse(engine.verify_rows([rows[0], tampered]))
        finally:
            engine.close()

    def test_pool_path_uses_bytes_only_digest(self):
        # The isolated workers run _audit_calculation.digest_body too:
        # prove the bytes-only digest verifies through worker IPC.
        rows = build_rows(synthetic_payloads(300))
        engine = AuditVerificationEngine(
            workers=2, cache_size=0, parallel_threshold=1, batch_size=256
        )
        try:
            engine.verify_rows(rows)  # prime: first uncached pass is local
            self.assertTrue(engine.verify_rows(rows))
        finally:
            engine.close()


class DigestCacheBypassTests(unittest.TestCase):
    def test_oversized_chain_skips_cache(self):
        # Chain (100 rows) exceeds the cache (16 entries): no row may
        # be cached, so a repeat verify recomputes instead of thrashing.
        rows = build_rows(synthetic_payloads(100))
        engine = AuditVerificationEngine(workers=0, cache_size=16)
        try:
            self.assertTrue(engine.verify_rows(rows))
            self.assertEqual(0, len(engine.cache))
            self.assertTrue(engine.verify_rows(rows))
            self.assertEqual(0, len(engine.cache))
        finally:
            engine.close()

    def test_small_chain_still_uses_cache(self):
        rows = build_rows(synthetic_payloads(10))
        engine = AuditVerificationEngine(workers=0, cache_size=16)
        try:
            self.assertTrue(engine.verify_rows(rows))
            self.assertEqual(10, len(engine.cache))
            self.assertTrue(engine.verify_rows(rows))
        finally:
            engine.close()


HEX_DIGITS = "0123456789abcdef"


def _old_hex_ok(value):
    """The pre-layer-3 check, written out: per-character loop."""
    return (
        type(value) is str
        and len(value) == 64
        and all(c in HEX_DIGITS for c in value)
    )


def _new_hex_ok(value):
    """The layer-3 check, written out: C-level strip."""
    return (
        type(value) is str
        and len(value) == 64
        and value.strip(HEX_DIGITS) == ""
    )


class HexCheckFuzzTests(unittest.TestCase):
    """Fuzz-equivalence proof for the C-level hex check (layer 3).

    `audit_row_has_valid_types` short-circuits on length, so only
    64-character strings ever reach the strip call; the proof therefore
    targets 64-character strings, with every codepoint tried in the
    leading, interior, and trailing positions, plus single-position
    corruptions and deterministic random strings. Any divergence stops
    the layer — a "close enough" hex check must never ship.
    """

    def test_every_codepoint_in_leading_interior_trailing_position(self):
        codepoints = list(range(0x10000))
        codepoints += list(range(0x10000, 0x110000, 257))
        for cp in codepoints:
            ch = chr(cp)
            for value in (
                ch + "a" * 63,
                "0" * 31 + ch + "a" * 32,
                "a" * 63 + ch,
            ):
                self.assertEqual(
                    _old_hex_ok(value),
                    _new_hex_ok(value),
                    "divergence for U+%04X in %r" % (cp, value),
                )

    def test_single_position_corruptions(self):
        base = "0123456789abcdef" * 4
        self.assertTrue(_old_hex_ok(base))
        self.assertTrue(_new_hex_ok(base))
        corrupt = ("G", "g", "F", " ", "\t", "\n", "\x00", "é", "🎉", "\ud800", "z", "-", "/")
        for position in range(64):
            for ch in corrupt:
                value = base[:position] + ch + base[position + 1:]
                self.assertEqual(
                    _old_hex_ok(value),
                    _new_hex_ok(value),
                    "divergence at position %d with %r" % (position, ch),
                )
                self.assertFalse(_new_hex_ok(value))

    def test_random_64_char_strings(self):
        rng = random.Random(20261210)
        alphabet = (
            "0123456789abcdef"
            "ABCDEF"
            "ghijklmnopqrstuvwxyz"
            " \t\n\x00-_/.:"
            "é🎉\ud800"
        )
        for trial in range(100_000):
            value = "".join(rng.choice(alphabet) for _ in range(64))
            self.assertEqual(
                _old_hex_ok(value),
                _new_hex_ok(value),
                "divergence on random trial %d: %r" % (trial, value),
            )

    def test_random_lengths(self):
        rng = random.Random(20261211)
        alphabet = "0123456789abcdefABZ \n\x00é"
        for _trial in range(5_000):
            length = rng.randrange(0, 71)
            value = "".join(rng.choice(alphabet) for _ in range(length))
            self.assertEqual(_old_hex_ok(value), _new_hex_ok(value), repr(value))

    def test_row_level_wiring(self):
        valid = (
            "event",
            _canonical({"index": 0}).decode(),
            "0" * 64,
            1,
            "a" * 64,
        )
        self.assertTrue(audit_row_has_valid_types(valid))
        # Corrupt the previous hash: invalid at every position kind.
        for position, ch in ((0, "G"), (32, " "), (63, "é")):
            bad = list(valid)
            bad[2] = "0" * position + ch + "0" * (63 - position)
            self.assertFalse(audit_row_has_valid_types(tuple(bad)))
        # Corrupt the stored digest instead: same verdict.
        bad = list(valid)
        bad[4] = "A" * 64
        self.assertFalse(audit_row_has_valid_types(tuple(bad)))
        bad = list(valid)
        bad[4] = "a" * 63
        self.assertFalse(audit_row_has_valid_types(tuple(bad)))
        # Non-string and non-int fields still fail before the hex check.
        bad = list(valid)
        bad[2] = 0
        self.assertFalse(audit_row_has_valid_types(tuple(bad)))
        bad = list(valid)
        bad[3] = True
        self.assertFalse(audit_row_has_valid_types(tuple(bad)))


if __name__ == "__main__":
    unittest.main()
