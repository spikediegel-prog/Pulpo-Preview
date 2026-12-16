"""Adversarial tests for pinned hot set + revocation counter.

Written against the design's adversarial model: revoke race, missed
lane, poison attempt, generation rollback, slot creep, incomplete
shootdown, grandfathering. A pin that can grant fails this suite
regardless of speed.
"""

import ast
import hashlib
import json
import os
import tempfile
import unittest

from pulpo.pinned_hot_set import (
    BANNED_SLOTS,
    HIT,
    MAX_CANONICAL_BYTES,
    PINNABLE_SLOTS,
    REFUSED,
    SLOT_TABLE_HASH,
    SLOTS,
    STALE,
    UNKNOWN,
    InMemoryCounterStore,
    PinnedHotSet,
    RevocationCounter,
    SqliteCounterStore,
)


def make(source="test_counter"):
    store = InMemoryCounterStore()
    counter = RevocationCounter(store, source=source)
    return store, counter, PinnedHotSet(counter)


def pin_policy(pins, lane="lane0", value="hashA"):
    return pins.pin(
        lane, "policy_hash", value, epoch=1, source_hash="src1", pinned_at_seq=10
    )


class SlotTableTests(unittest.TestCase):
    def test_slot_table_enumerated_and_hash_pinned(self):
        self.assertEqual(len(SLOTS), 16)
        expected = hashlib.sha256(
            json.dumps(list(SLOTS), separators=(",", ":")).encode()
        ).hexdigest()
        self.assertEqual(SLOT_TABLE_HASH, expected)
        self.assertEqual(
            PINNABLE_SLOTS,
            frozenset(
                {
                    "policy_hash",
                    "revocation_generation",
                    "audit_head",
                    "pack_set_hash",
                    "policy_head_hash",
                    "group_commit_head",
                }
            ),
        )

    def test_banned_slots_refuse_admission(self):
        _, _, pins = make()
        for slot in BANNED_SLOTS:
            result = pins.pin("lane0", slot, "active", epoch=1, source_hash="s")
            self.assertEqual(result.status, REFUSED, slot)
            self.assertEqual(result.reason, "banned_slot_stale_could_grant")
        self.assertEqual(pins.reading()["slots_pinned"], 0)

    def test_unenumerated_and_reserved_slots_refuse(self):
        _, _, pins = make()
        for slot in ("directive_status_42", "reserved_6", "anything_new"):
            result = pins.pin("lane0", slot, "v", epoch=1, source_hash="s")
            self.assertEqual(result.status, REFUSED, slot)

    def test_over_cap_refuses_never_truncates(self):
        _, _, pins = make()
        big = "x" * (MAX_CANONICAL_BYTES + 1)
        result = pins.pin("lane0", "policy_hash", big, epoch=1, source_hash="s")
        self.assertEqual(result.status, REFUSED)
        self.assertEqual(pins.read("lane0", "policy_hash").status, UNKNOWN)


class CounterTests(unittest.TestCase):
    def test_monotonic_bump(self):
        _, counter, _ = make()
        self.assertEqual(counter.current(), 0)
        self.assertEqual(counter.bump(), 1)
        self.assertEqual(counter.bump(), 2)
        self.assertEqual(counter.current(), 2)

    def test_rollback_reads_unknown_never_decreases(self):
        store, counter, pins = make()
        counter.bump()
        counter.bump()
        store.tamper(0)  # restored backup
        self.assertIsNone(counter.current())
        self.assertIsNone(counter.bump())
        self.assertGreaterEqual(counter.rollback_refusals, 1)
        pin_policy(pins)
        self.assertEqual(pins.read("lane0", "policy_hash").status, UNKNOWN)

    def test_unreadable_store_unknown(self):
        store, counter, _ = make()
        store.tamper(None)
        self.assertIsNone(counter.current())
        self.assertIsNone(counter.bump())

    def test_sqlite_reference_store_persists_and_refuses_rollback(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "counter.db")
            counter = RevocationCounter(
                SqliteCounterStore(path), source="sqlite_reference"
            )
            self.assertEqual(counter.bump(), 1)
            self.assertEqual(counter.bump(), 2)
            reopened = RevocationCounter(
                SqliteCounterStore(path), source="sqlite_reference"
            )
            self.assertEqual(reopened.current(), 2)
            # Store-level monotonic guard: writing an old value refuses.
            self.assertFalse(SqliteCounterStore(path).store(1))
            self.assertEqual(reopened.current(), 2)


class PinReadTests(unittest.TestCase):
    def test_cold_unknown_slow_path(self):
        _, _, pins = make()
        result = pins.read("lane0", "policy_hash")
        self.assertEqual(result.status, UNKNOWN)
        self.assertTrue(pins.reading()["cold"])
        self.assertIsNone(pins.compare("lane0", "policy_hash", "hashA"))

    def test_hit_and_compare_only(self):
        _, _, pins = make()
        self.assertEqual(pin_policy(pins).status, HIT)
        self.assertEqual(pins.read("lane0", "policy_hash").value, "hashA")
        self.assertTrue(pins.compare("lane0", "policy_hash", "hashA"))
        self.assertFalse(pins.compare("lane0", "policy_hash", "hashB"))

    def test_reading_states_source_and_gap(self):
        _, _, pins = make()
        reading = pins.reading()
        self.assertEqual(reading["generation_source"], "test_counter")
        self.assertTrue(reading["gap_flag"])
        self.assertEqual(
            reading["gap"], "counter_library_not_canonical_state"
        )
        self.assertEqual(reading["authority_effect"], "none")


class ShootdownTests(unittest.TestCase):
    def test_shootdown_bumps_and_clears_all_lanes(self):
        _, counter, pins = make()
        pin_policy(pins, "lane0")
        pin_policy(pins, "lane1")
        result = pins.shootdown()
        self.assertEqual(result.status, HIT)
        self.assertEqual(counter.current(), 1)
        self.assertEqual(pins.read("lane0", "policy_hash").status, UNKNOWN)
        self.assertEqual(pins.read("lane1", "policy_hash").status, UNKNOWN)
        self.assertEqual(pins.reading()["shootdowns"], 1)

    def test_revoke_race_decision_recheck_fails_closed(self):
        _, _, pins = make()
        pin_policy(pins)
        read = pins.read("lane0", "policy_hash")
        self.assertEqual(read.status, HIT)
        pins.shootdown()  # revocation lands before decision point
        self.assertFalse(pins.decision_recheck(read.generation))

    def test_missed_lane_slow_paths_on_stale_generation(self):
        _, counter, pins = make()
        pin_policy(pins, "sleepy_lane")
        counter.bump()  # revoker elsewhere; lane missed the shootdown
        result = pins.read("sleepy_lane", "policy_hash")
        self.assertEqual(result.status, STALE)
        self.assertIsNone(pins.compare("sleepy_lane", "policy_hash", "hashA"))
        # Both the read and the compare stale-refused and slow-pathed.
        self.assertEqual(pins.reading()["stale_refusals"], 2)

    def test_incomplete_shootdown_unknown_refuses_evaluations(self):
        _, counter, pins = make()
        pin_policy(pins)
        result = pins.shootdown(barrier_flush=lambda: False)
        self.assertEqual(result.status, UNKNOWN)
        self.assertFalse(pins.evaluations_allowed())
        self.assertEqual(pins.read("lane0", "policy_hash").status, UNKNOWN)
        # Generation did not bump behind a failed barrier.
        self.assertEqual(counter.current(), 0)
        # Reconcile completes it.
        self.assertEqual(pins.reconcile(barrier_flush=lambda: True).status, HIT)
        self.assertTrue(pins.evaluations_allowed())
        self.assertEqual(counter.current(), 1)

    def test_barrier_exception_is_incomplete_not_success(self):
        _, _, pins = make()

        def boom():
            raise RuntimeError("flush failed")

        self.assertEqual(pins.shootdown(barrier_flush=boom).status, UNKNOWN)
        self.assertFalse(pins.evaluations_allowed())

    def test_no_grandfathering_policy_advance(self):
        _, _, pins = make()
        pin_policy(pins)
        generation = pins.read("lane0", "policy_hash").generation
        pins.shootdown(reason="policy_advance")
        self.assertFalse(pins.decision_recheck(generation))
        self.assertFalse(pins.decision_recheck(None))


class PoisonTests(unittest.TestCase):
    def test_job_view_has_no_write_verb(self):
        _, _, pins = make()
        pin_policy(pins)
        view = pins.job_view("lane0")
        for verb in ("pin", "shootdown", "reconcile", "bump"):
            self.assertFalse(hasattr(view, verb), verb)
        self.assertEqual(view.read("policy_hash").status, HIT)
        self.assertTrue(view.compare("policy_hash", "hashA"))

    def test_module_imports_no_authority_surface(self):
        path = os.path.join(
            os.path.dirname(__file__), "..", "pulpo", "pinned_hot_set.py"
        )
        with open(path) as fh:
            tree = ast.parse(fh.read())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    imported.add(node.module.split(".")[0])
        self.assertNotIn("pulpo", imported)
        self.assertTrue(
            imported
            <= {"__future__", "hashlib", "json", "sqlite3", "threading",
                "dataclasses", "typing"},
            imported,
        )


if __name__ == "__main__":
    unittest.main()
