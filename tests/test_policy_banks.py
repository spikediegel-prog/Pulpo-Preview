"""Adversarial tests: bank-switching policy epochs library."""
import ast
import threading
import unittest
from pathlib import Path

from pulpo.policy_banks import (
    OK, REFUSED, UNKNOWN, BankRegistry, PackEntry, PolicyBank,
)

NOW = 1_000_000_000


def bank(version=1, prev=None, **kw):
    return PolicyBank(
        bank_id=kw.pop("bank_id", f"bank-v{version}"),
        policy_version=version, previous_policy_hash=prev,
        policy_hash=kw.pop("policy_hash", f"pol{version}"),
        envelope_hash=f"env{version}", prepared_at_ns=NOW, **kw)


def registry(**kw):
    return BankRegistry(bank(1), **kw)


def stage(reg, version=2, **kw):
    live = reg.live_bank()
    b = bank(version, prev=live.policy_hash, **kw)
    return b, reg.prepare(b, now_ns=NOW)


class TestPolicyBanks(unittest.TestCase):
    def test_flip_happy_epoch_generation_previous(self):
        reg = registry()
        b, r = stage(reg)
        self.assertEqual(r.status, OK)
        f = reg.flip(flip_id="f1", expected_live_hash=reg.live_bank().bank_hash,
                     expected_epoch=1, now_ns=NOW)
        self.assertEqual(f.status, OK)
        self.assertEqual((f.epoch, f.generation), (2, 1))
        self.assertEqual(reg.live_bank().bank_hash, b.bank_hash)
        self.assertEqual(reg.reading()["slots"]["PREVIOUS"],
                         bank(1).bank_hash)

    def test_cas_race_one_winner(self):
        reg = registry()
        stage(reg)
        live_hash = reg.live_bank().bank_hash
        results = []
        def go(i):
            results.append(reg.flip(flip_id=f"f{i}",
                                    expected_live_hash=live_hash,
                                    expected_epoch=1, now_ns=NOW).status)
        threads = [threading.Thread(target=go, args=(i,)) for i in range(8)]
        [t.start() for t in threads]; [t.join() for t in threads]
        self.assertEqual(results.count(OK), 1)

    def test_permit_dies_at_flip_no_grandfathering(self):
        reg = registry()
        old_hash, old_epoch = reg.live_bank().bank_hash, 1
        self.assertTrue(reg.permit_valid(old_hash, old_epoch))
        stage(reg)
        reg.flip(flip_id="f1", expected_live_hash=old_hash,
                 expected_epoch=1, now_ns=NOW)
        self.assertFalse(reg.permit_valid(old_hash, old_epoch))
        self.assertEqual(reg.decision_recheck(old_hash, old_epoch, 0), REFUSED)

    def test_staging_unreadable_as_live_no_slot_api(self):
        reg = registry()
        stage(reg)
        self.assertEqual(reg.live_bank().policy_version, 1)
        src = Path("pulpo/policy_banks.py").read_text()
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name in (
                    "live_bank", "live_identity", "decision_recheck",
                    "permit_valid"):
                args = [a.arg for a in node.args.args]
                self.assertNotIn("slot", args)

    def test_pack_widening_quarantined(self):
        reg = registry()
        _, r = stage(reg, packs=(PackEntry("eu", "1", "h", widens=True),))
        self.assertEqual(r.status, REFUSED)
        self.assertIsNotNone(reg.reading()["slots"]["QUARANTINE"])
        self.assertEqual(reg.live_bank().policy_version, 1)

    def test_required_jurisdiction_missing_refused(self):
        reg = registry()
        _, r = stage(reg, required_pack_ids=("eu",))
        self.assertEqual(r.status, REFUSED)
        self.assertIn("required-jurisdiction", r.reason)

    def test_chain_mismatch_refused(self):
        reg = registry()
        r = reg.prepare(bank(2, prev="wrong"), now_ns=NOW)
        self.assertEqual(r.status, REFUSED)

    def test_rollback_raw_old_version_refused_reissue_ok(self):
        clock = [1000.0]
        reg = registry(clock=lambda: clock[0])
        stage(reg)
        reg.flip(flip_id="f1", expected_live_hash=bank(1).bank_hash,
                 expected_epoch=1, now_ns=NOW)
        # Raw re-map of v1 refused (version does not advance).
        r = reg.prepare(bank(1), now_ns=NOW)
        self.assertEqual(r.status, REFUSED)
        # Re-issued envelope: version advances, old rules, chain forward.
        clock[0] += 1  # rollback exempt from rate bound anyway
        b, r = stage(reg, version=3, bank_id="rollback-of-v1")
        self.assertEqual(r.status, OK)
        f = reg.flip(flip_id="rb1",
                     expected_live_hash=reg.live_bank().bank_hash,
                     expected_epoch=2, kind="rollback", now_ns=NOW)
        self.assertEqual(f.status, OK)
        self.assertEqual(f.epoch, 3)

    def test_veto_refused(self):
        reg = registry()
        _, r = stage(reg, vetoed=True, signer_era="v2")
        self.assertEqual(r.status, REFUSED)
        self.assertIn("veto", r.reason)

    def test_expired_pack_at_flip_reverify_refused(self):
        reg = registry()
        pack = PackEntry("eu", "1", "h", expires_ns=NOW + 10)
        stage(reg, packs=(pack,))
        f = reg.flip(flip_id="f1", expected_live_hash=bank(1).bank_hash,
                     expected_epoch=1, now_ns=NOW + 20)
        self.assertEqual(f.status, REFUSED)
        self.assertEqual(reg.live_bank().policy_version, 1)

    def test_barrier_failure_aborts_live_untouched(self):
        def bad_barrier(fn):
            raise RuntimeError("queue stuck")
        reg = registry(barrier=bad_barrier)
        stage(reg)
        f = reg.flip(flip_id="f1", expected_live_hash=bank(1).bank_hash,
                     expected_epoch=1, now_ns=NOW)
        self.assertEqual(f.status, REFUSED)
        self.assertEqual(reg.live_bank().policy_version, 1)

    def test_incomplete_shootdown_unknown_then_reconcile(self):
        state = {"complete": False}
        reg = registry(shootdown=lambda: state["complete"])
        stage(reg)
        f = reg.flip(flip_id="f1", expected_live_hash=bank(1).bank_hash,
                     expected_epoch=1, now_ns=NOW)
        self.assertEqual(f.status, UNKNOWN)
        self.assertEqual(reg.decision_recheck(
            reg.live_bank().bank_hash, 2, 1), UNKNOWN)
        state["complete"] = True
        self.assertEqual(reg.reconcile(), OK)

    def test_generation_bump_lost_unknown(self):
        reg = registry(bump=lambda: None)
        stage(reg)
        f = reg.flip(flip_id="f1", expected_live_hash=bank(1).bank_hash,
                     expected_epoch=1, now_ns=NOW)
        self.assertEqual(f.status, UNKNOWN)
        self.assertEqual(reg.reading()["status"], UNKNOWN)

    def test_duplicate_flip_id_refused(self):
        clock = [1000.0]
        reg = registry(clock=lambda: clock[0])
        stage(reg)
        reg.flip(flip_id="f1", expected_live_hash=bank(1).bank_hash,
                 expected_epoch=1, now_ns=NOW)
        clock[0] += 61
        stage(reg, version=3)
        f = reg.flip(flip_id="f1",
                     expected_live_hash=reg.live_bank().bank_hash,
                     expected_epoch=2, now_ns=NOW)
        self.assertEqual(f.status, REFUSED)

    def test_flip_rate_bound_counted(self):
        clock = [1000.0]
        reg = registry(clock=lambda: clock[0])
        stage(reg)
        reg.flip(flip_id="f1", expected_live_hash=bank(1).bank_hash,
                 expected_epoch=1, now_ns=NOW)
        stage(reg, version=3)
        f = reg.flip(flip_id="f2",
                     expected_live_hash=reg.live_bank().bank_hash,
                     expected_epoch=2, now_ns=NOW)
        self.assertEqual(f.status, REFUSED)
        self.assertEqual(reg.reading()["flip_rate_refusals"], 1)

    def test_staging_ttl_expires(self):
        clock = [1000.0]
        reg = registry(clock=lambda: clock[0])
        stage(reg)
        clock[0] += 3601
        f = reg.flip(flip_id="f1", expected_live_hash=bank(1).bank_hash,
                     expected_epoch=1, now_ns=NOW)
        self.assertEqual(f.status, REFUSED)
        self.assertIn("TTL", f.reason)

    def test_caps_refuse_never_truncate(self):
        reg = registry()
        packs = tuple(PackEntry(f"p{i}", "1", "h") for i in range(17))
        _, r = stage(reg, packs=packs)
        self.assertEqual(r.status, REFUSED)

    def test_shadow_price_authority_none_capped(self):
        reg = registry()
        stage(reg)
        report = reg.shadow_price(list(range(5000)),
                                  lambda b, i: "would_deny")
        self.assertEqual(report["authority_effect"], "none")
        self.assertEqual(report["sample_size"], 1000)
        self.assertTrue(report["sample_capped"])
        self.assertEqual(reg.live_bank().policy_version, 1)

    def test_reading_gap_flagged(self):
        reg = registry()
        reading = reg.reading()
        self.assertIn("Austin", reading["gap_note"])
        self.assertEqual(reading["caps"]["staging_ttl_s"], 3600.0)

    def test_no_authority_imports(self):
        src = Path("pulpo/policy_banks.py").read_text()
        tree = ast.parse(src)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
            if isinstance(node, ast.Import):
                imported.update(a.name for a in node.names)
        for banned in ("pulpo.kernel", "pulpo.state", "pulpo.service",
                       "kernel", "state", "service"):
            self.assertNotIn(banned, imported)


if __name__ == "__main__":
    unittest.main()
