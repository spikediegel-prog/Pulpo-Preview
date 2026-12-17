import tempfile, threading, unittest
from pulpo.revocation_wiring import (
    CanonicalRevocationAuthority, CURRENT, REFUSED, UNKNOWN)

class RevocationWiringTests(unittest.TestCase):
    def test_bump_shoots_all_consumers_in_order(self):
        a = CanonicalRevocationAuthority()
        seen = []
        for n in ("pins", "workspace", "signer", "bank"):
            a.register_consumer(n, lambda g, n=n: seen.append((n, g)) or True)
        self.assertEqual(a.bump(), 1)
        self.assertEqual([n for n, _ in seen],
                         ["bank", "pins", "signer", "workspace"])
        self.assertTrue(all(g == 1 for _, g in seen))
        self.assertTrue(a.verify_evidence())

    def test_stale_refused_future_unknown(self):
        a = CanonicalRevocationAuthority(); a.bump()
        self.assertEqual(a.check(0), REFUSED)
        self.assertEqual(a.check(1), CURRENT)
        self.assertEqual(a.check(2), UNKNOWN)
        self.assertEqual(a.check(None), UNKNOWN)

    def test_shootdown_failure_unknown_until_reconcile(self):
        a = CanonicalRevocationAuthority()
        state = {"ok": False}
        a.register_consumer("pins", lambda g: state["ok"])
        self.assertIsNone(a.bump())
        self.assertIsNone(a.current())  # refuses evaluations
        self.assertFalse(a.reconcile())
        state["ok"] = True
        self.assertTrue(a.reconcile())
        self.assertEqual(a.current(), 1)

    def test_barrier_failure_no_bump(self):
        a = CanonicalRevocationAuthority(barrier=lambda: False)
        self.assertIsNone(a.bump())
        self.assertIsNone(a.current())

    def test_durable_sqlite_survives_reopen_monotonic(self):
        with tempfile.TemporaryDirectory() as d:
            p = f"{d}/rev.db"
            a = CanonicalRevocationAuthority(p); self.assertEqual(a.bump(), 1)
            b = CanonicalRevocationAuthority(p)
            self.assertEqual(b.current(), 1)
            self.assertEqual(b.bump(), 2)

    def test_workspace_source_no_gap(self):
        a = CanonicalRevocationAuthority(); a.bump()
        snap = a.workspace_source("h", 3)()
        self.assertEqual(snap.revocation_generation, 1)
        self.assertFalse(snap.generation_gap)

    def test_signer_and_bank_providers(self):
        a = CanonicalRevocationAuthority()
        self.assertEqual(a.bank_bump_callable()(), 1)
        self.assertEqual(a.signer_current_generation(), 1)

    def test_concurrent_bumps_unique_monotonic(self):
        a = CanonicalRevocationAuthority()
        out = []
        ts = [threading.Thread(target=lambda: out.append(a.bump()))
              for _ in range(16)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(sorted(out), list(range(1, 17)))

    def test_evidence_tamper_detected(self):
        a = CanonicalRevocationAuthority(); a.bump()
        a._evidence[0].detail = "forged"
        # hash recomputes from fields; prev linkage of next breaks
        a.bump()
        self.assertFalse(a.verify_evidence())

if __name__ == "__main__":
    unittest.main()
