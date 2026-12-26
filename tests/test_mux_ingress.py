import unittest

from pulpo.mux_ingress import MuxIngress, MuxPolicy


class MuxIngressTests(unittest.TestCase):
    def test_authority_first_under_flood(self):
        mux = MuxIngress()
        for i in range(1000):
            mux.submit("noisy", "observation", f"obs-{i}")
        mux.submit("agent-1", "authority", "auth-1")
        self.assertEqual(mux.next(), ("authority", "agent-1", "auth-1"))
        self.assertGreater(mux.shed_observation, 0)

    def test_tolerance_cap_derivation(self):
        self.assertEqual(MuxPolicy(tolerance_s=0.0025).authority_cap, 2)
        self.assertEqual(MuxPolicy(tolerance_s=0.005).authority_cap, 4)
        self.assertEqual(MuxPolicy(tolerance_s=0.010).authority_cap, 9)

    def test_parked_authority_never_shed(self):
        mux = MuxIngress(MuxPolicy(tolerance_s=0.0025))
        for i in range(10):
            self.assertTrue(mux.submit("a", "authority", f"auth-{i}"))
        self.assertEqual(mux.reading()["parked"], 8)
        seen = []
        while True:
            nxt = mux.next()
            if nxt is None:
                break
            seen.append(nxt[2])
            mux.complete(nxt[0])
        self.assertEqual(seen, [f"auth-{i}" for i in range(10)])

    def test_evidence_round_robin_fairness(self):
        mux = MuxIngress()
        for i in range(10):
            mux.submit("loud", "evidence", f"loud-{i}")
        mux.submit("quiet", "evidence", "quiet-0")
        order = [mux.next()[2] for _ in range(3)]
        self.assertIn("quiet-0", order[:2])

    def test_unknown_class_refused(self):
        mux = MuxIngress()
        with self.assertRaises(ValueError):
            mux.submit("a", "bogus", "x")

    def test_policy_hash_stable_and_bound(self):
        self.assertEqual(MuxPolicy().policy_hash,
                         MuxPolicy().policy_hash)
        self.assertNotEqual(
            MuxPolicy().policy_hash,
            MuxPolicy(tolerance_s=0.005).policy_hash)
