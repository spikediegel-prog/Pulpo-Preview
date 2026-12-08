import unittest
from unittest.mock import patch

from pulpo.kernel import GovernanceKernel, Intent, Policy, policy_hash_for
from pulpo.state import InMemoryKernelState

POLICY = Policy(frozenset({"read", "write"}), 100)
INTENT = Intent("agent", "read", "resource://x", 10)


class HashCachingTests(unittest.TestCase):
    def setUp(self):
        GovernanceKernel.intent_hash.cache_clear()
        self.kernel = GovernanceKernel(POLICY, state=InMemoryKernelState())

    def test_policy_hash_computed_once_for_repeated_reads(self):
        with patch("pulpo.kernel.policy_hash_for", wraps=policy_hash_for) as counted:
            first = self.kernel.policy_hash
            for _ in range(9):
                self.assertEqual(first, self.kernel.policy_hash)
            self.assertEqual(1, counted.call_count)

    def test_policy_hash_recomputes_after_policy_replacement(self):
        first = self.kernel.policy_hash
        self.kernel.policy = Policy(frozenset(), 0)
        second = self.kernel.policy_hash
        self.assertNotEqual(first, second)
        self.assertEqual(policy_hash_for(Policy(frozenset(), 0)), second)
        # And the new value is cached too.
        with patch("pulpo.kernel.policy_hash_for", wraps=policy_hash_for) as counted:
            self.assertEqual(second, self.kernel.policy_hash)
            self.assertEqual(0, counted.call_count)

    def test_intent_hash_equal_intents_share_one_computation(self):
        twin = Intent("agent", "read", "resource://x", 10)
        self.assertIsNot(INTENT, twin)
        self.assertEqual(INTENT, twin)
        before = GovernanceKernel.intent_hash.cache_info()
        self.assertEqual(
            GovernanceKernel.intent_hash(INTENT), GovernanceKernel.intent_hash(twin)
        )
        after = GovernanceKernel.intent_hash.cache_info()
        self.assertEqual(1, after.misses - before.misses)
        self.assertEqual(1, after.hits - before.hits)

    def test_lock_target_hashes_the_same_intent_once(self):
        before = GovernanceKernel.intent_hash.cache_info()
        self.kernel.lock_target("t1", INTENT)
        mid = GovernanceKernel.intent_hash.cache_info()
        self.assertEqual(1, mid.misses - before.misses)
        self.assertEqual(0, mid.hits - before.hits)
        # Re-locking the same target hashes the same intent three
        # times in the old code (existing intent, new intent, append);
        # the cache collapses all three to hits.
        self.kernel.lock_target("t1", INTENT)
        after = GovernanceKernel.intent_hash.cache_info()
        self.assertEqual(0, after.misses - mid.misses)
        self.assertEqual(3, after.hits - mid.hits)

    def test_evaluate_then_consume_hashes_the_intent_once(self):
        before = GovernanceKernel.intent_hash.cache_info()
        decision = self.kernel.evaluate(INTENT)
        self.assertEqual("allow", decision.outcome)
        self.assertTrue(self.kernel.consume(decision.permit, INTENT))
        after = GovernanceKernel.intent_hash.cache_info()
        self.assertEqual(1, after.misses - before.misses)
        self.assertEqual(1, after.hits - before.hits)


if __name__ == "__main__":
    unittest.main()
