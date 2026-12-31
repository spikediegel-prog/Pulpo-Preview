"""Ideal Agent 0.4 package tests (Preview integration, 2026-12-30)."""
import unittest

from pulpo.ideal_agent import (PagedEvidence, SchemaRegistry, VECTORS,
                               make_general_agent, make_ideal_agent,
                               verify_audit, verify_fast)


class IdealAgentPackageTests(unittest.TestCase):
    def test_approve_enroll_absent_from_agent_surface(self):
        agent, _operator = make_ideal_agent()
        for forbidden in ("approve", "enroll", "revoke", "change_policy",
                          "sign", "read_credentials", "widen_scope"):
            self.assertFalse(hasattr(agent, forbidden), forbidden)

    def test_6502_vectors_fixed_execute_present_approve_absent(self):
        self.assertIn("execute_with_permit", VECTORS)
        self.assertNotIn("approve", VECTORS)
        self.assertNotIn("enroll", VECTORS)

    def test_two_tier_verify_fast_and_audit(self):
        store = PagedEvidence(page_size=64)
        for i in range(200):
            store.append({"n": i, "kind": "observation"})
        store.seal_page()
        self.assertEqual(store.verify_fast()["verdict"], "PASS")
        self.assertEqual(store.verify_audit()["verdict"], "PASS")
        store.pages[0]["records"][0]["n"] = 999999
        self.assertEqual(verify_fast(store.pages)["verdict"], "PASS")
        self.assertEqual(verify_audit(store.pages)["verdict"], "FAIL")

    def test_legacy_page_fast_unknown_never_pass(self):
        store = PagedEvidence(page_size=16)
        for i in range(20):
            store.append({"n": i})
        store.seal_page()
        del store.pages[0]["sealed_bytes"]
        self.assertEqual(store.verify_fast()["verdict"], "UNKNOWN")
        self.assertEqual(store.verify_audit()["verdict"], "PASS")

    def test_binary_canonical_enrolled_schema_only(self):
        reg = SchemaRegistry()
        enrolled = reg.enroll("observation",
                              [("n", "u64"), ("kind", "str")])
        self.assertEqual(enrolled["verdict"], "PASS")
        h = enrolled["schema_hash"]
        a = reg.record_hash(h, {"n": 7, "kind": "observation"})
        b = reg.record_hash(h, {"kind": "observation", "n": 7})
        self.assertEqual(a["hash"], b["hash"])
        self.assertEqual(
            reg.record_hash("0" * 64, {"n": 1, "kind": "x"})["verdict"],
            "UNKNOWN")
        self.assertEqual(
            reg.encode(h, {"n": True, "kind": "x"})["verdict"], "UNKNOWN")
        bad = reg.record_hashes(h, [{"n": 1, "kind": "x"},
                                    {"n": "bad", "kind": "x"}])
        self.assertEqual(bad["verdict"], "UNKNOWN")
        self.assertNotIn("hashes", bad)

    def test_general_agent_factory(self):
        agent = make_general_agent()
        self.assertIsNotNone(agent)


if __name__ == "__main__":
    unittest.main()
