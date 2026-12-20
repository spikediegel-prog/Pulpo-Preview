"""Canonical #351: in-memory audit reads return detached copies.

The SQLite backend rebuilds fresh records from rows on every read;
the in-memory backend returned the live list/dicts, so any holder
could delete records, append forged ones, or rewrite a payload in
the stored trail through the read path alone.
"""

import unittest

from pulpo.kernel import GovernanceKernel, Intent, Policy
from pulpo.state import InMemoryKernelState


class DetachedAuditReadTests(unittest.TestCase):
    def setUp(self):
        self.state = InMemoryKernelState()
        self.state.append("decision", {"reason": "ok", "nested": {"n": [1]}}, 1)
        self.state.append("permit_consumed", {"permit": "p1"}, 2)

    def test_audit_list_mutation_does_not_reach_store(self):
        records = self.state.audit
        records[0]["payload"]["nested"]["n"].append(99)
        records[0]["hash"] = "f" * 64
        records.append({"event": "forged", "payload": {}})
        del records[1]
        stored = self.state.audit
        self.assertEqual(2, len(stored))
        self.assertEqual([1], stored[0]["payload"]["nested"]["n"])
        self.assertNotEqual("f" * 64, stored[0]["hash"])

    def test_audit_tip_is_detached(self):
        tip = self.state.audit_tip()
        tip["hash"] = "f" * 64
        tip["payload"]["permit"] = "forged"
        self.assertNotEqual("f" * 64, self.state.audit_tip()["hash"])
        self.assertEqual("p1", self.state.audit_tip()["payload"]["permit"])

    def test_event_payloads_are_detached(self):
        payloads = self.state.audit_event_payloads("decision")
        payloads[0]["nested"]["n"].append(7)
        fresh = self.state.audit_event_payloads("decision")
        self.assertEqual([1], fresh[0]["nested"]["n"])

    def test_find_payloads_are_detached(self):
        found = self.state.find_audit_payload({"decision"}, "reason", "ok")
        found[1]["nested"]["n"].append(7)
        latest = self.state.find_latest_audit_payload(
            {"decision"}, {"reason": "ok"})
        latest[1]["nested"]["n"].append(8)
        every = self.state.find_audit_payloads({"decision"}, {"reason": "ok"})
        every[0][1]["nested"]["n"].append(9)
        stored = self.state.audit
        self.assertEqual([1], stored[0]["payload"]["nested"]["n"])

    def test_append_unique_match_is_detached(self):
        match = self.state.append_unique(
            "decision", "reason", "ok",
            {"reason": "ok", "nested": {"n": [1]}}, 3)
        self.assertIsNotNone(match)
        match["nested"]["n"].append(99)
        self.assertEqual([1], self.state.audit[0]["payload"]["nested"]["n"])
        self.assertEqual(2, self.state.audit_count())

    def test_kernel_audit_tamper_via_read_no_longer_reaches_chain(self):
        kernel = GovernanceKernel(Policy(frozenset({"read"}), 1))
        kernel.evaluate(Intent("agent", "read", "repo"))
        kernel.audit[0]["payload"]["reason"] = "changed"
        self.assertTrue(kernel.verify_audit())


if __name__ == "__main__":
    unittest.main()
