"""Drop, do not route back (Mike/Austin, 2026-12-21).

Policy change while an act waits approval kills it. No migration,
no grandfathering, no rescue, no route-back. UNKNOWN internally,
silence externally; the chain records the drop. Fresh proposal,
fresh exact act, fresh approval, fresh permit -- or nothing.
"""
import hashlib
import importlib.util
import json
import os
import tempfile
import time
import unittest
from pathlib import Path

from pulpo.grom_bank_canonical import (
    CanonicalGromBankGate, DropRecord, GromBankRefusal,
    deserialize_record, refusal_surface)
from pulpo.revocation_wiring import CanonicalRevocationAuthority

NOW = time.time_ns()
ACT = hashlib.sha256(b"exact-act").hexdigest()
BANK = hashlib.sha256(b"bank-v1").hexdigest()
BANK2 = hashlib.sha256(b"bank-v2").hexdigest()


def load_agent(tmp):
    os.environ["PULPO_CC_HOME"] = tmp
    spec = importlib.util.spec_from_file_location(
        "cc_agent_drop",
        Path(__file__).resolve().parent.parent
        / "installer/html-control-center/agent.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class DropRecordTests(unittest.TestCase):
    def setUp(self):
        self.auth = CanonicalRevocationAuthority()
        self.gate = CanonicalGromBankGate(self.auth)

    def test_drop_record_chained_roundtrip(self):
        rec = self.gate.record_drop(
            act_hash=ACT, bank_hash=BANK,
            refusal_class="policy_changed", now_ns=NOW)
        self.assertIsInstance(rec, DropRecord)
        self.assertEqual(rec.generation, self.auth.current())
        self.assertTrue(self.gate.verify_chain())
        back = deserialize_record(rec.serialize())
        self.assertEqual(back, rec)
        self.assertEqual(self.gate.reading()["drops"], 1)

    def test_drop_rejects_free_text_class_and_bad_hashes(self):
        with self.assertRaises(GromBankRefusal):
            self.gate.record_drop(act_hash=ACT, bank_hash=BANK,
                                  refusal_class="because reasons")
        with self.assertRaises(GromBankRefusal):
            self.gate.record_drop(act_hash="nope", bank_hash=BANK,
                                  refusal_class="unknown")
        self.assertEqual(self.gate.reading()["drops"], 0)

    def test_chain_verifies_with_drop_inside_and_tamper_fails(self):
        self.gate.record_drop(act_hash=ACT, bank_hash=BANK,
                              refusal_class="no_accountable_home",
                              now_ns=NOW)
        self.gate.record_drop(act_hash=ACT, bank_hash=BANK2,
                              refusal_class="stale_generation",
                              now_ns=NOW + 1)
        self.assertTrue(self.gate.verify_chain())
        raw = bytearray(self.gate.records[0].serialize())
        env = json.loads(raw)
        env["refusal_class"] = "revoked"  # rewrite history
        with self.assertRaises(GromBankRefusal):
            deserialize_record(json.dumps(
                env, sort_keys=True, separators=(",", ":")).encode())

    def test_proposer_surface_silence_indistinguishable(self):
        a = refusal_surface("unknown_manifest", channel="proposer")
        b = refusal_surface("revoked_subject", channel="proposer")
        c = refusal_surface("unknown_manifest", channel="whatever")
        self.assertEqual(a, {})
        self.assertEqual(a, b)
        self.assertEqual(a, c)
        op = refusal_surface("unknown_manifest",
                             channel="enrolled_operator")
        self.assertEqual(op["reason"], "unknown_manifest")


class PendingProposalDropTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.agent = load_agent(self.tmp)

    def test_flip_kills_waiting_proposal(self):
        entry = self.agent.record_proposals(
            {"network_mode": "static"}, bank_hash=BANK, generation=3)
        self.assertEqual(len(self.agent.pending_proposals(
            bank_hash=BANK, generation=3)), 1)
        # Bank flip + generation move: waiting proposal is dead.
        self.assertEqual(self.agent.pending_proposals(
            bank_hash=BANK2, generation=4), [])
        dropped = self.agent.drop_stale_proposals(
            bank_hash=BANK2, generation=4)
        self.assertEqual(len(dropped), 1)
        self.assertEqual(dropped[0]["status"], "dropped")
        self.assertEqual(dropped[0]["drop"]["act_hash"],
                         entry["act_hash"])
        self.assertEqual(dropped[0]["drop"]["bank_hash"], BANK)
        self.assertEqual(dropped[0]["drop"]["generation"], 3)
        self.assertEqual(dropped[0]["drop"]["refusal_class"],
                         "policy_changed")
        # Old approval cannot be spent after the flip: even
        # presenting the old identity again reads not-pending.
        self.assertEqual(self.agent.pending_proposals(
            bank_hash=BANK, generation=3), [])

    def test_unbound_proposal_drops_when_identity_known(self):
        self.agent.record_proposals({"login_autostart": True})
        self.assertEqual(len(self.agent.pending_proposals()), 1)
        self.assertEqual(self.agent.pending_proposals(
            bank_hash=BANK), [])
        self.assertEqual(len(self.agent.drop_stale_proposals(
            bank_hash=BANK)), 1)

    def test_matching_identity_stays_pending(self):
        self.agent.record_proposals(
            {"storage_kind": "local"}, bank_hash=BANK, generation=1)
        self.assertEqual(self.agent.drop_stale_proposals(
            bank_hash=BANK, generation=1), [])
        self.assertEqual(len(self.agent.pending_proposals(
            bank_hash=BANK, generation=1)), 1)


if __name__ == "__main__":
    unittest.main()
