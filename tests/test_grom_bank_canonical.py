"""Adversarial tests: GROM/bank canonical records (Austin seq #3)."""
import ast
import hashlib
import json
import time
import unittest
from pathlib import Path

from pulpo.grom_bank_canonical import (
    CanonicalGromBankGate, GromBankRefusal, deserialize_record,
    signed_bounds_hash)
from pulpo.policy_banks import PolicyBank
from pulpo.revocation_wiring import (
    CURRENT, REFUSED, UNKNOWN, CanonicalRevocationAuthority)

NOW = time.time_ns()
CART = hashlib.sha256(b"cartridge").hexdigest()
SIG = hashlib.sha256(b"signature").hexdigest()


def bank(version=2, prev="pol1"):
    return PolicyBank(bank_id=f"bank-v{version}", policy_version=version,
                      previous_policy_hash=prev, policy_hash=f"pol{version}",
                      envelope_hash=f"env{version}", prepared_at_ns=NOW)


class T(unittest.TestCase):
    def setUp(self):
        self.auth = CanonicalRevocationAuthority()
        self.gate = CanonicalGromBankGate(self.auth)
        self.bank = bank()

    def attest(self, subject=None, **kw):
        d = dict(signer_id="customer-it", subject_hash=subject or CART,
                 signature_hash=SIG, issued_ns=NOW - 1000,
                 expires_ns=NOW + 10 ** 12)
        d.update(kw)
        return self.gate.record_attestation(**d)

    def manifest(self, **kw):
        d = dict(source_kind="cartridge", cartridge_hash=CART)
        d.update(kw)
        return self.gate.record_manifest(self.bank, **d)

    def test_manifest_roundtrip_generation_from_authority(self):
        rec = self.manifest()
        self.assertEqual(rec.generation, self.auth.current())
        self.assertTrue(rec.verify())
        back = deserialize_record(rec.serialize())
        self.assertEqual(back.record_hash, rec.record_hash)
        self.assertEqual(back.bank_hash, self.bank.bank_hash)

    def test_tamper_extra_schema_malformed_unknown(self):
        rec = self.manifest()
        env = json.loads(rec.serialize())
        for mutate in (
                lambda e: e.update(policy_version=99),
                lambda e: e.update(extra=1),
                lambda e: e.update(schema="pulpo.grom-bank.manifest.v9"),
                lambda e: e.pop("bank_hash")):
            bad = dict(env); mutate(bad)
            raw = json.dumps(bad, sort_keys=True,
                             separators=(",", ":")).encode()
            with self.assertRaises(GromBankRefusal):
                deserialize_record(raw)
        for raw in (b"", b"{}", b"not json", b"x" * 200000):
            with self.assertRaises(GromBankRefusal):
                deserialize_record(raw)

    def test_noncanonical_bytes_unknown(self):
        rec = self.manifest()
        pretty = json.dumps(json.loads(rec.serialize()),
                            indent=2).encode()
        with self.assertRaises(GromBankRefusal):
            deserialize_record(pretty)

    def test_media_only_default_network_refused(self):
        self.assertEqual(self.gate.admit_source("cartridge"), CURRENT)
        self.assertEqual(self.gate.admit_source("local_file"), CURRENT)
        self.assertEqual(self.gate.admit_source("network"), REFUSED)
        self.assertEqual(self.gate.admit_source("https"), REFUSED)
        self.assertEqual(self.gate.admit_source("carrier_pigeon"), UNKNOWN)
        with self.assertRaises(GromBankRefusal):
            self.manifest(source_kind="network")

    def test_network_inside_signed_bounds_admitted_no_fetch(self):
        att = self.attest()
        bounds = {"allowed_hosts": ["packs.example.com"],
                  "max_bytes": 65536, "expires_ns": NOW + 10 ** 12,
                  "generation": self.auth.current()}
        bounds["bounds_hash"] = signed_bounds_hash(bounds)
        self.assertEqual(self.gate.admit_source(
            "network", signed_bounds=bounds,
            attestation_hash=att.record_hash), CURRENT)
        # Tampered bounds / stale generation / expired all fail closed.
        bad = dict(bounds, max_bytes=10)
        self.assertEqual(self.gate.admit_source(
            "network", signed_bounds=bad,
            attestation_hash=att.record_hash), UNKNOWN)
        stale = dict(bounds, generation=self.auth.current() + 5)
        stale["bounds_hash"] = signed_bounds_hash(stale)
        self.assertEqual(self.gate.admit_source(
            "network", signed_bounds=stale,
            attestation_hash=att.record_hash), UNKNOWN)
        self.auth.bump()
        self.assertEqual(self.gate.admit_source(
            "network", signed_bounds=bounds,
            attestation_hash=att.record_hash), REFUSED)

    def test_network_bounds_over_cap_refused(self):
        att = self.attest()
        bounds = {"allowed_hosts": ["packs.example.com"],
                  "max_bytes": 5 * 1024 * 1024,
                  "expires_ns": NOW + 10 ** 12,
                  "generation": self.auth.current()}
        bounds["bounds_hash"] = signed_bounds_hash(bounds)
        self.assertEqual(self.gate.admit_source(
            "network", signed_bounds=bounds,
            attestation_hash=att.record_hash), REFUSED)

    def test_attestation_custody_named_no_key_material(self):
        att = self.attest()
        self.assertEqual(att.custody, "customer_it")
        self.assertEqual(att.signer_id, "customer-it")
        body = att.serialize().decode()
        self.assertNotIn("private", body)
        with self.assertRaises(GromBankRefusal):
            self.attest(expires_ns=NOW - 1)
        with self.assertRaises(GromBankRefusal):
            self.attest(signature_hash="not-a-hash")

    def test_manifest_attestation_subject_mismatch_unknown(self):
        att = self.attest(subject=hashlib.sha256(b"other").hexdigest())
        with self.assertRaises(GromBankRefusal):
            self.manifest(attestation_hash=att.record_hash)
        att2 = self.attest(subject=self.bank.bank_hash)
        rec = self.manifest(attestation_hash=att2.record_hash)
        self.assertEqual(rec.attestation_hash, att2.record_hash)

    def test_staging_requires_manifest_and_unrevoked(self):
        with self.assertRaises(GromBankRefusal):
            self.gate.record_staging(cartridge_hash=CART,
                                     staging_bank_hash=self.bank.bank_hash)
        self.manifest()
        rec = self.gate.record_staging(
            cartridge_hash=CART, staging_bank_hash=self.bank.bank_hash)
        self.assertTrue(rec.verify())
        self.assertEqual(deserialize_record(rec.serialize()).record_hash,
                         rec.record_hash)

    def test_flip_record_generation_epoch_manifest(self):
        self.manifest()
        gen_before = self.auth.current()
        self.auth.bump(reason="policy_bank_flip")
        rec = self.gate.record_flip(
            flip_id="f1", before_bank_hash=hashlib.sha256(b"old").hexdigest(),
            after_bank_hash=self.bank.bank_hash, epoch_before=1,
            epoch_after=2, generation_before=gen_before, operator="mike")
        self.assertEqual(rec.generation, self.auth.current())
        self.assertTrue(self.gate.verify_chain())
        with self.assertRaises(GromBankRefusal):  # duplicate flip id
            self.gate.record_flip(
                flip_id="f1",
                before_bank_hash=hashlib.sha256(b"old").hexdigest(),
                after_bank_hash=self.bank.bank_hash, epoch_before=2,
                epoch_after=3, generation_before=gen_before)

    def test_flip_epoch_skip_and_no_bump_refused(self):
        self.manifest()
        old = hashlib.sha256(b"old").hexdigest()
        with self.assertRaises(GromBankRefusal):
            self.gate.record_flip(flip_id="f2", before_bank_hash=old,
                                  after_bank_hash=self.bank.bank_hash,
                                  epoch_before=1, epoch_after=3,
                                  generation_before=0)
        with self.assertRaises(GromBankRefusal):  # generation never bumped
            self.gate.record_flip(flip_id="f3", before_bank_hash=old,
                                  after_bank_hash=self.bank.bank_hash,
                                  epoch_before=1, epoch_after=2,
                                  generation_before=self.auth.current())

    def test_flip_unknown_manifest_refused(self):
        self.auth.bump()
        with self.assertRaises(GromBankRefusal):
            self.gate.record_flip(
                flip_id="f4",
                before_bank_hash=hashlib.sha256(b"old").hexdigest(),
                after_bank_hash=self.bank.bank_hash, epoch_before=1,
                epoch_after=2, generation_before=0)

    def test_revocation_bumps_generation_and_refuses(self):
        self.manifest()
        gen_before = self.auth.current()
        rec = self.gate.revoke(subject_kind="cartridge", subject_hash=CART,
                               reason="compromised", operator="mike")
        self.assertEqual(rec.generation, gen_before + 1)
        self.assertEqual(self.auth.current(), gen_before + 1)
        self.assertEqual(self.gate.check_subject("cartridge", CART), REFUSED)
        self.assertEqual(self.auth.check(gen_before), REFUSED)
        with self.assertRaises(GromBankRefusal):
            self.manifest()
        with self.assertRaises(GromBankRefusal):
            self.gate.record_staging(
                cartridge_hash=CART, staging_bank_hash=self.bank.bank_hash)

    def test_check_subject_malformed_unknown(self):
        self.assertEqual(self.gate.check_subject("cartridge", "nope"),
                         UNKNOWN)
        self.assertEqual(self.gate.check_subject("widget", CART), UNKNOWN)
        self.assertEqual(self.gate.check_subject("bank", CART), CURRENT)

    def test_chain_tamper_detected(self):
        self.manifest()
        self.attest()
        self.assertTrue(self.gate.verify_chain())
        object.__setattr__(self.gate.records[0], "policy_version", 99)
        self.assertFalse(self.gate.verify_chain())

    def test_unknown_authority_fails_closed(self):
        def boom():
            raise RuntimeError("barrier down")
        auth = CanonicalRevocationAuthority(barrier=boom)
        gate = CanonicalGromBankGate(auth)
        self.assertIsNone(auth.bump())  # authority now UNKNOWN
        with self.assertRaises(GromBankRefusal):
            gate.record_manifest(self.bank, cartridge_hash=CART)
        self.assertEqual(gate.check_subject("cartridge", CART), UNKNOWN)

    def test_reading_boundaries(self):
        r = self.gate.reading()
        self.assertFalse(r["wired"])
        self.assertEqual(r["distribution_default"], "media_only")
        self.assertEqual(r["network_fetch_verb"], "none")
        self.assertEqual(r["authority_effect"], "none")
        self.assertEqual(r["generation_source"],
                         "canonical_revocation_authority")

    def test_no_network_or_authority_imports(self):
        src = Path("pulpo/grom_bank_canonical.py").read_text()
        tree = ast.parse(src)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        for banned in ("socket", "urllib", "requests", "http"):
            self.assertNotIn(banned, imported)
        for banned in ("kernel", "service", "authority", "state"):
            self.assertNotIn(banned, imported)


if __name__ == "__main__":
    unittest.main()
