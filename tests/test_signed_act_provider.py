"""Signed-act provider: deployment intake, exact binding, one use.

Verify-only: signing happens in the test fixture (outside Pulpo),
the finished act is presented. Subject/purpose/nonce are inside
the signature. Authentication is not authorization; the permit
gate still decides.
"""
import dataclasses
import tempfile
import time
import unittest

try:
    import cryptography  # noqa: F401
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

from pulpo.deployment import (
    Deployment, DeploymentError, check_config, parse_config)
from pulpo.signed_act_provider import (
    SignedActProviderError, signed_act_to_wire)


def config_dict(tmp, **over):
    data = {
        "deployment": {"name": "Pulpo Test Box", "state_dir": tmp},
        "lanes": {"revocation": True, "signer": True, "stepup": True},
    }
    data.update(over)
    return data


@unittest.skipUnless(HAVE_CRYPTO, "cryptography extra absent")
class SignedActProviderTests(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey)
        from pulpo.signer_adapters import Bounds
        self.tmp = tempfile.TemporaryDirectory()
        self.dep = Deployment.build(
            parse_config(config_dict(self.tmp.name)))
        self.key = Ed25519PrivateKey.generate()
        public = self.key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw)
        self.now = time.time_ns()
        self.bounds = Bounds(verbs=("append",),
                             target_prefixes=("audit/",),
                             max_amount=100.0, envelope_hash="")
        self.dep.enrollment_store.enroll_ed25519(
            signer_id="svc-1", public_key=public, bounds=self.bounds,
            validity={"not_before_ns": self.now - 10 ** 9,
                      "not_after_ns": self.now + 10 ** 15},
            generation=self.dep.authority.current(),
            enrolled_by="mike")
        self.provider = self.dep.signed_act_provider
        self.assertIsNotNone(self.provider)

    def tearDown(self):
        self.tmp.cleanup()

    def make_act(self, *, subject="mike", purpose="append-audit",
                 amount=5, nonce="n1", generation=None,
                 issued=None, expires=None, signer_id="svc-1"):
        from pulpo.signer_adapters import SignedAct
        unsigned = SignedAct(
            act={"verb": "append", "target": "audit/chain",
                 "amount": amount, "subject": subject,
                 "purpose": purpose, "nonce": nonce},
            signer_id=signer_id, adapter_kind="local_ed25519",
            key_id=signer_id, bounds=self.bounds,
            issued_at_ns=self.now - 10 if issued is None else issued,
            expires_at_ns=(self.now + 60 * 10 ** 9
                           if expires is None else expires),
            generation=(self.dep.authority.current()
                        if generation is None else generation),
            signature="00")
        return dataclasses.replace(
            unsigned, signature=self.key.sign(unsigned.payload()).hex())

    def kernel(self):
        from pulpo import Policy
        return self.dep.kernel(Policy(
            allowed_actions=frozenset({"append"}), max_cost=100))

    def test_status_wired_and_check(self):
        health = self.dep.health()
        self.assertEqual(health["lanes"]["signer"]["state"], "wired")
        self.assertEqual(health["signed_act"]["state"], "wired")
        self.assertIn("never signs", health["signed_act"]["boundary"])
        report = check_config(parse_config(config_dict(self.tmp.name)))
        self.assertEqual(
            report["sections"]["signed_act"]["verdict"],
            "PASS_WITH_BOUNDARIES")

    def test_lifecycle_permit_issue_consume_once(self):
        from pulpo import Intent
        act = self.make_act()
        receipt = self.provider.submit_wire(
            signed_act_to_wire(act), subject="mike",
            purpose="append-audit")
        self.assertEqual(receipt["act_hash"], act.act_hash)
        intent = Intent("mike", "append", "audit/chain", 5, "s1")
        kernel = self.kernel()
        decision = kernel.evaluate(intent)
        self.assertIsNotNone(decision.permit, decision.reason)
        self.assertTrue(kernel.consume(decision.permit, intent))
        self.assertFalse(kernel.consume(decision.permit, intent))
        # Act burned: second decision without a fresh act denies.
        denied = self.kernel().evaluate(intent)
        self.assertIsNone(denied.permit)

    def test_absent_act_denies_unknown(self):
        from pulpo import Intent
        decision = self.kernel().evaluate(
            Intent("mike", "append", "audit/chain", 5, "s1"))
        self.assertIsNone(decision.permit)

    def test_wrong_subject_refused(self):
        act = self.make_act(subject="mike")
        with self.assertRaises(SignedActProviderError):
            self.provider.submit(act, subject="austin",
                                 purpose="append-audit")

    def test_purpose_mismatch_refused(self):
        act = self.make_act()
        with self.assertRaises(SignedActProviderError):
            self.provider.submit(act, subject="mike",
                                 purpose="delete-everything")

    def test_action_mismatch_denies(self):
        from pulpo import Intent
        self.provider.submit(self.make_act(amount=5), subject="mike",
                             purpose="append-audit")
        decision = self.kernel().evaluate(
            Intent("mike", "append", "audit/chain", 6, "s1"))
        self.assertIsNone(decision.permit)

    def test_replay_refused(self):
        act = self.make_act()
        self.provider.submit(act, subject="mike",
                             purpose="append-audit")
        with self.assertRaises(SignedActProviderError):
            self.provider.submit(act, subject="mike",
                                 purpose="append-audit")

    def test_expired_refused(self):
        act = self.make_act(issued=self.now - 120 * 10 ** 9,
                            expires=self.now - 60 * 10 ** 9)
        with self.assertRaises(SignedActProviderError):
            self.provider.submit(act, subject="mike",
                                 purpose="append-audit")

    def test_revoked_signer_refused(self):
        act = self.make_act()
        self.dep.enrollment_store.revoke(
            "svc-1", revoked_by="mike", reason="test")
        with self.assertRaises(SignedActProviderError):
            self.provider.submit(act, subject="mike",
                                 purpose="append-audit")

    def test_generation_bump_burns_pending(self):
        from pulpo import Intent
        self.provider.submit(self.make_act(), subject="mike",
                             purpose="append-audit")
        self.dep.authority.bump()
        decision = self.kernel().evaluate(
            Intent("mike", "append", "audit/chain", 5, "s1"))
        self.assertIsNone(decision.permit)

    def test_wire_bounds_substitution_refused(self):
        wire = signed_act_to_wire(self.make_act())
        wire["bounds_hash"] = "0" * 64
        with self.assertRaises(SignedActProviderError):
            self.provider.submit_wire(wire, subject="mike",
                                      purpose="append-audit")

    def test_config_strict(self):
        with self.assertRaises(DeploymentError):
            parse_config({"signed_act": {"max_ttl_seconds": 5}})
        with self.assertRaises(DeploymentError):
            parse_config({"signed_act": {"require_stepup": "yes"}})
        with self.assertRaises(DeploymentError):
            parse_config({"signed_act": {"surprise": True}})


@unittest.skipUnless(HAVE_CRYPTO, "cryptography extra absent")
class StepUpCompositionTests(unittest.TestCase):
    def setUp(self):
        import base64
        from pulpo.authenticator_stepup import totp
        SignedActProviderTests.setUp(self)
        # Rebuild with step-up required, same state dir.
        self.dep = Deployment.build(parse_config(config_dict(
            self.tmp.name,
            signed_act={"require_stepup": True})))
        self.provider = self.dep.signed_act_provider
        enrolled = self.dep.stepup_store.enroll_totp(subject="mike")
        secret = base64.b32decode(
            enrolled["manual_key"]
            + "=" * (-len(enrolled["manual_key"]) % 8))
        self.dep.stepup_store.confirm_totp(
            subject="mike", code=totp(secret, at_seconds=time.time() - 30))
        self.secret = secret

    def tearDown(self):
        self.tmp.cleanup()

    make_act = SignedActProviderTests.make_act

    def test_stepup_required_and_bound_to_act(self):
        from pulpo.authenticator_stepup import totp
        act = self.make_act()
        with self.assertRaises(Exception):
            self.provider.submit(act, subject="mike",
                                 purpose="append-audit")
        minted = self.dep.stepup_store.verify_totp(
            subject="mike", code=totp(self.secret),
            purpose="signed-act", action_hash=act.act_hash,
            generation=self.dep.authority.current())
        receipt = self.provider.submit(
            act, subject="mike", purpose="append-audit",
            stepup_token=minted["token"])
        self.assertEqual(receipt["act_hash"], act.act_hash)


if __name__ == "__main__":
    unittest.main()
