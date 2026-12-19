"""End-to-end identity-to-permit lifecycle examination.

Mike's direction 2026-12-17, from the relayed assessment: prove the
authority chain coherent -- captive portal enrollment, human
authentication, signer enrollment, revocation, permit issuance,
consumption, evidence reconciliation -- and bind the authenticated
human principal to the step-up subject. Authentication establishes
identity; it never independently authorizes. Step-up is
necessary-not-sufficient; the permit is the authority boundary.

Boundaries stated plain: synthetic CA/authenticator fixtures, no
live ceremony; signer lane is flag-off by default in deployment and
is enabled explicitly here to test the wired seam (wired=True only
for this test's kernel); Beta evidence is not production evidence.
"""
import base64
import importlib.util
import sys
import tempfile
import time
import unittest
from pathlib import Path

try:
    import cryptography  # noqa: F401
    from cryptography.hazmat.primitives import serialization
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

ROOT = Path(__file__).resolve().parent.parent


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


helpers = _load("lifecycle_enrollment_helpers",
                ROOT / "tests" / "test_signer_enrollment.py")
agent = _load("pulpo_cc_agent_lifecycle",
              ROOT / "installer" / "html-control-center" / "agent.py")


def _totp(secret, at=None):
    from pulpo.authenticator_stepup import totp
    return totp(secret, at_seconds=time.time() if at is None else at)


@unittest.skipUnless(HAVE_CRYPTO, "cryptography extra absent")
class LifecycleBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca, cls.ca_key = helpers.make_ca()
        cls.leaf, cls.leaf_key = helpers.make_leaf(cls.ca, cls.ca_key)
        cls.crl = helpers.make_crl(cls.ca, cls.ca_key)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.service = agent.SignerService(
            str(ROOT),
            store_dir=str(Path(self.tmp.name) / "signer-enrollment"),
            rp_id=helpers.RP, origin=helpers.ORIGIN)
        self.assertTrue(self.service.available,
                        self.service.import_error)
        from pulpo.captive_portal import CaptivePortal
        self.portal = CaptivePortal(
            box_name="Pulpo Test Box", trusted_origin=helpers.ORIGIN,
            setup_state=lambda: "setup",
            store_health=lambda: self.service.reading().get(
                "store_health", "UNKNOWN"),
            generation=self.service.current_generation)
        agent.PORTAL = self.portal

    def x509_payload(self, **overrides):
        payload = {
            "signer_id": "svc-1",
            "enrolled_by": "mike",
            "identity": helpers.IDENTITY,
            "verbs": "append",
            "target_prefixes": "audit/",
            "validity_days": 365,
            "revocation_mode": "crl",
            "leaf_pem": helpers.pem_cert(self.leaf).decode(),
            "ca_pem": helpers.pem_cert(self.ca).decode(),
            "crl_pem": self.crl.public_bytes(
                serialization.Encoding.PEM).decode(),
        }
        payload.update(overrides)
        return payload

    def enroll_operator(self, subject="mike", **kw):
        enrolled = self.service.stepup_enroll(
            {"subject": subject, **kw})
        secret = base64.b32decode(
            enrolled["manual_key"]
            + "=" * (-len(enrolled["manual_key"]) % 8))
        # Confirm with the previous window's code (accepted within
        # the drift window) so the first verify code is a fresh
        # timestep and the replay cache does not refuse it.
        self.service.stepup_confirm(
            {"subject": subject,
             "code": _totp(secret, at=time.time() - 30)})
        return secret, enrolled

    def stepup_token(self, secret, *, subject="mike",
                     purpose="enroll-signer", signer_id="svc-1",
                     extra=""):
        # Wait out the confirmation timestep if needed: codes are
        # single-use per timestep (replay cache).
        minted = None
        for _ in range(3):
            try:
                minted = self.service.stepup_verify({
                    "subject": subject, "code": _totp(secret),
                    "purpose": purpose,
                    "action_hash": self.service._stepup_action_hash(
                        purpose, signer_id, subject, extra)})
                break
            except Exception as exc:
                if "already used" not in str(exc):
                    raise
                time.sleep(31)
        self.assertIsNotNone(minted)
        return minted["token"]


class SubjectBindingTests(LifecycleBase):
    def test_arbitrary_subject_cannot_skip_stepup(self):
        self.enroll_operator("mike")
        # Installation-token holder names a never-enrolled human:
        # refuses instead of skipping MFA / implying they acted.
        with self.assertRaises(Exception) as ctx:
            self.service.enroll_x509(
                self.x509_payload(enrolled_by="austin"))
        self.assertIn("enrolled operator", str(ctx.exception))
        # Mismatched stepup_subject vs principal refuses.
        with self.assertRaises(Exception) as ctx:
            self.service.enroll_x509(self.x509_payload(
                enrolled_by="mike", stepup_subject="austin"))
        self.assertIn("does not match", str(ctx.exception))
        # Enrolled operator without token refuses.
        with self.assertRaises(Exception):
            self.service.enroll_x509(self.x509_payload())
        # Nothing enrolled behind any refusal.
        self.assertEqual(self.service.reading()["signers"], {})

    def test_second_operator_enrollment_requires_stepup(self):
        secret, _ = self.enroll_operator("mike")
        # No authorizing principal: refuses by name (the CC bug
        # 2026-12-19 was the UI never sending one).
        with self.assertRaises(Exception) as ctx:
            self.service.stepup_enroll({"subject": "austin"})
        self.assertIn("named operator principal required",
                      str(ctx.exception))
        token = self.stepup_token(
            secret, purpose="enroll-signer",
            signer_id="stepup:austin")
        enrolled = self.service.stepup_enroll({
            "subject": "austin", "authorizing_subject": "mike",
            "stepup_token": token})
        self.assertIn("otpauth_uri", enrolled)
        # The authorizing token is single-use: replaying the exact
        # enrollment refuses instead of minting a second credential.
        with self.assertRaises(Exception):
            self.service.stepup_enroll({
                "subject": "austin", "authorizing_subject": "mike",
                "stepup_token": token})

    def test_stepup_revoke_requires_stepup_no_rebootstrap(self):
        secret, _ = self.enroll_operator("mike")
        with self.assertRaises(Exception):
            self.service.stepup_revoke({
                "subject": "mike", "revoked_by": "mike",
                "reason": "lost phone"})
        token = self.stepup_token(
            secret, purpose="revoke-signer", signer_id="stepup:mike",
            extra="lost phone")
        result = self.service.stepup_revoke({
            "subject": "mike", "revoked_by": "mike",
            "reason": "lost phone", "stepup_token": token})
        self.assertEqual(result["verdict"], "PASS")

    def test_portal_session_evidence_names_no_caller_human(self):
        self.portal.enable()
        from pulpo.signer_adapters import Bounds
        issued = self.portal.issue_code(
            issued_by="mike",
            ceiling=Bounds(verbs=("append",),
                           target_prefixes=("audit/",),
                           max_amount=None, envelope_hash=""))
        session = self.portal.verify_code(
            issued["code"], client_id="test")["enrollment_session"]
        result = self.service.enroll_x509(
            self.x509_payload(enrolled_by="austin"),
            session_token=session)
        self.assertEqual(
            result["signer"]["enrolled_by"],
            "captive-portal-enrollment-session")

    def test_portal_session_cannot_bypass_stepup_once_enrolled(self):
        self.enroll_operator("mike")
        self.portal.enable()
        from pulpo.signer_adapters import Bounds
        issued = self.portal.issue_code(
            issued_by="mike",
            ceiling=Bounds(verbs=("append",),
                           target_prefixes=("audit/",),
                           max_amount=None, envelope_hash=""))
        session = self.portal.verify_code(
            issued["code"], client_id="test")["enrollment_session"]
        with self.assertRaises(Exception):
            self.service.enroll_x509(
                self.x509_payload(), session_token=session)


class LifecycleChainTests(LifecycleBase):
    def test_identity_to_permit_chain(self):
        # 1. Captive portal bootstrap: physical-presence code ->
        #    enroll-only session -> first signer enrolled, evidence
        #    naming the session, not a caller-chosen human.
        self.portal.enable()
        from pulpo.signer_adapters import Bounds
        issued = self.portal.issue_code(
            issued_by="mike",
            ceiling=Bounds(verbs=("append",),
                           target_prefixes=("audit/",),
                           max_amount=None, envelope_hash=""))
        session = self.portal.verify_code(
            issued["code"], client_id="test")["enrollment_session"]
        # Portal session cannot widen past its ceiling.
        with self.assertRaises(Exception):
            self.service.enroll_x509(
                self.x509_payload(verbs="append,delete"),
                session_token=session)
        enrolled = self.service.enroll_x509(
            self.x509_payload(), session_token=session)
        self.assertEqual(enrolled["signer"]["status"], "active")
        self.assertEqual(
            enrolled["signer"]["enrolled_by"],
            "captive-portal-enrollment-session")

        # 2. Human authentication: first-operator bootstrap, then
        #    step-up gates consequential signer acts.
        secret, _ = self.enroll_operator("mike")

        # 3. Permit issuance inside bounds through the wired signer
        #    lane (explicit opt-in here; flag-off by default in
        #    deployment), consumption exactly once.
        from pulpo import GovernanceKernel, Intent, Policy
        from pulpo.kernel_wiring import WiringConfig
        from pulpo.revocation_wiring import (
            CanonicalRevocationAuthority)
        from pulpo.signer_adapters import (
            Bounds as SignerBounds, SignedAct, SignerRegistry,
            cloud_kms_adapter)
        auth = CanonicalRevocationAuthority()
        bounds = SignerBounds(("append",), ("audit/",), 100.0, "env")
        registry = SignerRegistry()
        registry.register("svc-1", cloud_kms_adapter(
            provider="aws", key_id="k1", key_resource="arn",
            verifier=lambda p, s: True), bounds)
        now = time.time_ns()
        act = SignedAct(
            {"verb": "append", "target": "audit/chain",
             "amount": 5},
            "svc-1", "cloud_kms", "k1", bounds, now - 10,
            now + 10 ** 12, auth.current(), "ab" * 32)
        kernel = GovernanceKernel(
            Policy(allowed_actions=frozenset({"append"}),
                   max_cost=100),
            wiring=WiringConfig(
                signer=True, authority=auth,
                signer_registry=registry,
                signed_act_provider=lambda i, p: act))
        intent = Intent("mike", "append", "audit/chain", 5, "s1")
        decision = kernel.evaluate(intent)
        self.assertIsNotNone(decision.permit, decision.reason)
        self.assertTrue(kernel.consume(decision.permit, intent))
        self.assertFalse(kernel.consume(decision.permit, intent))

        # 4. Revocation: step-up-bound signer revoke; afterwards
        #    the enrollment reading shows revoked and a generation
        #    bump denies new permits for the old act.
        token = self.stepup_token(
            secret, purpose="revoke-signer", signer_id="svc-1",
            extra="lifecycle complete")
        revoked = self.service.revoke({
            "signer_id": "svc-1", "revoked_by": "mike",
            "reason": "lifecycle complete", "stepup_token": token})
        self.assertEqual(revoked["signer"]["status"], "revoked")
        auth.bump()
        denied = kernel.evaluate(intent)
        self.assertIsNone(denied.permit)

        # 5. Evidence reconciliation: readings agree across stores;
        #    no secret/code material in any reading.
        signers = self.service.reading()
        stepup = self.service.stepup_status()
        self.assertEqual(
            signers["signers"]["svc-1"]["status"], "revoked")
        self.assertEqual(
            stepup["credentials"]["mike"]["status"], "active")
        self.assertEqual(
            stepup["credentials"]["mike"]["last_purpose"],
            "revoke-signer")
        import json
        blob = json.dumps({"signers": signers, "stepup": stepup})
        self.assertNotIn(_totp(secret), blob)


if __name__ == "__main__":
    unittest.main()
