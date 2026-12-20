"""Harvest of canonical #338: ceremony evidence exactness + key derivation.

Preview already carried the #338 gate in superset shape (dual-control
separation, ceremony-before-approval refusal, lease-path sharing).
The gaps this file pins, each reproduced on main before the fix:

- a malformed object offered as evidence recorded the same
  ``ceremony_evidence_missing`` reason as absent evidence, where
  canonical distinguishes ``ceremony_evidence_invalid``;
- unsigned evidence was checked against the context bindings first,
  so it acted as an oracle for which context field it got wrong,
  where canonical returns ``ceremony_signature_missing`` first.

The remaining tests are adapted ports of canonical's
``test_ceremony_key_derivation.py`` (fingerprint derivation is what
makes ceremony/approval key separation a proved property rather than
advertised metadata) plus completion-time pins canonical named and
Preview implemented but never tested: clock rollback during ceremony
verification, admission time as ceremony completion time, and
approval expiry rechecked after ceremony verification.

Signer shims are same-process test doubles; nothing here is evidence
that any human ceremony occurred.
"""

from dataclasses import replace
from hashlib import sha256
import importlib.util
import unittest

from tests.test_ceremony_evidence import CeremonyEvidenceTests, NOW

CRYPTOGRAPHY_AVAILABLE = importlib.util.find_spec("cryptography") is not None

if CRYPTOGRAPHY_AVAILABLE:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    from cryptography.hazmat.primitives.hashes import SHA256

    from pulpo import (
        AuthorityTrustError,
        CeremonyEvidence,
        CeremonyTrust,
        Ed25519ApprovalVerifier,
        Ed25519CeremonyVerifier,
        GovernanceKernel,
        Intent,
        P256CeremonyVerifier,
        Policy,
    )
    from tests.authority_support import (
        signed_envelope,
        signed_policy_envelope,
        trust_for,
    )


def _fixture():
    fixture = CeremonyEvidenceTests(
        "test_missing_ceremony_denies_even_with_valid_approval_signature"
    )
    fixture.setUp()
    return fixture


class CeremonyExactnessPinTests(unittest.TestCase):
    def setUp(self):
        self.t = _fixture()

    def evaluate(self, envelope, evidence):
        return self.t.kernel.evaluate_with_approval(
            self.t.intent, envelope, ceremony_evidence=evidence
        )

    def test_invalid_evidence_object_is_distinct_from_missing(self):
        envelope = self.t.envelope()
        missing = self.evaluate(envelope, None)
        self.assertEqual(
            ("deny", "ceremony_evidence_missing"), (missing.outcome, missing.reason)
        )
        for bad in ("evidence", 42, object()):
            decision = self.evaluate(envelope, bad)
            self.assertEqual(
                ("deny", "ceremony_evidence_invalid"),
                (decision.outcome, decision.reason),
                type(bad).__name__,
            )
            self.assertIsNone(decision.permit)

    def test_unsigned_evidence_is_not_a_binding_oracle(self):
        envelope = self.t.envelope()
        cross_bound = replace(
            self.t.evidence(envelope, principal="agent:other"), signature=""
        )
        decision = self.evaluate(envelope, cross_bound)
        self.assertEqual(
            ("deny", "ceremony_signature_missing"),
            (decision.outcome, decision.reason),
        )

    def test_ceremony_clock_rollback_during_verification_denies(self):
        envelope = self.t.envelope()
        evidence = self.t.evidence(envelope)
        verify = self.t.ceremony_verifier.verify

        def rollback(payload, signature):
            self.t.clock[0] = NOW - 50
            return verify(payload, signature)

        self.t.ceremony_verifier.verify = rollback
        decision = self.evaluate(envelope, evidence)
        self.assertEqual(
            ("deny", "ceremony_clock_rollback"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)

    def test_ceremony_completion_time_is_the_admission_time(self):
        envelope = self.t.envelope()
        evidence = self.t.evidence(envelope)
        verify = self.t.ceremony_verifier.verify

        def slow(payload, signature):
            self.t.clock[0] = NOW + 100
            return verify(payload, signature)

        self.t.ceremony_verifier.verify = slow
        decision = self.evaluate(envelope, evidence)
        self.assertEqual(
            ("allow", "verified_approval"), (decision.outcome, decision.reason)
        )
        verified = next(
            record["payload"]
            for record in self.t.kernel.audit
            if record["event"] == "approval_verified"
        )
        self.assertEqual(NOW + 100, verified["verified_at_ns"])

    def test_approval_expiry_is_rechecked_after_ceremony_verification(self):
        envelope = self.t.envelope()  # expires NOW + 400
        evidence = self.t.evidence(envelope, expires_at_ns=NOW + 500)
        verify = self.t.ceremony_verifier.verify

        def slow(payload, signature):
            self.t.clock[0] = NOW + 450
            return verify(payload, signature)

        self.t.ceremony_verifier.verify = slow
        decision = self.evaluate(envelope, evidence)
        self.assertEqual(
            ("deny", "approval_expired_during_ceremony_verification"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)


if CRYPTOGRAPHY_AVAILABLE:

    class _Ed25519Signer:
        """Test-only signing shim for one Ed25519 private key."""

        def __init__(self, private_key):
            self.__private_key = private_key

        def sign(self, payload):
            return self.__private_key.sign(payload).hex()

    class _DelegatingWrapper:
        """Delegates every attribute — including verify and the
        fingerprint — to an inner verifier, with distinct identity
        labels layered on top."""

        authority_id = "ceremony:test-owner"
        verifier_id = "ceremony-verifier:test-only"
        key_id = "ceremony-key:test-only:v1"

        def __init__(self, inner):
            object.__setattr__(self, "_inner", inner)

        def __getattr__(self, name):
            return getattr(object.__getattribute__(self, "_inner"), name)

    def _ceremony_trust_for(verifier):
        return CeremonyTrust(
            authority_id=verifier.authority_id,
            verifier_id=verifier.verifier_id,
            key_id=verifier.key_id,
            algorithm=verifier.algorithm,
            key_fingerprint=verifier.key_fingerprint,
            method="synthetic-test-ceremony",
            max_evidence_ttl_ns=500,
        )

    @unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "install pulpo[authority]")
    class CeremonyKeyDerivationTests(unittest.TestCase):
        def setUp(self):
            self.approval_private = ed25519.Ed25519PrivateKey.generate()
            self.ceremony_private = ed25519.Ed25519PrivateKey.generate()
            self.approval_public = self.approval_private.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            self.ceremony_public = self.ceremony_private.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            self.approval_verifier = Ed25519ApprovalVerifier(
                authority_id="authority:test-owner",
                verifier_id="verifier:test-only",
                key_id="key:test-only:v1",
                public_key=self.approval_public,
            )
            self.ceremony_verifier = Ed25519CeremonyVerifier(
                authority_id="ceremony:test-owner",
                verifier_id="ceremony-verifier:test-only",
                key_id="ceremony-key:test-only:v1",
                public_key=self.ceremony_public,
            )
            self.approval_signer = _Ed25519Signer(self.approval_private)
            self.ceremony_signer = _Ed25519Signer(self.ceremony_private)
            self.intent = Intent(
                "agent:publisher", "push", "repo:origin/main", 0, "session:ceremony"
            )

        def policy_for(self, ceremony_verifier):
            return Policy(
                frozenset({"read", "push"}),
                100,
                frozenset({"push"}),
                authority_trust=trust_for(self.approval_verifier),
                ceremony_actions=frozenset({"push"}),
                ceremony_trust=_ceremony_trust_for(ceremony_verifier),
            )

        def kernel_for(self, ceremony_verifier):
            policy = self.policy_for(ceremony_verifier)
            return GovernanceKernel(
                policy,
                approval_verifier=self.approval_verifier,
                policy_envelope=signed_policy_envelope(
                    policy, self.approval_verifier, sign=self.approval_signer.sign
                ),
                clock=lambda: NOW,
                ceremony_verifier=ceremony_verifier,
            )

        def evidence_for(self, kernel, envelope, signer):
            trust = kernel.policy.ceremony_trust
            unsigned = CeremonyEvidence(
                evidence_id="ceremony-evidence-1",
                authority_id=trust.authority_id,
                verifier_id=trust.verifier_id,
                key_id=trust.key_id,
                method=trust.method,
                trust_hash=trust.trust_hash,
                approval_id=envelope.approval_id,
                envelope_hash=envelope.envelope_hash,
                intent_hash=kernel.intent_hash(self.intent),
                policy_hash=kernel.policy_hash,
                principal=self.intent.principal,
                session_id=self.intent.session_id,
                approval_nonce=envelope.nonce,
                issued_at_ns=NOW,
                expires_at_ns=NOW + 200,
                signature="",
            )
            return replace(unsigned, signature=signer.sign(unsigned.signing_bytes()))

        def test_fingerprint_is_derived_from_the_pinned_public_key(self):
            self.assertEqual(
                sha256(self.ceremony_public).hexdigest(),
                self.ceremony_verifier.key_fingerprint,
            )
            self.assertNotEqual(
                self.approval_verifier.key_fingerprint,
                self.ceremony_verifier.key_fingerprint,
            )

        def test_identity_and_fingerprint_are_read_only(self):
            for field, value in (
                ("key_fingerprint", sha256(b"forged").hexdigest()),
                ("authority_id", "ceremony:forged"),
                ("verifier_id", "ceremony-verifier:forged"),
                ("key_id", "ceremony-key:forged"),
                ("algorithm", "forged"),
            ):
                with self.assertRaises(AttributeError, msg=field):
                    setattr(self.ceremony_verifier, field, value)

        def test_ceremony_verifier_on_the_approval_key_is_rejected_by_policy(self):
            same_key = Ed25519CeremonyVerifier(
                authority_id="ceremony:test-owner",
                verifier_id="ceremony-verifier:test-only",
                key_id="ceremony-key:test-only:v1",
                public_key=self.approval_public,
            )
            self.assertEqual(
                self.approval_verifier.key_fingerprint, same_key.key_fingerprint
            )
            with self.assertRaises(ValueError):
                self.policy_for(same_key)

        def test_delegating_wrapper_cannot_relabel_the_approval_key(self):
            wrapper = _DelegatingWrapper(self.approval_verifier)
            self.assertEqual(
                self.approval_verifier.key_fingerprint, wrapper.key_fingerprint
            )
            with self.assertRaises(ValueError):
                self.policy_for(wrapper)

        def test_mismatched_trust_fingerprint_fails_kernel_construction(self):
            trust = _ceremony_trust_for(self.ceremony_verifier)
            forged = replace(
                trust, key_fingerprint=sha256(b"advertised-distinct-key").hexdigest()
            )
            policy = Policy(
                frozenset({"read", "push"}),
                100,
                frozenset({"push"}),
                authority_trust=trust_for(self.approval_verifier),
                ceremony_actions=frozenset({"push"}),
                ceremony_trust=forged,
            )
            with self.assertRaises(AuthorityTrustError):
                GovernanceKernel(
                    policy,
                    approval_verifier=self.approval_verifier,
                    policy_envelope=signed_policy_envelope(
                        policy, self.approval_verifier, sign=self.approval_signer.sign
                    ),
                    clock=lambda: NOW,
                    ceremony_verifier=self.ceremony_verifier,
                )

        def test_genuine_distinct_key_ceremony_admits(self):
            kernel = self.kernel_for(self.ceremony_verifier)
            envelope = signed_envelope(
                kernel, self.intent, self.approval_signer, now_ns=NOW
            )
            evidence = self.evidence_for(kernel, envelope, self.ceremony_signer)
            decision = kernel.evaluate_with_approval(
                self.intent, envelope, ceremony_evidence=evidence
            )
            self.assertEqual(
                ("allow", "verified_approval"), (decision.outcome, decision.reason)
            )
            self.assertTrue(decision.permit)

        def test_evidence_signed_by_the_approval_key_is_denied(self):
            kernel = self.kernel_for(self.ceremony_verifier)
            envelope = signed_envelope(
                kernel, self.intent, self.approval_signer, now_ns=NOW
            )
            evidence = self.evidence_for(kernel, envelope, self.approval_signer)
            decision = kernel.evaluate_with_approval(
                self.intent, envelope, ceremony_evidence=evidence
            )
            self.assertEqual(
                ("deny", "ceremony_signature_invalid"),
                (decision.outcome, decision.reason),
            )
            self.assertIsNone(decision.permit)

    @unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "install pulpo[authority]")
    class P256CeremonyKeyDerivationTests(unittest.TestCase):
        def setUp(self):
            self.private = ec.generate_private_key(ec.SECP256R1())
            self.public = self.private.public_key().public_bytes(
                serialization.Encoding.X962,
                serialization.PublicFormat.UncompressedPoint,
            )
            self.verifier = P256CeremonyVerifier(
                authority_id="ceremony:test-owner",
                verifier_id="ceremony-verifier:test-only",
                key_id="ceremony-key:test-only:v1",
                public_key=self.public,
            )

        def _sign(self, private, payload):
            der = private.sign(payload, ec.ECDSA(SHA256()))
            r, s = decode_dss_signature(der)
            return (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()

        def test_fingerprint_is_derived_and_read_only(self):
            self.assertEqual(sha256(self.public).hexdigest(), self.verifier.key_fingerprint)
            with self.assertRaises(AttributeError):
                self.verifier.key_fingerprint = sha256(b"forged").hexdigest()

        def test_verify_roundtrip_and_wrong_key_rejection(self):
            signature = self._sign(self.private, b"payload")
            self.assertTrue(self.verifier.verify(b"payload", signature))
            other = ec.generate_private_key(ec.SECP256R1())
            wrong = self._sign(other, b"payload")
            self.assertFalse(self.verifier.verify(b"payload", wrong))


if __name__ == "__main__":
    unittest.main()
