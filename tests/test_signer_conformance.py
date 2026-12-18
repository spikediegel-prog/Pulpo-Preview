"""Self-tests: signer conformance harness.

The harness is evidence only if it can fail: a deliberately broken
adapter must read FAIL, a class that cannot run must read UNKNOWN
(never PASS), a class without a positive control cannot PASS, and
the enrollment gate must block on FAIL/UNKNOWN. Fixtures ephemeral;
no secret material in any report.
"""
import json
import tempfile
import unittest

try:
    import cryptography  # noqa: F401
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

from pulpo.signer_adapters import Bounds
from pulpo.signer_conformance import (
    FAIL, PASS, PASS_WITH_BOUNDARIES, REFUSED, UNKNOWN,
    ConformanceCase, check_enrollment_gate, class_specs,
    render_report, run_all, run_cases,
)
from pulpo.signer_enrollment import (
    EnrollmentStoreError, SignerEnrollmentStore,
)

BOUNDS = Bounds(verbs=("append",), target_prefixes=("audit/",),
                max_amount=100.0, envelope_hash="env1")
VALIDITY = {"not_before_ns": 1, "not_after_ns": 10 ** 18}


def case(case_id, expected, actual, control=False, cls="stub"):
    return ConformanceCase(
        case_id, cls, f"stub case {case_id}", expected,
        lambda: (actual, "stub"), control=control)


class TestHarnessIntegrity(unittest.TestCase):
    def test_registry_classes_and_controls(self):
        specs = class_specs()
        self.assertEqual(set(specs), {
            "local_ed25519", "x509_certificate", "webauthn_passkey",
            "totp_stepup", "idp_mfa_stepup",
            "durable_enrollment_store", "captive_portal_session",
            "ad_identity", "identity_lifecycle", "deployment_config",
            "signed_act_provider",
            "deployment_callback_kms_pkcs11_workload"})
        for name, spec in specs.items():
            self.assertTrue(spec.boundary, name)

    def test_broken_adapter_reads_fail(self):
        # Adapter that accepts everything: negative case expected
        # REFUSED, actual PASS -> class FAIL, overall FAIL.
        report = run_cases([
            case("stub.control", PASS, PASS, control=True),
            case("stub.negative", REFUSED, PASS),
        ])
        self.assertEqual(report["classes"]["stub"]["verdict"], FAIL)
        self.assertEqual(report["verdict"], FAIL)

    def test_refusing_everything_reads_fail(self):
        # Positive control refused: harness is not just refusing
        # everything and calling it conformance.
        report = run_cases([
            case("stub.control", PASS, REFUSED, control=True),
            case("stub.negative", REFUSED, REFUSED),
        ])
        self.assertEqual(report["classes"]["stub"]["verdict"], FAIL)

    def test_no_positive_control_reads_unknown(self):
        report = run_cases([case("stub.negative", REFUSED, REFUSED)])
        self.assertEqual(
            report["classes"]["stub"]["verdict"], UNKNOWN)

    def test_no_cases_reads_unknown(self):
        report = run_cases([], class_boundaries={"stub": "boundary"})
        self.assertEqual(
            report["classes"]["stub"]["verdict"], UNKNOWN)
        self.assertEqual(report["verdict"], UNKNOWN)

    def test_case_raising_reads_fail(self):
        def boom():
            raise RuntimeError("fixture exploded")
        report = run_cases([
            ConformanceCase("stub.control", "stub", "control", PASS,
                            lambda: (PASS, "ok"), control=True),
            ConformanceCase("stub.boom", "stub", "boom", REFUSED, boom),
        ])
        self.assertEqual(report["classes"]["stub"]["verdict"], FAIL)

    def test_missing_crypto_extra_reads_unknown_never_pass(self):
        report = run_all(classes=["x509_certificate"],
                         crypto_available=False)
        entry = report["classes"]["x509_certificate"]
        self.assertEqual(entry["verdict"], UNKNOWN)
        self.assertEqual(entry["cases_run"], 0)
        self.assertIn("cryptography extra absent", entry["boundary"])
        self.assertEqual(report["verdict"], UNKNOWN)

    def test_unknown_class_name_refuses(self):
        with self.assertRaises(ValueError):
            run_all(classes=["carrier_pigeon"])

    def test_report_json_and_hash_stable(self):
        cases = [case("stub.control", PASS, PASS, control=True),
                 case("stub.negative", REFUSED, REFUSED)]
        first = run_cases(cases, class_boundaries={"stub": "b"})
        second = run_cases(cases, class_boundaries={"stub": "b"})
        self.assertEqual(first["report_hash"], second["report_hash"])
        json.dumps(first)  # JSON-serializable
        self.assertIn("PASS_WITH_BOUNDARIES", render_report(first))

    @unittest.skipUnless(HAVE_CRYPTO, "cryptography extra absent")
    def test_full_battery_passes_with_boundaries(self):
        report = run_all()
        self.assertEqual(report["verdict"], PASS_WITH_BOUNDARIES)
        for name, entry in report["classes"].items():
            self.assertEqual(entry["verdict"], PASS_WITH_BOUNDARIES,
                             name)
            self.assertGreaterEqual(entry["positive_controls"], 1,
                                    name)
            self.assertEqual(entry["cases_passed"],
                             entry["cases_run"], name)

    @unittest.skipUnless(HAVE_CRYPTO, "cryptography extra absent")
    def test_report_carries_no_secret_material(self):
        report = run_all()
        text = json.dumps(report) + render_report(report)
        for marker in ("PRIVATE KEY", "otpauth://", "manual_key",
                       "recovery_codes", "-----BEGIN"):
            self.assertNotIn(marker, text)


class TestEnrollmentGate(unittest.TestCase):
    def test_gate_verdict_rule(self):
        for verdict, allowed in ((PASS, True),
                                 (PASS_WITH_BOUNDARIES, True),
                                 (FAIL, False), (UNKNOWN, False)):
            result = check_enrollment_gate(
                "local_ed25519",
                verdict_provider=lambda cls, v=verdict: v)
            self.assertEqual(result["allowed"], allowed, verdict)

    def test_gate_unknown_kind_blocks(self):
        result = check_enrollment_gate("cloud_kms")
        self.assertFalse(result["allowed"])
        self.assertEqual(result["verdict"], UNKNOWN)

    def _store(self, tmp, **kw):
        return SignerEnrollmentStore(tmp, **kw)

    def test_store_gate_blocks_fail_and_unknown(self):
        for verdict in (FAIL, UNKNOWN):
            with tempfile.TemporaryDirectory() as tmp:
                store = self._store(
                    tmp, conformance_gate=True,
                    conformance_verdict_provider=lambda cls, v=verdict: v)
                with self.assertRaises(EnrollmentStoreError) as ctx:
                    store.enroll_ed25519(
                        signer_id="svc-1", public_key=b"\x01" * 32,
                        bounds=BOUNDS, validity=VALIDITY,
                        enrolled_by="test-operator")
                self.assertEqual(ctx.exception.verdict, verdict)
                # Nothing was enrolled behind the refusal.
                self.assertEqual(
                    store.load().reading()["signers"], {})

    def test_store_gate_allows_pass_with_boundaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(
                tmp, conformance_gate=True,
                conformance_verdict_provider=(
                    lambda cls: PASS_WITH_BOUNDARIES))
            record = store.enroll_ed25519(
                signer_id="svc-1", public_key=b"\x01" * 32,
                bounds=BOUNDS, validity=VALIDITY,
                enrolled_by="test-operator")
            self.assertEqual(record["status"], "active")

    def test_store_gate_explicit_disable(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(
                tmp, conformance_gate=False,
                conformance_verdict_provider=lambda cls: FAIL)
            record = store.enroll_ed25519(
                signer_id="svc-1", public_key=b"\x01" * 32,
                bounds=BOUNDS, validity=VALIDITY,
                enrolled_by="test-operator")
            self.assertEqual(record["status"], "active")


if __name__ == "__main__":
    unittest.main()
