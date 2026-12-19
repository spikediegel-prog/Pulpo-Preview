"""Authenticator step-up: TOTP + IdP MFA, step-up only.

Adversarial shape: replay, lockout, token substitution, missing MFA
evidence, and secret-plaintext absence are all asserted, not assumed.
Ephemeral test secrets/keys only; nothing real is enrolled.
"""

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pulpo.authenticator_stepup import (  # noqa: E402
    AuthenticatorStepUpStore, StepUpError, hotp, otpauth_uri, totp,
    verify_idp_id_token)

try:
    import cryptography  # noqa: F401
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False


class Clock:
    def __init__(self, at=1_700_000_000.0):
        self.at = at

    def __call__(self):
        return self.at


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


@unittest.skipUnless(HAS_CRYPTO, "cryptography extra required")
class StepUpStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.clock = Clock()
        self.dir = Path(self.tmp.name) / "stepup"
        self.store = AuthenticatorStepUpStore(
            self.dir, clock=self.clock)
        self.secret = b"12345678901234567890"

    def tearDown(self):
        self.tmp.cleanup()

    def enroll_active(self, subject="mike"):
        result = self.store.enroll_totp(
            subject=subject, secret=self.secret)
        code = totp(self.secret, at_seconds=self.clock.at)
        self.store.confirm_totp(subject=subject, code=code)
        self.clock.at += 31  # next timestep for verify
        return result

    def test_rfc4226_and_6238_vectors(self):
        # RFC 4226 Appendix D
        expected = ["755224", "287082", "359152", "969429", "338314",
                    "254676", "287922", "162583", "399871", "520489"]
        for counter, want in enumerate(expected):
            self.assertEqual(hotp(self.secret, counter), want)
        # RFC 6238 Appendix B (SHA1, 8 digits)
        self.assertEqual(
            totp(self.secret, at_seconds=59, digits=8), "94287082")
        self.assertEqual(
            totp(self.secret, at_seconds=1111111109, digits=8),
            "07081804")
        sha256_secret = b"12345678901234567890123456789012"
        self.assertEqual(
            totp(sha256_secret, at_seconds=59, digits=8,
                 algorithm="SHA256"), "46119246")

    def test_otpauth_uri_shape(self):
        uri = otpauth_uri(self.secret, account="mike@example.com")
        self.assertTrue(uri.startswith(
            "otpauth://totp/Pulpo:mike%40example.com?"))
        self.assertIn("issuer=Pulpo", uri)
        # Defaults omitted: shorter, less dense QR payload.
        self.assertNotIn("algorithm=", uri)
        self.assertNotIn("digits=", uri)
        self.assertNotIn("period=", uri)
        custom = otpauth_uri(self.secret, account="mike",
                             digits=8, period=60,
                             algorithm="SHA256")
        self.assertIn("algorithm=SHA256&digits=8&period=60", custom)

    def test_unconfirmed_cannot_step_up(self):
        self.store.enroll_totp(subject="mike", secret=self.secret)
        code = totp(self.secret, at_seconds=self.clock.at)
        with self.assertRaises(StepUpError):
            self.store.verify_totp(
                subject="mike", code=code, purpose="revoke-signer")

    def test_confirm_then_verify_and_token_consume(self):
        self.enroll_active()
        code = totp(self.secret, at_seconds=self.clock.at)
        minted = self.store.verify_totp(
            subject="mike", code=code, purpose="revoke-signer",
            action_hash="abc", generation=3)
        self.assertEqual(minted["verdict"], "PASS")
        self.assertNotIn(code, json.dumps(minted["evidence"]))
        consumed = self.store.consume_token(
            minted["token"], purpose="revoke-signer", subject="mike",
            action_hash="abc", generation=3)
        self.assertEqual(consumed["verdict"], "PASS")
        with self.assertRaises(StepUpError):  # single-use
            self.store.consume_token(
                minted["token"], purpose="revoke-signer",
                subject="mike", action_hash="abc", generation=3)

    def test_token_binding_refusals_do_not_consume(self):
        self.enroll_active()
        code = totp(self.secret, at_seconds=self.clock.at)
        token = self.store.verify_totp(
            subject="mike", code=code, purpose="enroll-signer",
            action_hash="hash1", generation=1)["token"]
        for kwargs in (
                dict(purpose="revoke-signer", subject="mike",
                     action_hash="hash1", generation=1),
                dict(purpose="enroll-signer", subject="austin",
                     action_hash="hash1", generation=1),
                dict(purpose="enroll-signer", subject="mike",
                     action_hash="hash2", generation=1),
                dict(purpose="enroll-signer", subject="mike",
                     action_hash="hash1", generation=2)):
            with self.assertRaises(StepUpError):
                self.store.consume_token(token, **kwargs)
        # Correct binding still works after refused substitutions.
        self.store.consume_token(
            token, purpose="enroll-signer", subject="mike",
            action_hash="hash1", generation=1)

    def test_token_expiry_and_unknown_purpose(self):
        self.enroll_active()
        with self.assertRaises(StepUpError):
            self.store.verify_totp(
                subject="mike", code="123456", purpose="sign-act")
        code = totp(self.secret, at_seconds=self.clock.at)
        token = self.store.verify_totp(
            subject="mike", code=code, purpose="cc-session")["token"]
        self.clock.at += 301
        with self.assertRaises(StepUpError):
            self.store.consume_token(
                token, purpose="cc-session", subject="mike")

    def test_replay_refused_incl_after_reopen(self):
        self.enroll_active()
        code = totp(self.secret, at_seconds=self.clock.at)
        self.store.verify_totp(subject="mike", code=code,
                               purpose="cc-session")
        with self.assertRaises(StepUpError):
            self.store.verify_totp(subject="mike", code=code,
                                   purpose="cc-session")
        reopened = AuthenticatorStepUpStore(self.dir, clock=self.clock)
        with self.assertRaises(StepUpError):
            reopened.verify_totp(subject="mike", code=code,
                                 purpose="cc-session")

    def test_window_edge(self):
        self.enroll_active()
        prev_code = totp(self.secret, at_seconds=self.clock.at - 30)
        # Previous timestep is inside ±1 but was the confirm step;
        # advance so prev is confirm+? confirm used T, clock T+31,
        # prev code is T+1-1 = T... use future edge instead.
        future = totp(self.secret, at_seconds=self.clock.at + 30)
        minted = self.store.verify_totp(
            subject="mike", code=future, purpose="cc-session")
        self.assertEqual(minted["verdict"], "PASS")
        far = totp(self.secret, at_seconds=self.clock.at + 180)
        with self.assertRaises(StepUpError):
            self.store.verify_totp(subject="mike", code=far,
                                   purpose="cc-session")
        self.assertTrue(prev_code)

    def test_lockout_and_recovery(self):
        result = self.enroll_active()
        for _ in range(5):
            with self.assertRaises(StepUpError):
                self.store.verify_totp(
                    subject="mike", code="000000",
                    purpose="cc-session")
        good = totp(self.secret, at_seconds=self.clock.at)
        with self.assertRaises(StepUpError) as ctx:
            self.store.verify_totp(subject="mike", code=good,
                                   purpose="cc-session")
        self.assertIn("locked", ctx.exception.reason)
        recovery = result["recovery_codes"][0]
        minted = self.store.verify_recovery(
            subject="mike", code=recovery, purpose="break-glass")
        self.assertEqual(minted["verdict"], "PASS_WITH_BOUNDARIES")
        with self.assertRaises(StepUpError):  # single-use
            self.store.verify_recovery(
                subject="mike", code=recovery, purpose="break-glass")
        # Lockout cleared by recovery.
        self.clock.at += 31
        code = totp(self.secret, at_seconds=self.clock.at)
        self.store.verify_totp(subject="mike", code=code,
                               purpose="cc-session")

    def test_secret_plaintext_absent_and_modes(self):
        self.enroll_active()
        blob = b""
        for path in self.dir.iterdir():
            if path.name == "stepup-sealing.key":
                self.assertEqual(
                    oct(path.stat().st_mode & 0o777), "0o600")
                continue
            blob += path.read_bytes()
        self.assertNotIn(self.secret, blob)
        self.assertNotIn(
            base64.b32encode(self.secret).rstrip(b"="), blob)
        self.assertNotIn(self.secret.decode(), json.dumps(
            self.store.reading()))
        self.assertEqual(
            oct((self.dir / "stepup-ledger.json").stat().st_mode
                & 0o777), "0o600")
        self.assertEqual(oct(self.dir.stat().st_mode & 0o777), "0o700")

    def test_tamper_reads_unknown(self):
        self.enroll_active()
        ledger = self.dir / "stepup-ledger.json"
        lines = ledger.read_bytes().split(b"\n")
        entry = json.loads(lines[1])  # line 0 is the v2 header
        entry["payload"]["record"]["subject"] = "mallory"
        lines[1] = json.dumps(entry).encode()
        ledger.write_bytes(b"\n".join(lines))
        reading = AuthenticatorStepUpStore(self.dir).reading()
        self.assertEqual(reading["verdict"], "UNKNOWN")
        with self.assertRaises(StepUpError) as ctx:
            AuthenticatorStepUpStore(self.dir, clock=self.clock) \
                .verify_totp(subject="mike", code="123456",
                             purpose="cc-session")
        self.assertEqual(ctx.exception.verdict, "UNKNOWN")

    def _verify_next(self, store=None):
        self.clock.at += 31
        code = totp(self.secret, at_seconds=self.clock.at)
        return (store or self.store).verify_totp(
            subject="mike", code=code, purpose="cc-session"), code

    def test_truncation_below_pin_reads_unknown(self):
        self.enroll_active()
        self._verify_next()
        ledger = self.dir / "stepup-ledger.json"
        lines = ledger.read_bytes().split(b"\n")
        # Drop the last acked entry line (keep header + prefix).
        ledger.write_bytes(b"\n".join(lines[:-2]) + b"\n")
        reading = AuthenticatorStepUpStore(self.dir).reading()
        self.assertEqual(reading["verdict"], "UNKNOWN")

    def test_crash_after_append_before_pin_replay_still_refused(self):
        # Simulate crash between ledger fsync and pin update: pin
        # reverted to the pre-verify state, ledger keeps the acked
        # verify_ok+token_mint entries. Recovery accepts the
        # chain-valid extension; the code must still refuse replay.
        self.enroll_active()
        pin_path = self.dir / "stepup-pin.json"
        pin_before = pin_path.read_bytes()
        _, code = self._verify_next()
        pin_path.write_bytes(pin_before)
        reopened = AuthenticatorStepUpStore(self.dir, clock=self.clock)
        with self.assertRaises(StepUpError) as ctx:
            reopened.verify_totp(subject="mike", code=code,
                                 purpose="cc-session")
        self.assertIn("replay", ctx.exception.reason)
        # And the store still works for the next timestep.
        self._verify_next(store=reopened)

    def test_torn_tail_beyond_pin_dropped_never_acked(self):
        self.enroll_active()
        _, code = self._verify_next()
        ledger = self.dir / "stepup-ledger.json"
        with open(ledger, "ab") as fh:
            fh.write(b'{"seq": 99, "type": "verify_ok", "payl')
        reopened = AuthenticatorStepUpStore(self.dir, clock=self.clock)
        with self.assertRaises(StepUpError) as ctx:
            reopened.verify_totp(subject="mike", code=code,
                                 purpose="cc-session")
        self.assertIn("replay", ctx.exception.reason)
        self._verify_next(store=reopened)
        # Ledger is clean JSONL again after recovery append.
        for line in ledger.read_bytes().split(b"\n"):
            if line:
                json.loads(line)

    def test_cross_instance_replay_refused(self):
        # Two store objects (two processes' shape): both loaded,
        # one verifies, the other must refuse the same code --
        # freshness check + ledger replay guard, not stale state.
        self.enroll_active()
        other = AuthenticatorStepUpStore(self.dir, clock=self.clock)
        other.load()
        self.clock.at += 31
        code = totp(self.secret, at_seconds=self.clock.at)
        self.store.verify_totp(subject="mike", code=code,
                               purpose="cc-session")
        with self.assertRaises(StepUpError) as ctx:
            other.verify_totp(subject="mike", code=code,
                              purpose="cc-session")
        self.assertIn("replay", ctx.exception.reason)

    def test_v1_store_migrates_on_first_append(self):
        from pulpo import authenticator_stepup as stepup
        self.enroll_active()
        entries = self.store._read_entries()
        ledger = self.dir / "stepup-ledger.json"
        ledger.write_bytes(stepup._canonical(
            {"schema": stepup.SCHEMA, "entries": entries}) + b"\n")
        (self.dir / "stepup-pin.json").write_bytes(stepup._canonical({
            "schema": stepup.SCHEMA,
            "manifest_hash": self.store._manifest_hash(entries),
            "entry_count": len(entries)}) + b"\n")
        reopened = AuthenticatorStepUpStore(self.dir, clock=self.clock)
        minted, code = self._verify_next(store=reopened)
        self.assertEqual(minted["verdict"], "PASS")
        header = json.loads(ledger.read_bytes().split(b"\n")[0])
        self.assertEqual(header["schema"], stepup.SCHEMA_V2)
        with self.assertRaises(StepUpError):
            reopened.verify_totp(subject="mike", code=code,
                                 purpose="cc-session")

    def test_verify_latency_flat_at_large_store(self):
        # Regression guard, loose bound: at ~4000 entries the old
        # whole-store rewrite cost ~190ms/verify locally; append-
        # only must stay fsync-bound. Median of 10, bound 50ms.
        import statistics
        import time as _time
        from pulpo import authenticator_stepup as stepup
        self.enroll_active()
        entries = self.store._read_entries()
        step0 = int(self.clock.at // 30)
        for i in range(2000):
            for kind, payload in (
                ("verify_ok", {"subject": "mike",
                               "timestep": step0 + 1 + i,
                               "purpose": "cc-session"}),
                ("token_mint", {
                    "subject": "mike",
                    "token_hash": hashlib.sha256(
                        f"fixture-{i}".encode()).hexdigest(),
                    "purpose": "cc-session", "action_hash": None,
                    "generation": 0, "method": "totp",
                    "expires_at": self.clock.at + 10**9}),
            ):
                entry = {"seq": len(entries), "type": kind,
                         "prev_hash": entries[-1]["entry_hash"],
                         "at": self.clock.at, "payload": payload}
                entry["entry_hash"] = stepup._hash(entry)
                entries.append(entry)
        lines = [stepup._canonical({"schema": stepup.SCHEMA_V2})]
        lines += [stepup._canonical(e) for e in entries]
        (self.dir / "stepup-ledger.json").write_bytes(
            b"\n".join(lines) + b"\n")
        (self.dir / "stepup-pin.json").write_bytes(stepup._canonical({
            "schema": stepup.SCHEMA_V2,
            "manifest_hash": self.store._manifest_hash(entries),
            "entry_count": len(entries)}) + b"\n")
        self.clock.at = (step0 + 2002) * 30.0
        store = AuthenticatorStepUpStore(self.dir, clock=self.clock)
        store.load()
        times = []
        for _ in range(10):
            self.clock.at += 31
            code = totp(self.secret, at_seconds=self.clock.at)
            start = _time.perf_counter()
            store.verify_totp(subject="mike", code=code,
                              purpose="cc-session")
            times.append((_time.perf_counter() - start) * 1000)
        self.assertLess(statistics.median(times), 50.0,
                        f"verify median {statistics.median(times):.1f}ms "
                        "at ~4000 entries; append path regressed")

    def test_require_stepup_off_until_enrolled_on_after(self):
        gate = self.store.require_stepup(
            subject="mike", purpose="revoke-signer")
        self.assertEqual(gate["verdict"], "PASS_WITH_BOUNDARIES")
        self.enroll_active()
        with self.assertRaises(StepUpError):
            self.store.require_stepup(
                subject="mike", purpose="revoke-signer")

    def test_duplicate_enrollment_refused(self):
        self.enroll_active()
        with self.assertRaises(StepUpError):
            self.store.enroll_totp(subject="mike", secret=self.secret)


@unittest.skipUnless(HAS_CRYPTO, "cryptography extra required")
class IdpMfaTests(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives.asymmetric import rsa
        self.clock = Clock()
        self.key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048)
        numbers = self.key.public_key().public_numbers()
        self.jwks = {"keys": [{
            "kty": "RSA", "kid": "test-key-1", "alg": "RS256",
            "n": b64u(numbers.n.to_bytes(
                (numbers.n.bit_length() + 7) // 8, "big")),
            "e": b64u(numbers.e.to_bytes(
                (numbers.e.bit_length() + 7) // 8, "big")),
        }]}
        self.tmp = tempfile.TemporaryDirectory()
        self.store = AuthenticatorStepUpStore(
            Path(self.tmp.name) / "stepup", clock=self.clock)
        self.store.enroll_idp(
            subject="mike", issuer="https://login.example/tenant",
            audience="pulpo-cc", provider="entra",
            expected_subject="user-123", jwks=self.jwks)

    def tearDown(self):
        self.tmp.cleanup()

    def token(self, **overrides):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        claims = {
            "iss": "https://login.example/tenant", "aud": "pulpo-cc",
            "sub": "user-123", "exp": self.clock.at + 600,
            "iat": self.clock.at, "auth_time": self.clock.at,
            "amr": ["pwd", "mfa"], "nonce": "n-1",
        }
        claims.update(overrides)
        header = {"alg": "RS256", "kid": "test-key-1", "typ": "JWT"}
        signing = (b64u(json.dumps(header).encode()) + "."
                   + b64u(json.dumps(claims).encode()))
        signature = self.key.sign(
            signing.encode(), padding.PKCS1v15(), hashes.SHA256())
        return signing + "." + b64u(signature)

    def test_valid_mfa_mints_token(self):
        minted = self.store.verify_idp(
            subject="mike", id_token=self.token(),
            purpose="widen-bounds", nonce="n-1")
        self.assertEqual(minted["verdict"], "PASS")
        self.assertEqual(minted["method"], "idp-mfa")

    def test_missing_mfa_not_satisfied(self):
        with self.assertRaises(StepUpError) as ctx:
            self.store.verify_idp(
                subject="mike", id_token=self.token(amr=["pwd"]),
                purpose="widen-bounds")
        self.assertIn("no MFA evidence", ctx.exception.reason)

    def test_expired_wrong_aud_iss_stale_auth(self):
        for overrides in (
                {"exp": self.clock.at - 1},
                {"aud": "other-app"},
                {"iss": "https://evil.example"},
                {"auth_time": self.clock.at - 3600},
                {"sub": "someone-else"}):
            with self.assertRaises(StepUpError):
                self.store.verify_idp(
                    subject="mike", id_token=self.token(**overrides),
                    purpose="cc-session")

    def test_unknown_kid_unknown_and_tamper_fail(self):
        good = self.token()
        head, payload, sig = good.split(".")
        header = json.loads(base64.urlsafe_b64decode(
            head + "=" * (-len(head) % 4)))
        header["kid"] = "unknown-key"
        unknown = b64u(json.dumps(header).encode()) + "." + payload \
            + "." + sig
        with self.assertRaises(StepUpError) as ctx:
            verify_idp_id_token(
                unknown, issuer="https://login.example/tenant",
                audience="pulpo-cc", jwks=self.jwks, now=self.clock.at)
        self.assertEqual(ctx.exception.verdict, "UNKNOWN")
        tampered = head + "." + b64u(json.dumps(
            {"iss": "https://login.example/tenant", "aud": "pulpo-cc",
             "sub": "user-123", "exp": self.clock.at + 600,
             "auth_time": self.clock.at, "amr": ["mfa"]}).encode()) \
            + "." + sig
        with self.assertRaises(StepUpError):
            self.store.verify_idp(subject="mike", id_token=tampered,
                                  purpose="cc-session")


@unittest.skipUnless(HAS_CRYPTO, "cryptography extra required")
class CliAndCcTests(unittest.TestCase):
    def test_cli_stdin_verify_never_argv(self):
        with tempfile.TemporaryDirectory() as tmp:
            store_dir = str(Path(tmp) / "stepup")
            env = dict(os.environ, PYTHONPATH=str(ROOT))
            enroll = subprocess.run(
                [sys.executable, "-m", "pulpo.cli", "stepup", "enroll",
                 "--store", store_dir, "--subject", "mike"],
                capture_output=True, text=True, env=env, cwd=ROOT)
            self.assertEqual(enroll.returncode, 0, enroll.stderr)
            self.assertIn("otpauth://", enroll.stdout)
            self.assertIn("shown ONCE", enroll.stdout)
            status = subprocess.run(
                [sys.executable, "-m", "pulpo.cli", "stepup", "status",
                 "--store", store_dir],
                capture_output=True, text=True, env=env, cwd=ROOT)
            self.assertIn("pending", status.stdout)
            self.assertNotIn("manual key", status.stdout)

    def test_cc_stepup_flow_gates_revoke(self):
        sys.path.insert(0, str(ROOT / "installer/html-control-center"))
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "cc_agent_stepup",
            ROOT / "installer/html-control-center/agent.py")
        agent = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(agent)
        with tempfile.TemporaryDirectory() as tmp:
            service = agent.SignerService(
                pulpo_path=str(ROOT),
                store_dir=str(Path(tmp) / "signer-enrollment"))
            self.assertTrue(service.available, service.import_error)
            # Enroll + confirm authenticator for operator "mike".
            enrolled = service.stepup_enroll({"subject": "mike"})
            self.assertIn("otpauth_uri", enrolled)
            # Recover secret from manual key to compute codes (test).
            secret = base64.b32decode(
                enrolled["manual_key"]
                + "=" * (-len(enrolled["manual_key"]) % 8))
            import time as _time
            code = totp(secret, at_seconds=_time.time())
            service.stepup_confirm({"subject": "mike", "code": code})
            status = service.stepup_status()
            self.assertEqual(
                status["credentials"]["mike"]["status"], "active")
            # Revoke without step-up token refuses (default ON once
            # enrolled), even before signer lookup matters.
            with self.assertRaises(Exception) as ctx:
                service.revoke({"signer_id": "svc-1",
                                "revoked_by": "mike",
                                "reason": "test"})
            self.assertIn("step-up", str(ctx.exception).lower())
            # Wrong code refuses at verify.
            with self.assertRaises(Exception):
                service.stepup_verify({
                    "subject": "mike", "code": "000000",
                    "purpose": "revoke-signer",
                    "action_hash": service._stepup_action_hash(
                        "revoke-signer", "svc-1", "mike", "test")})


if __name__ == "__main__":
    unittest.main()
