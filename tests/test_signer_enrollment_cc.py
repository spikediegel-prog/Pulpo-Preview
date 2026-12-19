"""Endpoint + CLI tests: durable enrollment Control Center surface.

Local loopback server on an ephemeral port, ephemeral test CA and
synthetic authenticator only. No live ceremony, no Beta/Dev install.
"""
import http.client
import importlib.util
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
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


helpers = _load("enrollment_test_helpers",
                ROOT / "tests" / "test_signer_enrollment.py")
agent = _load("pulpo_cc_agent",
              ROOT / "installer" / "html-control-center" / "agent.py")


@unittest.skipUnless(HAVE_CRYPTO, "cryptography extra absent")
class CcBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca, cls.ca_key = helpers.make_ca()
        cls.leaf, cls.leaf_key = helpers.make_leaf(cls.ca, cls.ca_key)
        cls.crl = helpers.make_crl(cls.ca, cls.ca_key)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store_dir = Path(self.tmp.name) / "store"
        agent.TOKEN = "test-token"
        agent.SIGNERS = agent.SignerService(
            str(ROOT), store_dir=self.store_dir,
            rp_id=helpers.RP, origin=helpers.ORIGIN)
        from pulpo.captive_portal import CaptivePortal
        agent.PORTAL = CaptivePortal(
            box_name="Pulpo Test Box", trusted_origin=helpers.ORIGIN,
            setup_state=lambda: "setup",
            store_health=lambda: agent.SIGNERS.reading().get(
                "store_health", "UNKNOWN"),
            generation=agent.SIGNERS.current_generation)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), agent.Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()
        # addCleanup is LIFO: server_close registered first so shutdown
        # runs first, then the listening socket actually closes (else it
        # leaks and finalizes as a ResourceWarning under -W error).
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def request(self, method, path, payload=None, token="test-token",
                headers=None, raw=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=10)
        body = raw
        hdrs = dict(headers or {})
        if payload is not None:
            body = json.dumps(payload).encode()
            hdrs["Content-Type"] = "application/json"
        if token:
            hdrs["X-Pulpo-Token"] = token
        conn.request(method, path, body=body, headers=hdrs)
        response = conn.getresponse()
        data = response.read()
        conn.close()
        try:
            parsed = json.loads(data)
        except ValueError:
            parsed = data.decode("utf-8", "ignore")
        return response.status, parsed, dict(response.getheaders())

    def x509_payload(self, **overrides):
        payload = {
            "signer_id": "svc-1",
            "enrolled_by": "Mike Diegel",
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


class TestSignerEndpoints(CcBase):
    def test_auth_required(self):
        status, _, _ = self.request("GET", "/api/signers", token=None)
        self.assertEqual(status, 401)
        status, _, _ = self.request(
            "POST", "/api/signers/enroll-x509",
            self.x509_payload(), token=None)
        self.assertEqual(status, 401)

    def test_enroll_list_revoke_x509(self):
        status, data, _ = self.request(
            "POST", "/api/signers/enroll-x509", self.x509_payload())
        self.assertEqual(status, 200, data)
        self.assertEqual(data["signer"]["status"], "active")
        status, data, _ = self.request("GET", "/api/signers")
        self.assertEqual(status, 200)
        # Default reading is redacted: counts/status, no names.
        self.assertTrue(data["redacted"])
        self.assertEqual(data["counts"]["active"], 1)
        self.assertNotIn("svc-1", json.dumps(data))
        self.assertNotIn("Mike Diegel", json.dumps(data))
        status, data, _ = self.request(
            "POST", "/api/signers/revoke",
            {"signer_id": "svc-1", "revoked_by": "Mike Diegel",
             "reason": "rotated"})
        self.assertEqual(status, 200, data)
        self.assertEqual(data["signer"]["status"], "revoked")

    def test_wrong_ca_and_private_key_refused(self):
        other_ca, _ = helpers.make_ca(cn="Other CA", serial=3000)
        status, data, _ = self.request(
            "POST", "/api/signers/enroll-x509",
            self.x509_payload(
                ca_pem=helpers.pem_cert(other_ca).decode()))
        self.assertEqual(status, 400)
        self.assertIn("chain", data["error"])
        private_pem = self.leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()).decode()
        status, data, _ = self.request(
            "POST", "/api/signers/enroll-x509",
            self.x509_payload(leaf_pem=private_pem))
        self.assertEqual(status, 400)
        self.assertIn("private key", data["error"].lower())

    def test_oversized_and_malformed_refused(self):
        status, _, _ = self.request(
            "POST", "/api/signers/enroll-x509", raw=b"x" * 300000)
        self.assertEqual(status, 413)
        status, _, _ = self.request(
            "POST", "/api/signers/enroll-x509", raw=b"not json")
        self.assertEqual(status, 400)

    def test_cross_origin_post_refused(self):
        status, data, _ = self.request(
            "POST", "/api/signers/enroll-x509", self.x509_payload(),
            headers={"Origin": "https://evil.example"})
        self.assertEqual(status, 403)

    def test_webauthn_fixture_enrolls(self):
        start = {"signer_id": "passkey-1",
                 "enrolled_by": "Mike Diegel",
                 "verbs": "append", "target_prefixes": "audit/",
                 "validity_days": 365,
                 "require_device_bound": True}
        status, data, _ = self.request(
            "POST", "/api/signers/webauthn/options", start)
        self.assertEqual(status, 200, data)
        self.assertEqual(
            data["options"]["authenticatorSelection"]
            ["userVerification"], "required")
        pending = agent.SIGNERS._pending[data["pending_id"]]
        auth = helpers.SyntheticAuthenticator()
        attestation, client = auth.attestation(
            challenge=pending["challenge"])
        status, data, _ = self.request(
            "POST", "/api/signers/enroll-webauthn",
            {"pending_id": data["pending_id"],
             "attestation_object": helpers.b64u(attestation),
             "client_data_json": helpers.b64u(client)})
        self.assertEqual(status, 200, data)
        self.assertEqual(data["signer"]["kind"], "webauthn_passkey")
        self.assertTrue(any(
            "attestation-unverified" in b
            for b in data["signer"]["boundaries"]))



class TestAccountsManagement(CcBase):
    def _seed_signer(self):
        # Direct store seed (gate off): x509 enroll hits the Dev
        # cryptography-version conformance gate, unrelated here.
        from cryptography.hazmat.primitives.asymmetric.ed25519 \
            import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        from pulpo.signer_enrollment import SignerEnrollmentStore
        public = Ed25519PrivateKey.generate().public_key(
        ).public_bytes(serialization.Encoding.Raw,
                       serialization.PublicFormat.Raw)
        store = SignerEnrollmentStore(self.store_dir,
                                      conformance_gate=False)
        store.enroll_ed25519(
            signer_id="svc-1", public_key=public,
            bounds=agent.SIGNERS._bounds(
                {"verbs": "append", "target_prefixes": "audit/"}),
            validity=agent.SIGNERS._validity({"validity_days": 365}),
            enrolled_by="Mike Diegel")

    def _enroll_operator(self, subject="spike"):
        import base64
        import time as _time
        from pulpo.authenticator_stepup import totp
        status, data, _ = self.request(
            "POST", "/api/stepup/enroll",
            {"subject": subject, "account": subject})
        self.assertEqual(status, 200, data)
        secret = base64.b32decode(data["manual_key"])
        code = totp(secret, at_seconds=_time.time())
        status, data, _ = self.request(
            "POST", "/api/stepup/confirm",
            {"subject": subject, "code": code})
        self.assertEqual(status, 200, data)
        return secret

    def _roster_token(self, secret, subject="spike"):
        import hashlib
        import time as _time
        from pulpo.authenticator_stepup import totp
        action_hash = hashlib.sha256(
            f"view-accounts|accounts:roster|{subject}|".encode()
        ).hexdigest()
        status, data, _ = self.request(
            "POST", "/api/stepup/verify",
            {"subject": subject,
             "code": totp(secret, at_seconds=_time.time() + 30),
             "purpose": "view-accounts",
             "action_hash": action_hash})
        self.assertEqual(status, 200, data)
        return data["token"]

    def test_default_readings_redacted_no_names(self):
        self._seed_signer()
        self._enroll_operator()
        for path in ("/api/signers", "/api/stepup/status"):
            status, data, _ = self.request("GET", path)
            self.assertEqual(status, 200, data)
            self.assertTrue(data["redacted"], path)
            blob = json.dumps(data)
            for name in ("svc-1", "Mike Diegel", "spike",
                         helpers.IDENTITY):
                self.assertNotIn(name, blob, (path, name))
        status, data, _ = self.request("GET", "/api/stepup/status")
        self.assertTrue(data["any_active"])
        self.assertEqual(data["counts"]["active"], 1)

    def test_roster_requires_stepup_once_operator_active(self):
        self._seed_signer()
        secret = self._enroll_operator()
        # No token: refused, no names leak in the refusal.
        status, data, _ = self.request(
            "POST", "/api/accounts/roster", {"operator": "spike"})
        self.assertEqual(status, 400, data)
        self.assertNotIn("svc-1", json.dumps(data))
        # Unenrolled operator: refused, never silent skip.
        status, data, _ = self.request(
            "POST", "/api/accounts/roster",
            {"operator": "lane0-nobody", "stepup_token": "x"})
        self.assertEqual(status, 400, data)
        self.assertIn("no active authenticator", data["error"])
        # Stepped-up operator: full roster.
        token = self._roster_token(secret)
        status, data, _ = self.request(
            "POST", "/api/accounts/roster",
            {"operator": "spike", "stepup_token": token})
        self.assertEqual(status, 200, data)
        self.assertEqual(data["verdict"], "PASS")
        self.assertEqual(data["operator"], "spike")
        self.assertIn("svc-1", data["signers"]["signers"])
        self.assertIn("spike", data["stepup"]["credentials"])
        # Token is single-use: replay refused.
        status, data, _ = self.request(
            "POST", "/api/accounts/roster",
            {"operator": "spike", "stepup_token": token})
        self.assertEqual(status, 400, data)

    def test_roster_bootstrap_stated_not_silent(self):
        self._seed_signer()
        status, data, _ = self.request(
            "POST", "/api/accounts/roster", {"operator": "spike"})
        self.assertEqual(status, 200, data)
        self.assertEqual(data["verdict"], "PASS_WITH_BOUNDARIES")
        self.assertIn("bootstrap", data["boundary"])
        self.assertIn("svc-1", data["signers"]["signers"])
        # Anonymous reveal refused even in bootstrap.
        status, data, _ = self.request(
            "POST", "/api/accounts/roster", {})
        self.assertEqual(status, 400, data)
        self.assertIn("named operator principal", data["error"])

    def test_static_wiring(self):
        page = (ROOT / "installer" / "html-control-center" /
                "static" / "index.html").read_text()
        self.assertIn('data-view="accounts"', page)
        self.assertIn('id="view-accounts"', page)
        self.assertIn('id="current-operator"', page)
        self.assertIn("Operator: not confirmed this session", page)
        self.assertIn("/api/accounts/roster", page)
        self.assertIn('"view-accounts"', page)
        self.assertIn('"accounts:roster"', page)
        self.assertIn("setCurrentOperator(subject)", page)
        self.assertIn("setCurrentSigner(id)", page)
        # Default signers page renders counts, not roster rows.
        self.assertIn('id="signer-summary"', page)
        self.assertNotIn('id="signer-rows"', page)

class TestPortalEndpoints(CcBase):
    def test_probe_page_and_session_flow(self):
        status, _, _ = self.request(
            "GET", "/generate_204", token=None)
        self.assertEqual(status, 204)  # portal off by default
        status, issued, _ = self.request(
            "POST", "/api/portal/issue-code",
            {"issued_by": "Mike Diegel", "verbs": "append",
             "target_prefixes": "audit/"})
        self.assertEqual(status, 200, issued)
        status, _, headers = self.request(
            "GET", "/generate_204", token=None)
        self.assertEqual(status, 302)
        self.assertEqual(headers["Location"], "/portal")
        status, page, _ = self.request("GET", "/portal", token=None)
        self.assertEqual(status, 200)
        self.assertIn("one-time code", page.lower())
        self.assertNotIn("svc-1", page)
        # Wrong code refuses with attempts left, leaks nothing.
        status, page, _ = self.request(
            "POST", "/portal/code", raw=b"code=AAAA-AAAA",
            token=None,
            headers={"Content-Type":
                     "application/x-www-form-urlencoded"})
        self.assertEqual(status, 400)
        self.assertIn("attempt", page)
        # Correct code mints enroll-only session.
        status, page, _ = self.request(
            "POST", "/portal/code",
            raw=f"code={issued['code']}".encode(), token=None,
            headers={"Content-Type":
                     "application/x-www-form-urlencoded"})
        self.assertEqual(status, 200, page)
        self.assertIn("enrollment_session=", page)
        session = page.split("enrollment_session=")[1].split('"')[0]
        # Session cannot list or revoke.
        status, _, _ = self.request(
            "GET", "/api/signers", token=None,
            headers={"X-Pulpo-Enrollment-Session": session})
        self.assertEqual(status, 401)
        status, _, _ = self.request(
            "POST", "/api/signers/revoke",
            {"signer_id": "svc-1", "revoked_by": "x", "reason": "y"},
            token=None,
            headers={"X-Pulpo-Enrollment-Session": session})
        self.assertEqual(status, 401)
        # Session enrolls within ceiling; portal turns itself off.
        status, data, _ = self.request(
            "POST", "/api/signers/enroll-x509", self.x509_payload(),
            token=None,
            headers={"X-Pulpo-Enrollment-Session": session})
        self.assertEqual(status, 200, data)
        self.assertFalse(agent.PORTAL.enabled)

    def test_session_cannot_widen(self):
        status, issued, _ = self.request(
            "POST", "/api/portal/issue-code",
            {"issued_by": "Mike Diegel", "verbs": "append",
             "target_prefixes": "audit/"})
        result = agent.PORTAL.verify_code(issued["code"],
                                          client_id="phone")
        status, data, _ = self.request(
            "POST", "/api/signers/enroll-x509",
            self.x509_payload(verbs="append,delete"), token=None,
            headers={"X-Pulpo-Enrollment-Session":
                     result["enrollment_session"]})
        self.assertEqual(status, 400)
        self.assertIn("ceiling", data["error"])


@unittest.skipUnless(HAVE_CRYPTO, "cryptography extra absent")
class TestCli(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca, cls.ca_key = helpers.make_ca()
        cls.leaf, cls.leaf_key = helpers.make_leaf(cls.ca, cls.ca_key)
        cls.crl = helpers.make_crl(cls.ca, cls.ca_key)

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "pulpo.cli", *args],
            cwd=ROOT, capture_output=True, text=True, timeout=60)

    def test_cli_enroll_list_verify_revoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "leaf.pem").write_bytes(helpers.pem_cert(self.leaf))
            (tmp / "ca.pem").write_bytes(helpers.pem_cert(self.ca))
            (tmp / "crl.pem").write_bytes(self.crl.public_bytes(
                serialization.Encoding.PEM))
            store = str(tmp / "store")
            result = self.run_cli(
                "signers", "enroll-x509", "--store", store,
                "--signer-id", "svc-1",
                "--leaf", str(tmp / "leaf.pem"),
                "--ca", str(tmp / "ca.pem"),
                "--crl", str(tmp / "crl.pem"),
                "--identity", helpers.IDENTITY,
                "--verb", "append", "--target-prefix", "audit/",
                "--enrolled-by", "Mike Diegel")
            self.assertEqual(result.returncode, 0, result.stdout
                             + result.stderr)
            self.assertIn("PASS: enrolled svc-1", result.stdout)
            result = self.run_cli("signers", "list", "--store", store)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn("svc-1", result.stdout)
            result = self.run_cli(
                "signers", "verify-store", "--store", store)
            self.assertEqual(result.returncode, 0, result.stdout)
            result = self.run_cli(
                "signers", "revoke", "--store", store, "svc-1",
                "--revoked-by", "Mike Diegel", "--reason", "rotated")
            self.assertEqual(result.returncode, 0, result.stdout)
            result = self.run_cli(
                "signers", "enroll-webauthn", "--store", store)
            self.assertEqual(result.returncode, 1)
            self.assertIn("Control Center", result.stdout)

    def test_cli_private_key_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            private_pem = self.leaf_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption())
            (tmp / "leaf.pem").write_bytes(private_pem)
            (tmp / "ca.pem").write_bytes(helpers.pem_cert(self.ca))
            result = self.run_cli(
                "signers", "enroll-x509", "--store", str(tmp / "store"),
                "--signer-id", "svc-1",
                "--leaf", str(tmp / "leaf.pem"),
                "--ca", str(tmp / "ca.pem"),
                "--identity", helpers.IDENTITY,
                "--verb", "append", "--revocation-mode", "none_explicit",
                "--enrolled-by", "Mike Diegel")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("private key",
                          (result.stdout + result.stderr).lower())


class TestStepupStaticWiring(unittest.TestCase):
    """CC authenticator enroll/revoke must wire step-up (2026-12-19).

    Bootstrap worked; second-operator enrollment was impossible
    because the static handler never sent authorizing_subject or a
    step-up token, and no revoke UI existed. These assertions pin
    the wiring the agent contract requires.
    """

    @classmethod
    def setUpClass(cls):
        cls.html = (ROOT / "installer" / "html-control-center" /
                    "static" / "index.html").read_text()

    def test_enroll_sends_authorizing_principal_and_token(self):
        self.assertIn('id="su-authorizing"', self.html)
        self.assertIn("authorizing_subject", self.html)
        self.assertIn(
            'stepupPrompt(authorizing,"enroll-signer",', self.html)
        self.assertIn('"stepup:"+subject', self.html)

    def test_identity_fields_autocomplete_off(self):
        # Lane 1: a cached subject name was silently reused and the
        # credential bound to it. Identity fields must not autofill.
        for fid in ("sx-id", "sx-by", "sx-identity", "sw-id", "sw-by",
                    "portal-by", "su-subject", "su-account",
                    "su-authorizing"):
            self.assertIn(f'id="{fid}"', self.html)
            field = self.html.split(f'id="{fid}"', 1)[1].split(">", 1)[0]
            self.assertIn('autocomplete="off"', field, fid)

    def test_identity_fields_cleared_after_enroll_success(self):
        self.assertIn(
            'clearIdentityFields(["sx-id","sx-by","sx-identity"])',
            self.html)
        self.assertIn('clearIdentityFields(["sw-id","sw-by"])', self.html)
        self.assertIn('clearIdentityFields(["portal-by"])', self.html)
        # Authenticator: authorizing/account clear at enroll start;
        # subject clears only after confirm PASS (confirm needs it).
        self.assertIn(
            'clearIdentityFields(["su-authorizing","su-account"])',
            self.html)
        self.assertIn(
            'clearIdentityFields(["su-subject","su-account",'
            '"su-authorizing"])', self.html)

    def test_ceremony_confirm_names_subject(self):
        self.assertIn("function confirmIdentity(action,subject,by)",
                      self.html)
        self.assertIn(
            'confirmIdentity("Enroll passkey signer",start.signer_id,',
            self.html)
        self.assertIn(
            'confirmIdentity("Enroll certificate signer",'
            "payload.signer_id,", self.html)
        self.assertIn(
            'confirmIdentity("Enroll authenticator",subject,authorizing)',
            self.html)
        self.assertIn("not a cached name", self.html)

    def test_revoke_button_wired_with_revoked_by_and_token(self):
        self.assertIn("data-su-revoke", self.html)
        self.assertIn('"/api/stepup/revoke"', self.html)
        self.assertIn("revoked_by:by", self.html)
        self.assertIn(
            'stepupPrompt(by,"revoke-signer",', self.html)


class TestStatusAlignmentStatic(unittest.TestCase):
    """Status lists share one fixed grid (2026-12-19).

    ACTIVE/PENDING/REVOKED and Revoke buttons were ragged inline
    text in the authenticator list; deployment lanes and the
    signer table had the same shape. Pin the shared grid classes
    and pill helper so rows cannot drift apart again.
    """

    @classmethod
    def setUpClass(cls):
        cls.html = (ROOT / "installer" / "html-control-center" /
                    "static" / "index.html").read_text()

    def test_fixed_grid_columns_and_pills(self):
        self.assertIn(".status-row{display:grid", self.html)
        self.assertIn(
            'grid-template-areas:"name pill detail action"', self.html)
        self.assertIn(".status-pill{", self.html)
        for cls in ("st-active", "st-pending", "st-revoked",
                    "st-wired", "st-off", "st-unknown"):
            self.assertIn("." + cls, self.html)
        self.assertIn("function statusPill(state)", self.html)

    def test_all_three_lists_use_the_grid(self):
        # Authenticator rows, deployment lanes, signer table.
        self.assertIn('class="status-row"', self.html)
        self.assertIn('class="status-row no-action"', self.html)
        self.assertIn('class="signer-table"', self.html)
        self.assertIn("statusPill(c.locked", self.html)
        self.assertIn("statusPill(lane.state)", self.html)
        self.assertIn("statusPill(sg.status)", self.html)
        self.assertIn('class="row-actions"', self.html)

    def test_responsive_narrow_stack(self):
        self.assertIn(
            'grid-template-areas:"name pill" "detail action"',
            self.html)


class TestWebAuthnTestSigner(CcBase):
    """CC test-signer assertion surface (Lane 1, 2026-12-19).

    Enrollment worked live; no assertion-verify surface existed.
    Synthetic authenticator only; no live ceremony claimed.
    """

    def setUp(self):
        super().setUp()
        import time as _time
        self.auth = helpers.SyntheticAuthenticator()
        credential = helpers.enroll_credential(self.auth)
        now = _time.time_ns()
        store = agent.SIGNERS._store()
        store.enroll_webauthn(
            signer_id="mike-hello", credential=credential,
            bounds=helpers.BOUNDS,
            validity={"not_before_ns": now - 1_000_000_000,
                      "not_after_ns": now + 86400_000_000_000},
            enrolled_by="spike")

    def _options(self, subject="mike-hello"):
        return self.request(
            "POST", "/api/signers/webauthn/test-options",
            {"signer_id": "mike-hello", "subject": subject})

    def _assertion(self, options, flags=0x05, sign_count=6):
        import base64 as _b64
        challenge = _b64.urlsafe_b64decode(
            options["challenge"] + "=" * (-len(options["challenge"]) % 4))
        envelope = json.loads(bytes.fromhex(
            self.auth.assertion_envelope(
                flags=flags, sign_count=sign_count,
                challenge=challenge)).decode())
        return envelope

    def test_assertion_pass_and_counter_recorded(self):
        status, data, _ = self._options()
        self.assertEqual(status, 200, data)
        self.assertEqual(
            data["options"]["userVerification"], "required")
        envelope = self._assertion(data["options"])
        status, data, _ = self.request(
            "POST", "/api/signers/webauthn/test-verify",
            {"pending_id": data["pending_id"], **envelope})
        self.assertEqual(status, 200, data)
        self.assertEqual(data["verdict"], "PASS", data)
        store = agent.SIGNERS._store().load()
        self.assertEqual(
            store.counter_for(envelope["credential_id"]), 6)

    def test_wrong_subject_refused_before_ceremony(self):
        status, data, _ = self._options(subject="lane0-nobody")
        self.assertNotEqual(status, 200)
        self.assertIn("wrong subject", json.dumps(data))

    def test_uv_absent_refused(self):
        status, data, _ = self._options()
        envelope = self._assertion(data["options"], flags=0x01)
        status, data, _ = self.request(
            "POST", "/api/signers/webauthn/test-verify",
            {"pending_id": data["pending_id"], **envelope})
        self.assertEqual(data["verdict"], "REFUSED", data)

    def test_counter_regression_and_replay_refused(self):
        status, data, _ = self._options()
        envelope = self._assertion(data["options"], sign_count=6)
        body = {"pending_id": data["pending_id"], **envelope}
        status, data, _ = self.request(
            "POST", "/api/signers/webauthn/test-verify", body)
        self.assertEqual(data["verdict"], "PASS", data)
        # Replayed pending ceremony: single-use, refused.
        status, data, _ = self.request(
            "POST", "/api/signers/webauthn/test-verify", body)
        self.assertNotEqual(status, 200)
        self.assertIn("already used", json.dumps(data))
        # Fresh ceremony, regressed counter: REFUSED.
        status, data, _ = self._options()
        envelope = self._assertion(data["options"], sign_count=6)
        status, data, _ = self.request(
            "POST", "/api/signers/webauthn/test-verify",
            {"pending_id": data["pending_id"], **envelope})
        self.assertEqual(data["verdict"], "REFUSED", data)

    def test_static_wiring(self):
        html = (ROOT / "installer" / "html-control-center" /
                "static" / "index.html").read_text()
        self.assertIn("data-test-signer", html)
        self.assertIn("navigator.credentials.get", html)
        self.assertIn("/api/signers/webauthn/test-options", html)
        self.assertIn("/api/signers/webauthn/test-verify", html)


class TestSignersCopyCleanup(unittest.TestCase):
    """Signers page copy: short lines, boundaries expandable (2026-12-19).

    Mike: the paragraphs were too long. Honest limits stay on the
    page, one click down -- never deleted.
    """

    @classmethod
    def setUpClass(cls):
        cls.html = (ROOT / "installer" / "html-control-center" /
                    "static" / "index.html").read_text()
        start = cls.html.index('id="view-signers"')
        end = cls.html.index('id="view-settings"')
        cls.view = cls.html[start:end]

    def test_short_lines_up_front(self):
        for line in (
                "Enrollment grants nothing. The permit gate decides "
                "every act.",
                "Public certificates only. Private keys stay in your "
                "CA, HSM, or device.",
                "Unlock stays on your device. Pulpo never sees "
                "fingerprint, face, or template.",
                "Setup network only. One-time code, then finish on "
                "this trusted page.",
                "One config file. A lane that cannot build denies.",
                "It never signs or grants authority."):
            self.assertIn(line, self.view)

    def test_boundaries_expandable_not_deleted(self):
        self.assertGreaterEqual(
            self.view.count('<details class="boundaries">'), 6)
        for limit in (
                "UV proves unlock happened, not which method.",
                "A private key is refused by name.",
                "The portal takes no certificates, keys, or "
                "fingerprints.",
                "The permit remains the authority boundary.",
                "30-second window",
                "Pulpo then holds no secret.",
                "Signer lane stays off until deployment enables it."):
            self.assertIn(limit, self.view)

    def test_long_paragraphs_gone(self):
        for old in (
                "Durable signer enrollment. Public material",
                "A code from your authenticator app confirms",
                "For the setup network only: issue a one-time code",
                "Assembled from the one deployment config file",
                "existing active authenticator — required once one "
                "is enrolled"):
            self.assertNotIn(old, self.html)


if __name__ == "__main__":
    unittest.main()
