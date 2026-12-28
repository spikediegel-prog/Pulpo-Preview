"""OIDC sign-in prototype tests: fake provider, real RS256 verify."""
import base64
import hashlib
import json
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]
                       / "installer" / "html-control-center"))
from oidc import OidcClient, OidcConfig, OidcError, _b64url_encode  # noqa: E402

# Test-only RSA key (1024-bit). Never a real credential.
_P = 10785463150478851431364394456710159776466004779127710507141856704829071944142554575922921688948095087961781021511051353850398690685501649499670437102588563
_Q = 8472547293342927013288838038998345548617727565112384641530892934444081594011627484193693093997922848852566895189332602670465989899962769078568426946950583
_N = _P * _Q
_E = 65537
_D = pow(_E, -1, (_P - 1) * (_Q - 1))
_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def _sign(claims, kid="test-key"):
    head = _b64url_encode(json.dumps(
        {"alg": "RS256", "kid": kid, "typ": "JWT"}).encode())
    body = _b64url_encode(json.dumps(claims).encode())
    digest = hashlib.sha256((head + "." + body).encode()).digest()
    tail = _DIGEST_INFO + digest
    size = (_N.bit_length() + 7) // 8
    block = b"\x00\x01" + b"\xff" * (size - len(tail) - 3) + b"\x00" + tail
    sig = pow(int.from_bytes(block, "big"), _D, _N).to_bytes(size, "big")
    return head + "." + body + "." + _b64url_encode(sig)


def _client(groups=None, **claim_overrides):
    env = {
        "PULPO_CC_OIDC_ISSUER": "https://idp.example.com",
        "PULPO_CC_OIDC_CLIENT_ID": "pulpo-cc",
        "PULPO_CC_OIDC_REDIRECT_URI": "https://pulpo.example.com/auth/callback",
        "PULPO_CC_OIDC_ROLE_GROUPS": json.dumps(
            {"operator": ["ops"], "admin": ["admins"]}),
    }
    holder = {}

    def fetcher(url, data=None, headers=None):
        if url.endswith("/.well-known/openid-configuration"):
            return {"issuer": "https://idp.example.com",
                    "authorization_endpoint": "https://idp.example.com/auth",
                    "token_endpoint": "https://idp.example.com/token",
                    "jwks_uri": "https://idp.example.com/jwks"}
        if url.endswith("/jwks"):
            return {"keys": [{"kty": "RSA", "kid": "test-key",
                              "n": _b64url_encode(_N.to_bytes(
                                  (_N.bit_length() + 7) // 8, "big")),
                              "e": _b64url_encode(_E.to_bytes(3, "big"))}]}
        if url.endswith("/token"):
            claims = {
                "iss": "https://idp.example.com", "aud": "pulpo-cc",
                "sub": "user-1", "name": "Ada Operator",
                "email": "ada@example.com",
                "groups": groups if groups is not None else ["ops"],
                "nonce": holder["nonce"],
                "iat": int(time.time()), "exp": int(time.time()) + 600,
            }
            claims.update(claim_overrides)
            return {"id_token": _sign(claims)}
        raise AssertionError(url)

    client = OidcClient(OidcConfig(env), fetcher=fetcher)
    return client, holder


def _login(client, holder):
    url = client.login_url()
    from urllib.parse import urlparse, parse_qs
    q = parse_qs(urlparse(url).query)
    holder["nonce"] = q["nonce"][0]
    assert q["code_challenge_method"] == ["S256"]
    return client.handle_callback(
        {"code": ["code-1"], "state": [q["state"][0]]})


class OidcPrototypeTests(unittest.TestCase):
    def test_operator_group_maps_to_operator_session(self):
        client, holder = _client()
        session = client.session(_login(client, holder))
        self.assertEqual(session["role"], "operator")
        self.assertEqual(session["name"], "Ada Operator")

    def test_no_group_is_observer_and_admin_wins(self):
        client, holder = _client(groups=[])
        self.assertEqual(client.session(_login(client, holder))["role"],
                         "observer")
        client, holder = _client(groups=["ops", "admins"])
        self.assertEqual(client.session(_login(client, holder))["role"],
                         "admin")

    def test_wrong_nonce_refused(self):
        client, holder = _client(nonce="attacker-nonce")
        with self.assertRaises(OidcError):
            _login(client, holder)

    def test_expired_and_wrong_audience_refused(self):
        client, holder = _client(exp=int(time.time()) - 10)
        with self.assertRaises(OidcError):
            _login(client, holder)
        client, holder = _client(aud="someone-else")
        with self.assertRaises(OidcError):
            _login(client, holder)

    def test_state_replay_refused(self):
        client, holder = _client()
        url = client.login_url()
        from urllib.parse import urlparse, parse_qs
        q = parse_qs(urlparse(url).query)
        holder["nonce"] = q["nonce"][0]
        client.handle_callback({"code": ["c"], "state": [q["state"][0]]})
        with self.assertRaises(OidcError):
            client.handle_callback({"code": ["c"], "state": [q["state"][0]]})

    def test_logout_drops_session(self):
        client, holder = _client()
        sid = _login(client, holder)
        client.logout(sid)
        self.assertIsNone(client.session(sid))

    def test_nonstandard_pkcs1_padding_refused(self):
        # A block padded with garbage instead of 0xFF -- correctly
        # signed with the test key, so only exact-block comparison
        # refuses it. A prefix/suffix check accepted this shape.
        claims = {
            "iss": "https://idp.example.com", "aud": "pulpo-cc",
            "sub": "user-1", "groups": ["admins"], "nonce": "n1",
            "iat": int(time.time()), "exp": int(time.time()) + 600,
        }
        head = _b64url_encode(json.dumps(
            {"alg": "RS256", "kid": "test-key", "typ": "JWT"}).encode())
        body = _b64url_encode(json.dumps(claims).encode())
        tail = _DIGEST_INFO + hashlib.sha256(
            (head + "." + body).encode()).digest()
        size = (_N.bit_length() + 7) // 8
        block = (b"\x00\x01" + b"\x42" * (size - len(tail) - 3)
                 + b"\x00" + tail)
        sig = pow(int.from_bytes(block, "big"), _D, _N).to_bytes(size, "big")
        client, _holder = _client()
        with self.assertRaises(OidcError):
            client.verify_id_token(
                head + "." + body + "." + _b64url_encode(sig), "n1")

    def test_cleartext_nonloopback_provider_refused(self):
        base = {
            "PULPO_CC_OIDC_CLIENT_ID": "pulpo-cc",
            "PULPO_CC_OIDC_REDIRECT_URI":
                "https://pulpo.example.com/auth/callback",
        }
        cfg = OidcConfig(env={**base, "PULPO_CC_OIDC_ISSUER":
                              "http://idp.example.com"})
        self.assertFalse(cfg.configured)
        # Loopback HTTP is the local test provider shape; it stays.
        cfg = OidcConfig(env={**base, "PULPO_CC_OIDC_ISSUER":
                              "http://127.0.0.1:8899"})
        self.assertTrue(cfg.configured)
        # A discovery document may not downgrade the token exchange.
        env = {**base, "PULPO_CC_OIDC_ISSUER": "https://idp.example.com"}

        def fetcher(url, data=None, headers=None):
            return {"issuer": "https://idp.example.com",
                    "authorization_endpoint": "https://idp.example.com/auth",
                    "token_endpoint": "http://idp.example.com/token",
                    "jwks_uri": "https://idp.example.com/jwks"}

        client = OidcClient(OidcConfig(env), fetcher=fetcher)
        with self.assertRaises(OidcError):
            client.login_url()

class RoleGroupsParsingTests(unittest.TestCase):
    def test_systemd_safe_form(self):
        cfg = OidcConfig(env={
            "PULPO_CC_OIDC_ROLE_GROUPS": "operator:pulpo-operators,ops;admin:pulpo-admins"})
        self.assertEqual(cfg.role_for({"groups": ["pulpo-operators"]}), "operator")
        self.assertEqual(cfg.role_for({"groups": ["pulpo-admins"]}), "admin")
        self.assertEqual(cfg.role_for({"groups": ["other"]}), "observer")

    def test_json_form_still_works_and_garbage_is_observer(self):
        cfg = OidcConfig(env={
            "PULPO_CC_OIDC_ROLE_GROUPS": '{"operator": ["g1"]}'})
        self.assertEqual(cfg.role_for({"groups": ["g1"]}), "operator")
        cfg = OidcConfig(env={"PULPO_CC_OIDC_ROLE_GROUPS": "{mangled"})
        self.assertEqual(cfg.role_for({"groups": ["g1"]}), "observer")


if __name__ == "__main__":
    unittest.main()
