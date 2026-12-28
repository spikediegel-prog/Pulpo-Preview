"""OIDC sign-in for the Pulpo Control Center (prototype).

Enterprise front door: the customer's identity provider (Entra, Okta,
Google, ...) verifies the human; Pulpo verifies the ID token at the
seam and holds no passwords and no MFA secrets. Group membership maps
to a Control Center role (observer / operator / admin) that opens the
screen -- it never mints a permit and never becomes signer authority.

Stdlib only. RS256 ID tokens are verified with pure-Python RSA
PKCS#1 v1.5 (exact encoded-block comparison) against the provider
JWKS. Authorization code flow with PKCE (S256), state, and nonce.
Provider traffic is HTTPS-only (plain HTTP only to a loopback test
provider), with no redirects and no ambient proxy/CA environment --
the same trust policy as pulpo.transport, restated here because the
Control Center agent is stdlib-only and cannot import the package.
Sessions are server-side, in memory, with an HttpOnly cookie; logout
and expiry drop them.

Configuration (environment):
  PULPO_CC_OIDC_ISSUER        e.g. https://login.microsoftonline.com/<tenant>/v2.0
  PULPO_CC_OIDC_CLIENT_ID
  PULPO_CC_OIDC_CLIENT_SECRET (confidential client; PKCE still used)
  PULPO_CC_OIDC_REDIRECT_URI  e.g. https://pulpo.example.com/auth/callback
  PULPO_CC_OIDC_ROLE_GROUPS   JSON {"operator": ["group-id"], "admin": [...]}
                              or systemd-safe: operator:group1,group2;admin:group3
  PULPO_CC_OIDC_GROUPS_CLAIM  default "groups"
  PULPO_CC_OIDC_ALLOW_TOKEN   "1" keeps the install token as break-glass
                              alongside OIDC; default off when OIDC is on.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import secrets
import ssl
import time
import urllib.parse
import urllib.request
from pathlib import Path

SESSION_COOKIE = "pulpo_cc_session"
SESSION_TTL_S = 8 * 3600
PENDING_TTL_S = 600
_MAX_PROVIDER_RESPONSE_BYTES = 1_048_576
_AMBIENT_CA_VARS = (
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE")
# DER DigestInfo prefix for SHA-256 (RFC 8017).
_SHA256_DIGEST_INFO = bytes.fromhex(
    "3031300d060960864801650304020105000420")


def _b64url_decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class OidcError(Exception):
    """Sign-in refused; reason is safe to show, detail stays server-side."""


def _is_loopback_host(hostname: str | None) -> bool:
    if not hostname:
        return False
    if hostname.rstrip(".").lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def _is_secure_url(url: str) -> bool:
    """HTTPS, or plain HTTP only to a loopback test provider.

    The code, client secret, and ID token cross these URLs; a
    non-loopback cleartext endpoint is never a configuration this
    client will use, whether the operator or a discovery document
    supplied it.
    """
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return False
    if not parsed.hostname or parsed.username or parsed.password \
            or parsed.fragment:
        return False
    if parsed.scheme == "https":
        return True
    return parsed.scheme == "http" and _is_loopback_host(parsed.hostname)


def _require_secure_url(url: str, what: str) -> str:
    if not isinstance(url, str) or not _is_secure_url(url):
        raise OidcError(f"provider {what} refused: HTTPS required")
    return url


def _parse_role_groups(raw: str) -> dict:
    """JSON mapping, or systemd-safe 'operator:g1,g2;admin:g3'.

    systemd Environment= lines mangle unquoted JSON, which silently
    demoted every signed-in user to observer; the simple form survives
    systemd, env files, and shells unchanged. Malformed input yields
    no role groups (observer), never a guessed role.
    """
    raw = (raw or "").strip()
    if not raw:
        return {}
    if raw.startswith("{"):
        try:
            parsed = json.loads(raw)
        except ValueError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    out = {}
    for part in raw.split(";"):
        role, sep, groups = part.partition(":")
        role = role.strip()
        if not sep or role not in ("admin", "operator"):
            continue
        out[role] = [g.strip() for g in groups.split(",") if g.strip()]
    return out


class OidcConfig:
    def __init__(self, env=None):
        env = os.environ if env is None else env
        self.issuer = env.get("PULPO_CC_OIDC_ISSUER", "").rstrip("/")
        self.client_id = env.get("PULPO_CC_OIDC_CLIENT_ID", "")
        self.client_secret = env.get("PULPO_CC_OIDC_CLIENT_SECRET", "")
        self.redirect_uri = env.get("PULPO_CC_OIDC_REDIRECT_URI", "")
        self.groups_claim = env.get("PULPO_CC_OIDC_GROUPS_CLAIM", "groups")
        self.allow_token = env.get("PULPO_CC_OIDC_ALLOW_TOKEN", "") == "1"
        self.role_groups = _parse_role_groups(
            env.get("PULPO_CC_OIDC_ROLE_GROUPS", ""))

    @property
    def configured(self) -> bool:
        return bool(self.issuer and self.client_id and self.redirect_uri
                    and _is_secure_url(self.issuer)
                    and _is_secure_url(self.redirect_uri))

    def role_for(self, claims: dict) -> str:
        groups = claims.get(self.groups_claim) or []
        if not isinstance(groups, list):
            groups = [groups]
        for role in ("admin", "operator"):
            wanted = self.role_groups.get(role) or []
            if any(g in wanted for g in groups):
                return role
        return "observer"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _ssl_context() -> ssl.SSLContext:
    # Same trust policy as pulpo.transport: ambient CA/proxy/keylog
    # environment never silently re-points provider verification.
    # PULPO_CA_BUNDLE is the one explicit operator override.
    if os.environ.get("SSLKEYLOGFILE"):
        raise OidcError("sign-in unavailable: TLS key logging refused")
    configured = os.environ.get("PULPO_CA_BUNDLE")
    ambient = {name: os.environ[name] for name in _AMBIENT_CA_VARS
               if os.environ.get(name)}
    if ambient and not configured:
        raise OidcError("sign-in unavailable: ambient CA configuration")
    if configured:
        bundle = Path(configured).expanduser()
        if not bundle.is_absolute() or not bundle.is_file() \
                or any(value != configured for value in ambient.values()):
            raise OidcError("sign-in unavailable: CA bundle refused")
        return ssl.create_default_context(cafile=str(bundle))
    return ssl.create_default_context()


def _fetch_json(url: str, data: bytes | None = None,
                headers: dict | None = None) -> dict:
    _require_secure_url(url, "endpoint")
    req = urllib.request.Request(url, data=data, headers=headers or {})
    # Hand-assembled opener: no ambient proxies, no redirects (a
    # redirect could downgrade HTTPS or move the token exchange to a
    # host discovery never named), no file/ftp/data handlers.
    opener = urllib.request.OpenerDirector()
    for handler in (
            urllib.request.ProxyHandler({}),
            _NoRedirect(),
            urllib.request.HTTPHandler(),
            urllib.request.HTTPSHandler(context=_ssl_context()),
            urllib.request.HTTPDefaultErrorHandler(),
            urllib.request.HTTPErrorProcessor(),
            urllib.request.UnknownHandler()):
        opener.add_handler(handler)
    with opener.open(req, timeout=10) as resp:
        raw = resp.read(_MAX_PROVIDER_RESPONSE_BYTES + 1)
    if len(raw) > _MAX_PROVIDER_RESPONSE_BYTES:
        raise OidcError("provider response refused: too large")
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict):
        raise OidcError("provider response refused: not an object")
    return doc


class OidcClient:
    """One provider. fetcher is injectable for tests."""

    def __init__(self, config: OidcConfig, fetcher=None):
        self.config = config
        self._fetch = fetcher or _fetch_json
        self._discovery = None
        self._jwks = None
        self._pending: dict[str, dict] = {}   # state -> {nonce, verifier, exp}
        self._sessions: dict[str, dict] = {}  # session id -> session

    # -- discovery ------------------------------------------------------
    def _discover(self) -> dict:
        if self._discovery is None:
            _require_secure_url(self.config.issuer, "issuer")
            doc = self._fetch(
                self.config.issuer + "/.well-known/openid-configuration")
            if not isinstance(doc, dict) \
                    or doc.get("issuer", "").rstrip("/") != self.config.issuer:
                raise OidcError("provider issuer mismatch")
            # Discovery names where the code and client secret go;
            # every endpoint it names must clear the same bar as the
            # issuer, or a compromised/misconfigured document could
            # downgrade the exchange to cleartext.
            for field in ("authorization_endpoint", "token_endpoint",
                          "jwks_uri"):
                _require_secure_url(doc.get(field, ""), field)
            self._discovery = doc
        return self._discovery

    def _keys(self) -> list:
        if self._jwks is None:
            self._jwks = self._fetch(self._discover()["jwks_uri"]).get(
                "keys", [])
        return self._jwks

    # -- flow -----------------------------------------------------------
    def login_url(self) -> str:
        doc = self._discover()
        state = secrets.token_urlsafe(24)
        nonce = secrets.token_urlsafe(24)
        verifier = secrets.token_urlsafe(48)
        self._pending[state] = {
            "nonce": nonce, "verifier": verifier,
            "exp": time.time() + PENDING_TTL_S}
        params = {
            "response_type": "code",
            "client_id": self.config.client_id,
            "redirect_uri": self.config.redirect_uri,
            "scope": "openid profile email",
            "state": state,
            "nonce": nonce,
            "code_challenge": _b64url_encode(
                hashlib.sha256(verifier.encode("ascii")).digest()),
            "code_challenge_method": "S256",
        }
        return doc["authorization_endpoint"] + "?" + urllib.parse.urlencode(params)

    def handle_callback(self, query: dict) -> str:
        """Exchange the code, verify the ID token, return a session id."""
        code = (query.get("code") or [""])[0]
        state = (query.get("state") or [""])[0]
        pending = self._pending.pop(state, None)
        if not code or pending is None or pending["exp"] < time.time():
            raise OidcError("sign-in expired or state mismatch")
        doc = self._discover()
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.config.redirect_uri,
            "client_id": self.config.client_id,
            "code_verifier": pending["verifier"],
        }
        if self.config.client_secret:
            form["client_secret"] = self.config.client_secret
        tokens = self._fetch(
            doc["token_endpoint"],
            data=urllib.parse.urlencode(form).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        claims = self.verify_id_token(tokens.get("id_token", ""),
                                      pending["nonce"])
        session_id = secrets.token_urlsafe(32)
        self._sessions[session_id] = {
            "subject": claims.get("sub", ""),
            "name": claims.get("name") or claims.get("email") or "",
            "email": claims.get("email", ""),
            "role": self.config.role_for(claims),
            "issued_at": int(time.time()),
            "expires_at": int(time.time()) + SESSION_TTL_S,
        }
        return session_id

    # -- ID token verification ------------------------------------------
    def verify_id_token(self, token: str, nonce: str) -> dict:
        try:
            head_b64, body_b64, sig_b64 = token.split(".")
            header = json.loads(_b64url_decode(head_b64))
            claims = json.loads(_b64url_decode(body_b64))
            signature = _b64url_decode(sig_b64)
        except Exception:
            raise OidcError("malformed ID token") from None
        if not isinstance(header, dict) or header.get("alg") != "RS256":
            raise OidcError("ID token algorithm refused")
        key = next((k for k in self._keys()
                    if k.get("kid") == header.get("kid")
                    and k.get("kty") == "RSA"), None)
        if key is None:
            self._jwks = None  # provider may have rotated keys; refetch once
            key = next((k for k in self._keys()
                        if k.get("kid") == header.get("kid")
                        and k.get("kty") == "RSA"), None)
        if key is None:
            raise OidcError("ID token signing key unknown")
        try:
            n = int.from_bytes(_b64url_decode(key["n"]), "big")
            e = int.from_bytes(_b64url_decode(key["e"]), "big")
        except Exception:
            raise OidcError("ID token signing key refused") from None
        size = (n.bit_length() + 7) // 8
        # e=1 (or any even/tiny exponent) makes the "signature" the
        # block itself; a sub-1024-bit modulus is factorable. Neither
        # is a provider key this client will trust.
        if size < 128 or e < 3 or e % 2 == 0:
            raise OidcError("ID token signing key refused")
        if len(signature) != size:
            raise OidcError("ID token signature refused")
        block = pow(int.from_bytes(signature, "big"), e, n).to_bytes(size, "big")
        digest = hashlib.sha256(
            (head_b64 + "." + body_b64).encode("ascii")).digest()
        tail = _SHA256_DIGEST_INFO + digest
        # Exact PKCS#1 v1.5 block comparison. A prefix/suffix check
        # accepts arbitrary padding garbage between 00 01 and the
        # DigestInfo -- the lax-verifier shape behind classic RSA
        # signature forgeries. The whole block must match, byte for
        # byte, in constant time.
        if size < len(tail) + 11:
            raise OidcError("ID token signature refused")
        expected = (b"\x00\x01" + b"\xff" * (size - len(tail) - 3)
                    + b"\x00" + tail)
        if not secrets.compare_digest(block, expected):
            raise OidcError("ID token signature refused")
        now = time.time()
        if not isinstance(claims, dict) \
                or claims.get("iss", "").rstrip("/") != self.config.issuer:
            raise OidcError("ID token issuer refused")
        aud = claims.get("aud")
        if aud != self.config.client_id and self.config.client_id not in (
                aud if isinstance(aud, list) else []):
            raise OidcError("ID token audience refused")
        azp = claims.get("azp")
        if azp is not None and azp != self.config.client_id:
            raise OidcError("ID token audience refused")
        if isinstance(aud, list) and len(aud) > 1 and azp is None:
            raise OidcError("ID token audience refused")
        for field in ("exp", "iat", "nbf"):
            value = claims.get(field)
            if value is not None and (isinstance(value, bool)
                                      or not isinstance(value, (int, float))):
                raise OidcError("ID token expired")
        if claims.get("exp", 0) < now or claims.get("iat", now) > now + 300 \
                or claims.get("nbf", 0) > now + 300:
            raise OidcError("ID token expired")
        if claims.get("nonce") != nonce:
            raise OidcError("ID token nonce mismatch")
        return claims

    # -- sessions ---------------------------------------------------------
    def session(self, session_id: str) -> dict | None:
        found = self._sessions.get(session_id or "")
        if found is None:
            return None
        if found["expires_at"] < time.time():
            del self._sessions[session_id]
            return None
        return found

    def logout(self, session_id: str) -> None:
        self._sessions.pop(session_id or "", None)
