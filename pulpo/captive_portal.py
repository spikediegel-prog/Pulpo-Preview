"""Captive-portal front door for signer enrollment (Mike, 2026-12-17).

Hotel-WiFi discoverability for the appliance: connect to the setup
network, the portal page pops up, enter the one-time code shown on
the box, then finish enrollment on the trusted Control Center
origin. The portal is a front door, not the vault:

* Disabled by default. Portal mode is explicitly enabled by the
  deployment, which also wires the dedicated setup network
  (setup SSID / second NIC / setup VLAN). This layer is the HTTP
  surface + detection-probe responses only -- it never reconfigures
  host networking (no iptables/dnsmasq/hostapd), never DNS-hijacks a
  general LAN, and refuses wildcard binds.
* Unauthenticated surface is minimal and read-only: box name, setup
  state, store-health verdict class. No signer list, no
  fingerprints, no config, no PEM, no WebAuthn ceremony -- a raw
  portal origin cannot run a passkey ceremony anyway (trusted HTTPS
  origin / RP ID required, mini-browsers block it), and the page
  says so in plain words.
* Physical-presence one-time code: issued through the authenticated
  Control Center / console surface, short TTL, single-use,
  attempt-limited, hashed at rest, constant-time compare. A correct
  code mints a short-lived enroll-only session bound to a bounds
  ceiling set by the operator; the session cannot list signers,
  cannot revoke, cannot widen bounds.
* Lifecycle: portal turns itself off after a completed enrollment
  handoff, code TTL expiry, or explicit disable. A revocation
  generation bump invalidates live sessions.

Enrollment itself still goes through signer_enrollment and the four
checks + permit gate decide every act. The portal grants nothing.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import secrets
import threading
import time
from typing import Optional

from .signer_adapters import Bounds
from .signer_enrollment import bounds_within_ceiling

PROBE_PATHS = (
    "/hotspot-detect.html",      # Apple
    "/library/test/success.html",  # Apple (older)
    "/generate_204",             # Android
    "/gen_204",                  # Android
    "/connecttest.txt",          # Windows
    "/ncsi.txt",                 # Windows
    "/canonical.html",           # Firefox
    "/success.txt",              # Firefox / misc
)
_CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
ENROLL_ACTIONS = ("enroll_x509", "enroll_webauthn", "start_enrollment")


class PortalError(ValueError):
    def __init__(self, reason: str, verdict: str = "FAIL"):
        super().__init__(reason)
        self.reason = reason
        self.verdict = verdict


def validate_setup_bind(address: str, *, explicitly_enabled: bool) -> str:
    """Refuse wildcard/production-posture binds for the portal."""
    if not explicitly_enabled:
        raise PortalError(
            "captive portal is disabled by default; deployment must "
            "explicitly enable portal mode on a dedicated setup "
            "network")
    if not address or address in ("0.0.0.0", "::", "*"):
        raise PortalError(
            "captive portal refuses wildcard bind: bind the setup "
            "interface address supplied by deployment, never every "
            "interface and never a production LAN")
    return address


class CaptivePortal:
    def __init__(self, *, box_name: str = "Pulpo",
                 trusted_origin: str = "http://localhost:8765",
                 setup_state=None, store_health=None,
                 generation=None, clock=None,
                 code_ttl_seconds: int = 600,
                 session_ttl_seconds: int = 900,
                 max_code_attempts: int = 5,
                 rate_limit_per_minute: int = 60):
        self.box_name = box_name
        self.trusted_origin = trusted_origin.rstrip("/")
        self._setup_state = setup_state or (lambda: "setup")
        self._store_health = store_health or (lambda: "UNKNOWN")
        self._generation = generation or (lambda: 0)
        self._clock = clock or time.time
        self.code_ttl_seconds = code_ttl_seconds
        self.session_ttl_seconds = session_ttl_seconds
        self.max_code_attempts = max_code_attempts
        self.rate_limit_per_minute = rate_limit_per_minute
        self._lock = threading.RLock()
        self._enabled = False
        self._code: Optional[dict] = None
        self._sessions: dict = {}
        self._hits: dict = {}

    # -- lifecycle ------------------------------------------------------
    @property
    def enabled(self) -> bool:
        with self._lock:
            self._expire_locked()
            return self._enabled

    def enable(self) -> dict:
        with self._lock:
            self._enabled = True
            return self.operator_status()

    def disable(self, reason: str = "disabled by operator") -> dict:
        with self._lock:
            self._enabled = False
            self._code = None
            self._sessions = {}
            return {**self.operator_status(), "detail": reason}

    def _expire_locked(self) -> None:
        now = self._clock()
        if self._code and now >= self._code["expires_at"]:
            self._code = None
            if not self._sessions:
                self._enabled = False
        expired = [token_hash for token_hash, session
                   in self._sessions.items()
                   if now >= session["expires_at"]
                   or session["generation"] != self._generation()]
        for token_hash in expired:
            del self._sessions[token_hash]
        if expired and not self._sessions and self._code is None:
            self._enabled = False

    def operator_status(self) -> dict:
        """Authenticated-surface status (never served unauthenticated
        beyond the verdict class in public_status)."""
        with self._lock:
            self._expire_locked()
            return {
                "enabled": self._enabled,
                "code_active": self._code is not None,
                "code_expires_at": (self._code or {}).get("expires_at"),
                "code_attempts_left": (
                    max(0, self.max_code_attempts
                        - self._code["attempts"])
                    if self._code else 0),
                "live_sessions": len(self._sessions),
                "trusted_origin": self.trusted_origin,
                "boundary": (
                    "portal HTTP surface only; deployment wires the "
                    "dedicated setup network; no host network "
                    "reconfiguration, no DNS hijack of a general LAN"),
            }

    def public_status(self) -> dict:
        """Everything an unauthenticated setup-network client may see."""
        return {
            "box_name": self.box_name,
            "setup_state": self._setup_state(),
            "store_health": self._store_health(),
            "portal_enabled": self.enabled,
        }

    # -- rate limiting ----------------------------------------------------
    def _rate_limited(self, client_id: str) -> bool:
        now = self._clock()
        with self._lock:
            hits = [t for t in self._hits.get(client_id, [])
                    if now - t < 60]
            hits.append(now)
            self._hits[client_id] = hits[-200:]
            return len(hits) > self.rate_limit_per_minute

    # -- one-time code ------------------------------------------------------
    def issue_code(self, *, issued_by: str,
                   ceiling: Optional[Bounds] = None) -> dict:
        """Operator/console surface only. Plaintext returned once."""
        if not issued_by or not str(issued_by).strip():
            raise PortalError("code issuer must be a named human")
        with self._lock:
            self._enabled = True
            raw = "".join(secrets.choice(_CODE_ALPHABET)
                          for _ in range(8))
            code = f"{raw[:4]}-{raw[4:]}"
            salt = secrets.token_hex(16)
            self._code = {
                "salt": salt,
                "hash": self._code_hash(salt, raw),
                "expires_at": self._clock() + self.code_ttl_seconds,
                "attempts": 0,
                "issued_by": str(issued_by).strip(),
                "ceiling": ceiling,
                "generation": self._generation(),
            }
            self._sessions = {}
            return {
                "code": code,
                "expires_at": self._code["expires_at"],
                "ttl_seconds": self.code_ttl_seconds,
                "detail": (
                    "Show this code on the box console/display. It is "
                    "single-use and proves physical presence; it is "
                    "not a password and grants no authority by itself."),
            }

    @staticmethod
    def _code_hash(salt: str, raw_code: str) -> str:
        return hashlib.sha256(
            f"{salt}:{raw_code}".encode()).hexdigest()

    @staticmethod
    def _normalize_code(code: str) -> str:
        return "".join(ch for ch in str(code).upper()
                       if ch.isalnum())

    def verify_code(self, code: str, *, client_id: str = "unknown") -> dict:
        with self._lock:
            self._expire_locked()
            if not self._enabled or self._code is None:
                raise PortalError(
                    "portal is off or no code is active; ask the "
                    "operator to issue a fresh code on the box",
                    verdict="UNKNOWN")
            if self._rate_limited(client_id):
                raise PortalError(
                    "too many portal requests; wait a minute",
                    verdict="UNKNOWN")
            record = self._code
            if record["attempts"] >= self.max_code_attempts:
                self._code = None
                self._enabled = False
                raise PortalError(
                    "code locked after too many attempts; portal off, "
                    "operator must issue a fresh code")
            candidate = self._code_hash(
                record["salt"], self._normalize_code(code))
            if not hmac.compare_digest(candidate, record["hash"]):
                record["attempts"] += 1
                left = self.max_code_attempts - record["attempts"]
                if left <= 0:
                    self._code = None
                    self._enabled = False
                    raise PortalError(
                        "code locked after too many attempts; portal "
                        "off, operator must issue a fresh code")
                raise PortalError(
                    f"code does not match; {left} attempt(s) left")
            if record["generation"] != self._generation():
                self._code = None
                raise PortalError(
                    "code issued under an older revocation generation; "
                    "operator must issue a fresh code",
                    verdict="UNKNOWN")
            # Single-use: burn the code before minting the session.
            ceiling = record["ceiling"]
            issued_by = record["issued_by"]
            self._code = None
            token = secrets.token_urlsafe(32)
            token_hash = hashlib.sha256(token.encode()).hexdigest()
            session = {
                "scope": "enroll-only",
                "ceiling": ceiling,
                "issued_by": issued_by,
                "generation": self._generation(),
                "expires_at": self._clock() + self.session_ttl_seconds,
                "completed": False,
            }
            self._sessions[token_hash] = session
            return {
                "enrollment_session": token,
                "scope": "enroll-only",
                "expires_at": session["expires_at"],
                "trusted_origin": self.trusted_origin,
                "detail": (
                    "Code accepted. Finish enrollment on the trusted "
                    "Control Center page; this portal never takes "
                    "certificates, keys, or fingerprints."),
            }

    # -- enrollment sessions ------------------------------------------------
    def _session(self, token: str) -> Optional[dict]:
        if not token:
            return None
        with self._lock:
            self._expire_locked()
            token_hash = hashlib.sha256(str(token).encode()).hexdigest()
            session = self._sessions.get(token_hash)
            if session is None or session["completed"]:
                return None
            return session

    def authorize(self, token: str, action: str,
                  bounds: Optional[Bounds] = None) -> dict:
        """Enroll-only, narrow-only session check for the CC surface."""
        session = self._session(token)
        if session is None:
            raise PortalError(
                "enrollment session unknown, expired, completed, or "
                "killed by a revocation generation bump",
                verdict="UNKNOWN")
        if action not in ENROLL_ACTIONS:
            raise PortalError(
                f"enrollment session is enroll-only; {action} refused "
                "(no signer list, no revoke, no widening)")
        ceiling = session.get("ceiling")
        if ceiling is not None and bounds is not None:
            widening = bounds_within_ceiling(bounds, ceiling)
            if widening:
                raise PortalError(
                    f"enrollment bounds widen past the operator "
                    f"ceiling: {widening}")
        return {"scope": "enroll-only", "issued_by": session["issued_by"],
                "expires_at": session["expires_at"]}

    def complete_session(self, token: str) -> dict:
        """Successful enrollment handoff: session spent, portal off."""
        with self._lock:
            session = self._session(token)
            if session is None:
                raise PortalError(
                    "enrollment session unknown or already spent",
                    verdict="UNKNOWN")
            session["completed"] = True
            self._sessions = {}
            self._code = None
            self._enabled = False
            return {"portal_enabled": False,
                    "detail": "enrollment complete; portal off"}

    # -- HTTP surface (pure responses; handler wiring in agent.py) ---------
    def probe_response(self, path: str, client_id: str = "unknown"):
        """(status, headers, body) for captive-portal detection probes.

        A redirect is what makes phones pop the portal. Probes leak
        nothing and accept no enrollment.
        """
        if path not in PROBE_PATHS:
            return None
        if not self.enabled:
            # Portal off: answer like an ordinary open network so
            # devices do not wedge in a captive state.
            if path in ("/generate_204", "/gen_204"):
                return 204, {}, b""
            if path == "/hotspot-detect.html" or \
                    path == "/library/test/success.html":
                return 200, {"Content-Type": "text/html"}, \
                    b"<HTML><HEAD><TITLE>Success</TITLE></HEAD>" \
                    b"<BODY>Success</BODY></HTML>"
            return 200, {"Content-Type": "text/plain"}, b"success"
        if self._rate_limited(client_id):
            return 429, {"Content-Type": "text/plain"}, b"slow down"
        return 302, {"Location": "/portal"}, b""

    def portal_page(self, message: str = "") -> bytes:
        status = self.public_status()
        box = html.escape(str(status["box_name"]))
        state = html.escape(str(status["setup_state"]))
        health = html.escape(str(status["store_health"]))
        note = (f'<p class="msg">{html.escape(message)}</p>'
                if message else "")
        page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{box} setup</title>
<style>
body{{margin:0;font-family:system-ui,sans-serif;background:#141118;
color:#f5f4f7;display:grid;place-items:center;min-height:100vh}}
main{{max-width:520px;width:calc(100vw - 32px);padding:28px 24px;
background:#1d1a24;border:1px solid #352d4d;border-radius:16px}}
h1{{font-size:22px;letter-spacing:.08em;margin:0 0 6px}}
.accent{{color:#39ff14}} .muted{{color:#b8b2c8;line-height:1.55}}
ol{{line-height:1.7;padding-left:22px}} label{{display:block;margin:16px 0 6px}}
input{{width:100%;box-sizing:border-box;padding:12px;border-radius:9px;
border:1px solid #352d4d;background:#141118;color:#f5f4f7;
font-size:18px;letter-spacing:.18em;text-transform:uppercase}}
button{{width:100%;margin-top:14px;padding:12px;border:0;border-radius:9px;
background:#39ff14;color:#101408;font-weight:700;font-size:16px}}
.msg{{border:1px solid #fbbf24;color:#fbbf24;border-radius:9px;
padding:10px 12px;line-height:1.5}}
@media (prefers-color-scheme: light){{
body{{background:#f7f2e9;color:#241f2e}}
main{{background:#fffaf0;border-color:#d8cdb8}}
input{{background:#fff;color:#241f2e;border-color:#d8cdb8}}
.muted{{color:#5c5468}}}}
</style></head><body><main>
<h1>{box} <span class="accent">setup</span></h1>
<p class="muted">State: {state} · enrollment store: {health}</p>
<ol>
<li>You connected to the setup network. Good — that is step one.</li>
<li>Enter the one-time code shown on the box.</li>
<li>Finish enrollment on the trusted Control Center page. Your
fingerprint or face unlock stays on your device; this portal never
takes certificates, keys, or fingerprints.</li>
</ol>
{note}
<form method="post" action="/portal/code">
<label for="code">One-time code from the box</label>
<input id="code" name="code" autocomplete="one-time-code"
 autocapitalize="characters" required>
<button type="submit">Continue to enrollment</button>
</form>
<p class="muted">No code on the box? Ask the operator to issue one
from the Control Center. This page cannot list signers, change
settings, or grant authority.</p>
</main></body></html>"""
        return page.encode()

    def handoff_page(self, session_token: str) -> bytes:
        # The session rides the fragment: fragments are not sent to
        # servers or written to access logs by browsers.
        target = (f"{self.trusted_origin}/?view=signers"
                  f"#enrollment_session={session_token}")
        safe = html.escape(target, quote=True)
        page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Continue enrollment</title>
<style>body{{margin:0;font-family:system-ui,sans-serif;background:#141118;
color:#f5f4f7;display:grid;place-items:center;min-height:100vh}}
main{{max-width:520px;width:calc(100vw - 32px);padding:28px 24px;
background:#1d1a24;border:1px solid #352d4d;border-radius:16px;
line-height:1.6}}a{{color:#39ff14;font-weight:700}}</style>
</head><body><main>
<h1>Code accepted</h1>
<p>Open the trusted Control Center page in your full browser to
finish enrollment. If this mini-browser cannot open it, copy the
link into your browser — the enrollment session in it is short-lived
and enroll-only.</p>
<p><a href="{safe}">Continue to enrollment</a></p>
</main></body></html>"""
        return page.encode()
