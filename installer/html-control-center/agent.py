#!/usr/bin/env python3
"""Pulpo Control Center — agent service (prototype, 2026-12-12).

Architecture: a lean local agent serves a polished HTML frontend.
The frontend observes and requests; it decides nothing. Every
consequential action goes through Pulpo's permit gate — the HTML
is a client of Pulpo, never a bypass around it.

Security boundaries:
* Binds loopback only (127.0.0.1 / ::1 / localhost). Non-loopback
  bind is refused: token auth over cleartext HTTP is not offered.
* Per-install auth token, generated on first run, stored 0600 in
  the config directory. Every API call requires it.
* Observer posture inherited from the Qt Control Center, plus one
  narrow operator surface: durable signer enrollment (public
  material + bounds under a named human, token-authenticated,
  loopback only). Enrollment grants nothing by itself; this service
  holds no private key, no execution path, no canonical writer, and
  the signer lane stays flag-off until deployment enables it.
  Permit decisions shown here come from the real GovernanceKernel
  evaluate() path when Pulpo is importable.
* Captive-portal front door (disabled by default): detection probes
  + one-time physical-presence code on a deployment-wired setup
  network. The portal never takes certificates, keys, fingerprints,
  or WebAuthn ceremonies; enrollment finishes on this trusted
  origin. This layer never reconfigures host networking.

Settings persist with atomic writes (temp file + fsync + rename),
so a crash or reboot cannot lose them — the Dec 12 lesson.

Stdlib only. Run: python3 agent.py [--port 8765] [--pulpo-path DIR]
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import importlib.util
import json
import os
import secrets
import statistics
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))
try:
    from oidc import OidcClient, OidcConfig, OidcError, SESSION_COOKIE
except Exception:  # sign-in module absent: token-only, fail closed
    OidcClient = OidcConfig = OidcError = None
    SESSION_COOKIE = "pulpo_cc_session"
try:
    import alerts as _alerts
except Exception:  # alerts absent: report UNKNOWN, never quiet PASS
    _alerts = None
CONFIG_DIR = Path(os.environ.get(
    "PULPO_CC_HOME", Path.home() / ".config" / "pulpo-control-center-html"))
SETTINGS_PATH = CONFIG_DIR / "settings.json"
PROPOSALS_PATH = CONFIG_DIR / "gate-proposals.json"
MAX_BODY = 65536
MAX_SIGNER_BODY = 262144
MAX_PORTAL_BODY = 4096
TOKEN_PATH = CONFIG_DIR / "token"

# Settings transferred from the Qt Control Center (inventory 2026-12-12).
# Each entry: category, label, type, default (Qt default where one exists),
# options/range, gate flag. Settings flagged gate=True would change real
# system/governance-adjacent behavior (network, NTP, TLS, evidence storage,
# autostart): they are recorded as proposals requiring gate approval and are
# NEVER silently applied by this observer agent.
SETTINGS_SCHEMA = [
    # Performance — multicore is evidence workers; no GPU setting existed in Qt
    {"key":"evidence_workers","category":"Performance","label":"Evidence workers (multicore)","type":"int","default":0,"min":0,"max":16,
     "help":"0 = serial (recommended). 2 or more = parallel verify threads. Does not change authority."},
    # Appearance (Qt: control-center-display.json)
    {"key":"theme","category":"Appearance","label":"Color mode","type":"select","default":"Dark","options":["Light","Dark"],
     "help":"Qt default was Light. This page defaults to Dark. Your choice is saved."},
    {"key":"text_size","category":"Appearance","label":"Text size","type":"select","default":"Standard","options":["Standard","Large","Extra large"]},
    {"key":"table_spacing","category":"Appearance","label":"Table spacing","type":"select","default":"Comfortable","options":["Comfortable","Compact"]},
    # Observer / session
    {"key":"operator_name","category":"Observer","label":"Operator name","type":"text","default":"operator"},
    {"key":"refresh_seconds","category":"Observer","label":"Refresh interval (seconds)","type":"int","default":5,"min":2,"max":60},
    {"key":"show_demo_telemetry","category":"Observer","label":"Show demo telemetry (labeled)","type":"bool","default":True},
    {"key":"sextant_cadence","category":"Observer","label":"Sextant cadence","type":"select","default":"30 seconds","options":["Off","30 seconds","1 minute","5 minutes"]},
    {"key":"startup_page","category":"Session & startup","label":"Startup page","type":"select","default":"Overview",
     "options":["Overview","Connections","Sextant","System","Governance","Activity","Evidence","Apps","About"]},
    {"key":"login_autostart","category":"Session & startup","label":"Start Control Center when I log in","type":"bool","default":False,"gate":True,
     "help":"Writes a host autostart entry. Recorded as a proposal; gate approval required."},
    {"key":"offer_reopen","category":"Session & startup","label":"Offer automatic reopening on close","type":"bool","default":False},
    {"key":"restart_delay_seconds","category":"Session & startup","label":"Default restart delay (seconds)","type":"int","default":30,"min":1,"max":604800},
    # Sideband / telemetry (new with #228-#232; defaults from the bus)
    {"key":"sideband_coalesce_ms","category":"Sideband & telemetry","label":"Coalesce window (ms)","type":"int","default":2,"min":1,"max":1000,
     "help":"Window for keeping only the newest update (for example, hellos)."},
    {"key":"sideband_rate_limit","category":"Sideband & telemetry","label":"Rate-limit backstop (per topic /s)","type":"int","default":20000,"min":0,"max":1000000,
     "help":"Charged on arrival, before coalescing. 0 turns it off. Not recommended."},
    # Storage / evidence (Qt customer-config; gate-flagged)
    {"key":"storage_kind","category":"Storage & evidence","label":"Evidence store","type":"select","default":"external","options":["external","local"],"gate":True,
     "help":"External SAN/NAS recommended. Moving evidence requires gate approval."},
    {"key":"storage_path","category":"Storage & evidence","label":"Store path","type":"text","default":"","gate":True},
    {"key":"retention_hours","category":"Storage & evidence","label":"Local retention (hours, at least 24)","type":"int","default":24,"min":24,"max":720,"gate":True},
    {"key":"retention_percent","category":"Storage & evidence","label":"Local retention (% of disk, at least 10)","type":"int","default":10,"min":10,"max":100,"gate":True},
    {"key":"storage_acknowledged","category":"Storage & evidence","label":"I understand Pulpo is NOT responsible for my data, backups, or storage","type":"bool","default":False,"gate":True},
    # Security / access — customer configuration (gate-flagged, never applied here)
    {"key":"display_timezone","category":"Security & access","label":"Display timezone","type":"select","default":"Etc/UTC",
     "options":["Etc/UTC","America/Phoenix","America/Los_Angeles","America/Denver","America/Chicago","America/New_York","Europe/London","Europe/Berlin","Asia/Tokyo","Australia/Sydney"],
     "help":"Display only. The appliance stays on UTC."},
    {"key":"ntp_primary","category":"Security & access","label":"Primary NTP server","type":"text","default":"","gate":True,
     "help":"Clock source for evidence timestamps. Empty uses the system fallback."},
    {"key":"ntp_secondary","category":"Security & access","label":"Secondary NTP server","type":"text","default":"","gate":True},
    {"key":"network_mode","category":"Security & access","label":"Addressing","type":"select","default":"dhcp","options":["dhcp","static"],"gate":True},
    {"key":"static_address","category":"Security & access","label":"Static address (CIDR)","type":"text","default":"","gate":True},
    {"key":"static_gateway","category":"Security & access","label":"Static gateway (optional)","type":"text","default":"","gate":True,
     "help":"Empty means no default route and no internet."},
    {"key":"static_dns","category":"Security & access","label":"Static DNS servers","type":"text","default":"","gate":True,
     "help":"Up to 3 IPv4 addresses, separated by spaces or commas."},
]
SCHEMA_BY_KEY = {e["key"]: e for e in SETTINGS_SCHEMA}
DEFAULT_SETTINGS = {e["key"]: e["default"] for e in SETTINGS_SCHEMA}

def validate_settings(payload: dict) -> tuple[dict, dict, list]:
    """Return (applied, gate_proposals, errors). Gate-flagged changes are
    recorded as proposals, never applied by this observer."""
    current = load_settings()
    applied, proposals, errors = {}, {}, []
    for key, value in payload.items():
        spec = SCHEMA_BY_KEY.get(key)
        if spec is None:
            errors.append(f"unknown setting: {key}"); continue
        t = spec["type"]
        if t == "bool" and not isinstance(value, bool):
            errors.append(f"{key}: must be true/false"); continue
        if t == "int":
            if not isinstance(value, int) or isinstance(value, bool):
                errors.append(f"{key}: must be a whole number"); continue
            if value < spec.get("min", value) or value > spec.get("max", value):
                errors.append(f"{key}: must be {spec.get('min')}..{spec.get('max')}"); continue
        if t == "select" and value not in spec["options"]:
            errors.append(f"{key}: must be one of {spec['options']}"); continue
        if t == "text":
            if not isinstance(value, str) or len(value) > 4096 or ".." in value:
                errors.append(f"{key}: invalid text"); continue
            value = value.strip()
        if spec.get("gate") and value != current.get(key):
            proposals[key] = value
        else:
            applied[key] = value
    return applied, proposals, errors

# ---------------------------------------------------------------- settings

def atomic_write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = __import__("tempfile").mkstemp(
        dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)  # rename replaces symlink, never follows
        os.chmod(path, 0o600)
    except BaseException:
        try: os.unlink(tmp_name)
        except OSError: pass
        raise


def _valid_value(spec, value) -> bool:
    t = spec["type"]
    if t == "bool": return isinstance(value, bool)
    if t == "int":
        return (isinstance(value, int) and not isinstance(value, bool)
                and spec.get("min", value) <= value <= spec.get("max", value))
    if t == "select": return value in spec["options"]
    if t == "text":
        return isinstance(value, str) and len(value) <= 4096 and ".." not in value
    return False


def load_settings() -> dict:
    """Validated on load: unknown keys dropped, invalid/below-floor
    values fall back to defaults. File edits cannot bypass floors."""
    try:
        data = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return dict(DEFAULT_SETTINGS)
    if not isinstance(data, dict):
        return dict(DEFAULT_SETTINGS)
    merged = dict(DEFAULT_SETTINGS)
    for key, value in data.items():
        spec = SCHEMA_BY_KEY.get(key)
        if spec is not None and _valid_value(spec, value):
            merged[key] = value.strip() if spec["type"] == "text" else value
    return merged


def _live_bank_hash():
    """Live policy identity when the real kernel is bridged;
    None (UNKNOWN) otherwise -- never invented."""
    bridge = globals().get("BRIDGE")
    if getattr(bridge, "real", False) and getattr(bridge, "kernel", None):
        return bridge.kernel.policy_hash
    return None


def _act_hash(changes: dict) -> str:
    return hashlib.sha256(json.dumps(
        changes, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def record_proposals(proposals: dict, *, bank_hash=None,
                     generation=None) -> dict | None:
    """Persist gate proposals with a receipt id (F3), bound to the
    bank/policy identity and generation live at record time
    (drop-not-route-back, 2026-12-21). A bank flip / generation
    move kills a waiting proposal: it reads dropped, never
    rescued, migrated, or grandfathered. Unbound proposals
    (bank_hash/generation None -- no live identity available to
    this observer) are recorded as such and drop the moment a
    current identity is known and cannot match them."""
    if not proposals:
        return None
    try:
        existing = json.loads(PROPOSALS_PATH.read_text(encoding="utf-8"))
        if not isinstance(existing, list):
            existing = []
    except (OSError, ValueError):
        existing = []
    entry = {
        "receipt_id": "prop-" + secrets.token_hex(8),
        "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "changes": proposals,
        "act_hash": _act_hash(proposals),
        "bank_hash": bank_hash,
        "generation": generation,
        "status": "pending_gate_approval",
    }
    existing.append(entry)
    atomic_write_json(PROPOSALS_PATH, existing[-200:])
    return entry


def _proposal_live(entry, bank_hash, generation) -> bool:
    if not isinstance(entry, dict)             or entry.get("status") != "pending_gate_approval":
        return False
    # Identity known now: bound identity must match exactly.
    # Unbound or mismatched = dropped by the flip, not pending.
    if bank_hash is not None and entry.get("bank_hash") != bank_hash:
        return False
    if generation is not None and entry.get("generation") != generation:
        return False
    return True


def pending_proposals(*, bank_hash=None, generation=None) -> list:
    try:
        data = json.loads(PROPOSALS_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    return [e for e in data
            if _proposal_live(e, bank_hash, generation)]


def _sign_in_error_page(title, plain):
    return ("<!doctype html><html><head><meta charset=utf-8>"
            "<title>Pulpo sign-in</title><style>"
            "body{font-family:system-ui,sans-serif;background:#14101c;"
            "color:#e8e4f0;display:grid;place-items:center;height:100vh;margin:0}"
            ".card{max-width:26rem;padding:2rem;border:1px solid #3a3350;"
            "border-radius:12px;background:#1d1829}"
            "h1{font-size:1.25rem;margin:0 0 .75rem}p{line-height:1.5;color:#c9c2da}"
            "a{color:#39FF14}</style></head><body><div class=card>"
            f"<h1>{title}</h1><p>{plain}</p>"
            "<p><a href='/'>Back to Control Center</a> · "
            "<a href='/auth/login'>Try signing in again</a></p>"
            "</div></body></html>").encode()


def alerts_status() -> dict:
    """Flood + approver-health alerts. Observation only."""
    if _alerts is None:
        return {"verdict": "UNKNOWN", "alerts": [],
                "boundary": "alerts module unavailable"}
    try:
        data = json.loads(PROPOSALS_PATH.read_text(encoding="utf-8"))
    except FileNotFoundError:
        data = []
    except (OSError, ValueError):
        data = None
    if data is not None and not isinstance(data, list):
        data = None
    return _alerts.evaluate(data)


def drop_stale_proposals(*, bank_hash=None, generation=None) -> list:
    """Persist drops for waiting proposals killed by a bank flip /
    generation move. Internal record only (act hash, bank,
    generation, refusal class); nothing is routed back to the
    proposer. Fresh proposal or nothing."""
    try:
        data = json.loads(PROPOSALS_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    dropped = []
    for entry in data:
        if isinstance(entry, dict) \
                and entry.get("status") == "pending_gate_approval" \
                and not _proposal_live(entry, bank_hash, generation):
            entry["status"] = "dropped"
            entry["drop"] = {
                "act_hash": entry.get("act_hash") or _act_hash(
                    entry.get("changes") or {}),
                "bank_hash": entry.get("bank_hash"),
                "generation": entry.get("generation"),
                "refusal_class": "policy_changed",
            }
            dropped.append(entry)
    if dropped:
        atomic_write_json(PROPOSALS_PATH, data[-200:])
    return dropped


def load_or_create_token() -> str:
    try:
        token = TOKEN_PATH.read_text(encoding="utf-8").strip()
        if token:
            return token
    except OSError:
        pass
    token = secrets.token_urlsafe(32)
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = __import__("tempfile").mkstemp(
        dir=CONFIG_DIR, prefix="token.", suffix=".tmp")
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(token + "\n")
    os.replace(tmp_name, TOKEN_PATH)
    os.chmod(TOKEN_PATH, 0o600)
    return token

# ---------------------------------------------------------------- pulpo bridge

class PulpoBridge:
    """Real Pulpo where importable; labeled demo where it is not.

    Real: GovernanceKernel permit decisions, audit-chain verification
    throughput measured live on a synthetic chain.
    Demo: sideband telemetry (the local Preview clone predates the
    sideband modules), shaped exactly like SidebandBus.stats() and
    the hello/neighbor table so the contract is the real one.
    """

    def __init__(self, pulpo_path: str | None):
        self.real = False
        self.kernel = None
        self.engine_cls = None
        self.import_error = None
        candidates = [pulpo_path] if pulpo_path else []
        candidates += [
            str(Path.home() / "workspace/projects/pulpo-preview"),
            str(Path.home() / "pulpo-workspace"),
        ]
        for cand in candidates:
            if cand and (Path(cand) / "pulpo").is_dir():
                sys.path.insert(0, cand)
                break
        try:
            from pulpo import GovernanceKernel, Intent, Policy
            from pulpo.audit_parallel import AuditVerificationEngine
            from pulpo.authority import AuthorityTrust
            self._Intent = Intent
            # Prototype policy: real kernel, demo trust anchor. The pins
            # below are labeled demo in the Policy surface; a production
            # deployment pins its real authority/verifier/key/deployment.
            trust = AuthorityTrust(
                authority_id="authority:iron-ember",
                verifier_id="verifier:control-center",
                key_id="key:demo:v1",
                algorithm="ed25519",
                key_fingerprint=hashlib.sha256(
                    b"pulpo-control-center-demo-key").hexdigest(),
                deployment_id="deployment:prototype",
                max_approval_ttl_ns=10_000_000_000,
            )
            self.kernel = GovernanceKernel(Policy(
                allowed_actions=frozenset(
                    {"deploy", "file.read", "accountability.activate"}),
                max_cost=20,
                approval_actions=frozenset({"accountability.activate"}),
                authority_trust=trust,
            ))
            self.engine_cls = AuditVerificationEngine
            self.real = True
        except Exception as exc:  # fail closed: report, never fake
            self.import_error = f"{type(exc).__name__}: {exc}"
        self._lock = threading.Lock()
        self._activity: list[dict] = []
        self._seq = 0
        self._seed_activity()
        self._verify_cache: dict | None = None
        self._started = time.time()

    # -- permit activity (real kernel decisions) --
    def _seed_activity(self) -> None:
        scenarios = [
            ("operator", "deploy", "repo:allowed/service", 1),
            ("jarvis", "deploy", "repo:allowed/service", 5),
            ("jarvis", "buy", "vendor:parts", 999),
            ("builder", "file.read", "repo:allowed/README", 1),
            ("iron", "deploy", "repo:prod/database", 50),
            ("operator", "file.read", "evidence:chain/head", 1),
            ("builder", "deploy", "repo:allowed/api", 12),
            ("iron", "file.read", "repo:allowed/policy", 1),
            ("jarvis", "deploy", "repo:allowed/worker", 25),
        ]
        for principal, action, resource, cost in scenarios:
            self.evaluate(principal, action, resource, cost)

    def evaluate(self, principal, action, resource, cost) -> dict:
        with self._lock:
            self._seq += 1
            seq = self._seq
        if self.real:
            intent = self._Intent(principal, action, resource, cost=cost)
            decision = self.kernel.evaluate(intent)
            audit = self.kernel.audit[-1] if getattr(self.kernel, "audit", None) else {}
            entry = {
                "seq": seq,
                "principal": principal, "action": action,
                "resource": resource, "cost": cost,
                "outcome": decision.outcome, "reason": decision.reason,
                "permit_issued": decision.permit is not None,
                "approver": ("pinned authority — signed approval required, none presented"
                             if decision.outcome == "require_approval" else
                             "policy — no human approval required"),
                "intent_hash": getattr(decision, "intent_hash", None),
                "receipt_hash": audit.get("hash"),
                "policy_hash": (audit.get("payload") or {}).get("policy_hash"),
                "source": "real-kernel",
                "at": time.strftime("%H:%M:%S"),
                "at_iso": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            }
        else:
            entry = {
                "seq": seq,
                "principal": principal, "action": action,
                "resource": resource, "cost": cost,
                "outcome": "unknown", "reason": "kernel_unavailable",
                "permit_issued": False, "approver": "UNAVAILABLE",
                "intent_hash": None, "receipt_hash": None,
                "policy_hash": None, "source": "unavailable",
                "at": time.strftime("%H:%M:%S"),
                "at_iso": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            }
        with self._lock:
            self._activity.insert(0, entry)
            del self._activity[200:]
        return entry

    def gate(self, verdict="", action="", agent="") -> dict:
        rows = self.activity()
        summary = {"total": len(rows),
                   "allow": sum(r["outcome"] == "allow" for r in rows),
                   "deny": sum(r["outcome"] == "deny" for r in rows),
                   "source": "real-kernel" if self.real else "unavailable"}
        if verdict: rows = [r for r in rows if r["outcome"] == verdict]
        if action: rows = [r for r in rows if action.lower() in r["action"].lower()]
        if agent: rows = [r for r in rows if agent.lower() in r["principal"].lower()]
        return {"summary": summary, "decisions": rows,
                "note": "Real kernel decisions. Receipt hash is the kernel "
                        "audit-record hash. Nothing executed."}

    # Demo registry: scope/budget/health are not exposed by the local
    # kernel; last action + decision counts below are real, from activity.
    _AGENT_REGISTRY = [
        {"id": "jarvis", "name": "JARVIS", "scope": "deploy, file.read (repo:allowed/*)",
         "budget": 20, "health": "up"},
        {"id": "iron", "name": "Iron", "scope": "deploy, file.read (repo:allowed/*)",
         "budget": 20, "health": "up"},
        {"id": "builder", "name": "Builder", "scope": "file.read, deploy (repo:allowed/*)",
         "budget": 20, "health": "degrading"},
        {"id": "operator", "name": "Operator (human)", "scope": "all policy actions",
         "budget": 20, "health": "up"},
    ]

    def agents(self) -> dict:
        rows = self.activity()
        out = []
        for reg in self._AGENT_REGISTRY:
            mine = [r for r in rows if r["principal"] == reg["id"]]
            out.append({**reg,
                "decisions": len(mine),
                "allowed": sum(r["outcome"] == "allow" for r in mine),
                "denied": sum(r["outcome"] == "deny" for r in mine),
                "last_action": (f'{mine[0]["action"]} {mine[0]["resource"]} — '
                                f'{mine[0]["outcome"].upper()} at {mine[0]["at"]}'
                                if mine else "no decisions this session"),
                "registry_source": "demo", "activity_source": "real-kernel" if self.real else "unavailable"})
        return {"agents": out,
                "note": "Identity, scope, budget, and health are demo data; the local "
                        "kernel has no agent registry. Decision counts and last "
                        "action are real, from this session."}

    def evidence(self) -> dict:
        if not self.real:
            return {"verdict": "UNKNOWN", "source": "unavailable", "detail": self.import_error}
        # Integrity checks on a small real chain: tamper must be caught.
        def chain(n=2000):
            rows, prev = [], "0" * 64
            for i in range(n):
                payload = {"index": i}
                pj = json.dumps(payload, sort_keys=True, separators=(",", ":"))
                body = {"event": "event", "payload": payload,
                        "previous_hash": prev, "timestamp_ns": i + 1}
                d = hashlib.sha256(json.dumps(body, sort_keys=True,
                    separators=(",", ":")).encode()).hexdigest()
                rows.append(("event", pj, prev, i + 1, d)); prev = d
            return rows, prev
        rows, head = chain()
        eng = self.engine_cls(workers=6, cache_size=0)
        try:
            checks = []
            def check(name, mutated, expected):
                got = bool(eng.verify_rows(mutated))
                checks.append({"check": name, "expected": expected,
                               "actual": got, "pass": got == expected})
            check("valid chain verifies", list(rows), True)
            t = list(rows); t[500] = (t[500][0], '{"index":999999}', t[500][2], t[500][3], t[500][4])
            check("tampered payload caught", t, False)
            t = list(rows); t[500], t[501] = t[501], t[500]
            check("reordered rows caught", t, False)
            check("missing row caught", rows[:500] + rows[501:], False)
            check("duplicate row appended caught", rows + [rows[-1]], False)
        finally:
            eng.close()
        verdict = "PASS" if all(c["pass"] for c in checks) else "FAIL"
        return {"verdict": verdict, "source": "real-engine",
                "chain_records": len(rows), "chain_head": head,
                "integrity_checks": checks,
                "measured_at": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
                "conditions": "Test chain of 2,000 records on this machine. "
                              "Every tampered version must fail verification.",
                "kernel_audit_records": len(getattr(self.kernel, "audit", []) or []),
                "note": "Verify now measures speed. Export downloads a receipt "
                        "with the numbers, date, and conditions."}

    def activity(self) -> list[dict]:
        with self._lock:
            return list(self._activity)

    # -- audit verification (real engine, synthetic chain) --
    def verify_status(self, n: int = 100_000, runs: int = 3) -> dict:
        if self._verify_cache and time.time() - self._verify_cache["at"] < 60:
            return self._verify_cache["data"]
        if not self.real:
            return {"verdict": "UNKNOWN", "source": "unavailable",
                    "detail": self.import_error}
        rows, prev = [], "0" * 64
        for i in range(n):
            payload = {"index": i}
            pj = json.dumps(payload, sort_keys=True,
                            separators=(",", ":"))
            body = {"event": "event", "payload": payload,
                    "previous_hash": prev, "timestamp_ns": i + 1}
            digest = hashlib.sha256(json.dumps(
                body, sort_keys=True, separators=(",", ":")
            ).encode()).hexdigest()
            rows.append(("event", pj, prev, i + 1, digest))
            prev = digest
        eng = self.engine_cls(workers=6, cache_size=0)
        try:
            ok = eng.verify_rows(rows)  # prime
            times = []
            for _ in range(runs):
                t0 = time.perf_counter()
                ok = eng.verify_rows(rows) and ok
                times.append(time.perf_counter() - t0)
        finally:
            eng.close()
        mean = statistics.mean(times)
        data = {
            "verdict": "PASS" if ok else "FAIL",
            "source": "real-engine",
            "records": n, "runs": runs,
            "mean_seconds": round(mean, 4),
            "median_seconds": round(statistics.median(times), 4),
            "verified_per_second": round(n / mean),
            "chain_head": prev[:16],
            "measured_at": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
            "conditions": "Test chain on this machine, verified with six workers.",
        }
        self._verify_cache = {"at": time.time(), "data": data}
        return data

    # -- policy (real kernel policy; demo trust anchor, labeled) --
    def policy(self) -> dict:
        if not self.real:
            return {"verdict": "UNKNOWN", "source": "unavailable",
                    "detail": self.import_error}
        p = self.kernel.policy
        trust = p.authority_trust
        head = self.kernel.policy_head
        current = {
            "version": p.version,
            "policy_hash": self.kernel.policy_hash,
            "previous_policy_hash": p.previous_policy_hash,
            "policy_head": head,
            "head_note": ("Authenticated signed policy envelope head."
                          if head else
                          "No signed policy envelope in this prototype. Policy is "
                          "set at kernel start; its hash is the head. "
                          "Production loads a signed envelope."),
            "allowed_actions": sorted(p.allowed_actions),
            "approval_actions": sorted(p.approval_actions),
            "ceremony_actions": sorted(p.ceremony_actions),
            "provenance_required_actions": sorted(p.provenance_required_actions),
            "max_cost": p.max_cost,
            "permit_ttl_seconds": p.permit_ttl_ns / 1e9,
            "require_presenter_binding": p.require_presenter_binding,
            "agent_grants": len(p.agent_grants),
            "authority_trust": None if trust is None else {
                "authority_id": trust.authority_id,
                "verifier_id": trust.verifier_id,
                "key_id": trust.key_id,
                "algorithm": trust.algorithm,
                "key_fingerprint": trust.key_fingerprint,
                "deployment_id": trust.deployment_id,
                "max_approval_ttl_seconds": trust.max_approval_ttl_ns / 1e9,
                "trust_hash": trust.trust_hash,
                "schema": trust.schema,
            },
        }
        # Demo proposal: shown as a diff, never applied here.
        proposal = {
            "source": "demo",
            "title": "Proposal: require approval for production deploys",
            "diff": [
                {"field": "approval_actions",
                 "from": sorted(p.approval_actions),
                 "to": sorted(p.approval_actions | {"deploy"}),
                 "effect": "Every deploy would need signed approval from the "
                           "pinned authority before a permit is issued."},
                {"field": "max_cost", "from": p.max_cost, "to": 10,
                 "effect": "Cost limit per request halves. Anything above it "
                           "is denied."},
                {"field": "permit_ttl_seconds",
                 "from": p.permit_ttl_ns / 1e9, "to": 60,
                 "effect": "One-use permits expire in 60s instead of 300s, so a "
                           "stolen permit ages out faster."},
            ],
            "activation": "Activation goes through the gate only: a signed "
                          "policy envelope from the pinned authority, verified "
                          "by the kernel and recorded in evidence. This page "
                          "cannot apply it. There is no apply button, by design.",
        }
        return {"verdict": "PASS", "source": "real-kernel",
                "trust_source": "Demo trust anchor in the prototype policy",
                "current": current, "proposal": proposal,
                "note": "Policy and hash are read live from the kernel. Trust "
                        "IDs are a demo anchor, labeled as such."}

    # -- sensors (prototype/demo readings, Mike's doctrine 2026-12-12) --
    def sensors(self) -> dict:
        # Doctrine: sensors price decisions, the gate makes them, the
        # chain proves them. Readings below are prototype/demo values
        # shaped like the dispatch-sensor prototype (2026-12-12);
        # verdicts are swing / stop / UNKNOWN, never authority.
        return {
            "source": "demo",
            "doctrine": "Sensors price decisions, the gate makes them, "
                        "the chain proves them.",
            "note": "Prototype readings, labeled demo. Sensors observe only. "
                    "They cannot issue, widen, or spend a permit.",
            "readings": [
                {"sensor": "Exchange rate — verify dispatch",
                 "reading": "500,000 records in 1.79–1.83s, six workers",
                 "should_be": "1.7178s mean baseline",
                 "verdict": "stop",
                 "why": "Gain is inside run-to-run variance (0.62%). Acting "
                        "here would chase noise, not throughput."},
                {"sensor": "Regret — dispatch shape",
                 "reading": "grouped dispatch, width healthy",
                 "should_be": "no one-of-six-workers shape",
                 "verdict": "stop",
                 "why": "The December 11 slowdown shape is gone since the buffer "
                        "fix. Regret is zero."},
                {"sensor": "Starvation — coordinator",
                 "reading": "workers fed, depth idle-aware 1-3",
                 "should_be": "no coordinator-bound stalls",
                 "verdict": "stop",
                 "why": "The idle-aware pipeline holds its depth. No starvation "
                        "seen in bench testing."},
                {"sensor": "Margin — sideband flood",
                 "reading": "4.3379s under a coalesced flood",
                 "should_be": "1.7752s no-flood baseline",
                 "verdict": "swing",
                 "why": "A spinning producer still uses CPU in-process. Running "
                        "the bus in its own process is the structural fix. "
                        "The rate-dropped count proves the limit holds."},
                {"sensor": "Margin — hello staleness",
                 "reading": "not yet measured",
                 "should_be": "staleness << hold interval",
                 "verdict": "UNKNOWN",
                 "why": "Not measured yet. The sensor will not guess. "
                        "Measure first."},
            ],
        }

    # -- sideband telemetry (demo data, real contract shape) --
    def sideband(self) -> dict:
        t = time.time() - self._started
        published = int(t * 42)
        return {
            "source": "demo",
            "note": "Demo telemetry. The local Preview clone predates the "
                    "sideband modules. The data shape matches "
                    "SidebandBus.stats() and NeighborTable.",
            "bus": {
                "published": published,
                "dropped": int(published * 0.001),
                "coalesced": int(published * 0.37),
                "rate_dropped": 0,
                "rejected": 0,
                "subscriber_errors": 0,
                "queued": 3,
                "pending_coalesce": 1,
                "retained": 1024,
            },
            "flood_receipt": {
                "title": "Sideband flood test, before and after the fix",
                "date": "2026-12-12", "verdict": "PASS_WITH_BOUNDARIES",
                "baseline_seconds": 1.7752,
                "raw_flood_seconds": 2.3801,
                "coalesced_before_seconds": 6.7182,
                "coalesced_after_seconds": 4.3379,
                "rate_dropped": 5134832,
                "detail": "500,000 records verified, average of 5 runs. Before "
                          "the fix, a spinning producer sent 12.2 million "
                          "updates the limiter never saw. The limit is now "
                          "charged on arrival: 6.7182s down to 4.3379s, "
                          "with every drop counted. Producer spin remains "
                          "the caller's CPU. Running the bus in its own "
                          "process is the structural answer. Recorded on "
                          "test hardware. The counters above are demo data.",
            },
            "neighbors": [
                {"node": "pulpdev", "state": "up",
                 "capabilities": "verify,build", "load": 0.31,
                 "last_hello_s": 1.2},
                {"node": "beta", "state": "up",
                 "capabilities": "verify,bench", "load": 0.14,
                 "last_hello_s": 0.8},
                {"node": "madlab", "state": "degrading",
                 "capabilities": "verify", "load": 0.87,
                 "last_hello_s": 9.4},
            ],
        }


    # -- drift + accuracy monitors (Autonomous core/drift.py) --
    _drift_mod = None
    _drift_error = None

    def _load_drift(self):
        if self._drift_mod is not None or self._drift_error is not None:
            return self._drift_mod
        candidates = [
            os.environ.get("PULPO_AUTONOMOUS_PATH", ""),
            str(Path.home() / "workspace/projects/pulpo-autonomous"),
            str(Path.home() / "pulpo-workspace/pulpo-autonomous"),
            str(Path.home() / "pulpo-autonomous"),
        ]
        for cand in candidates:
            core = Path(cand) / "core" if cand else None
            if not core or not (core / "drift.py").is_file():
                continue
            try:
                pkg_spec = importlib.util.spec_from_loader(
                    "cc_autonomous", loader=None, is_package=True)
                pkg = importlib.util.module_from_spec(pkg_spec)
                pkg.__path__ = [str(core)]
                sys.modules["cc_autonomous"] = pkg
                for name in ("observation", "drift"):
                    spec = importlib.util.spec_from_file_location(
                        f"cc_autonomous.{name}", core / f"{name}.py")
                    mod = importlib.util.module_from_spec(spec)
                    sys.modules[f"cc_autonomous.{name}"] = mod
                    spec.loader.exec_module(mod)
                self._drift_mod = sys.modules["cc_autonomous.drift"]
                return self._drift_mod
            except Exception as exc:  # fail closed, stated plainly
                self._drift_error = f"{type(exc).__name__}: {exc}"
                return None
        self._drift_error = "Autonomous core/drift.py not found on this machine"
        return None

    def monitors(self) -> dict:
        drift = self._load_drift()
        if drift is None:
            return {"verdict": "UNKNOWN", "source": "unavailable",
                    "detail": self._drift_error, "heads": [],
                    "accuracy": [],
                    "note": "Drift evaluator unavailable. No readings "
                            "are shown rather than invented."}
        limits = drift.DriftLimits()
        # Demo heads, labeled. No live sensor feed reaches this page;
        # the evaluator and its limits are the real Autonomous code.
        samples = [
            drift.O2HeadSample(
                sensor_id="Head A (demo)", raw_o2_pct=20.88,
                drift_pct_per_hour=0.06, step_change_pct_per_minute=0.04,
                neighbor_median_pct=20.90, age_seconds=4,
                calibration_age_days=6, span_check_passed=True),
            drift.O2HeadSample(
                sensor_id="Head B (demo)", raw_o2_pct=20.61,
                drift_pct_per_hour=0.41, step_change_pct_per_minute=0.12,
                neighbor_median_pct=20.90, age_seconds=5,
                calibration_age_days=11, span_check_passed=True),
            drift.O2HeadSample(
                sensor_id="Head C (demo)", raw_o2_pct=21.42,
                drift_pct_per_hour=0.09, step_change_pct_per_minute=0.03,
                neighbor_median_pct=20.90, age_seconds=6,
                calibration_age_days=26, span_check_passed=False,
                accuracy_within_spec=False),
        ]
        heads, accuracy = [], []
        for s in samples:
            ev = drift.evaluate_sample(s, limits)
            heads.append({
                "sensor_id": s.sensor_id, "decision": ev.decision,
                "reasons": list(ev.reasons),
                "raw_o2_pct": s.raw_o2_pct,
                "drift_pct_per_hour": s.drift_pct_per_hour,
                "step_pct_per_minute": s.step_change_pct_per_minute,
                "neighbor_deviation_pct": (
                    round(ev.neighbor_deviation_pct, 3)
                    if ev.neighbor_deviation_pct is not None else None),
                "age_seconds": s.age_seconds,
                "calibration_age_days": s.calibration_age_days,
                "vote_counts_as_unknown": ev.vote_counts_as_unknown,
                "confidence": ev.confidence,
            })
            accuracy.append({
                "sensor_id": s.sensor_id,
                "error_vs_neighbors_pct": round(
                    s.raw_o2_pct - s.neighbor_median_pct, 3),
                "within_spec": s.accuracy_within_spec,
                "span_check": ("passed" if s.span_check_passed
                               else "failed"),
                "calibration_age_days": s.calibration_age_days,
                "calibration_max_age_days": limits.calibration_max_age_days,
                "status": ("within spec" if s.accuracy_within_spec
                           and s.span_check_passed
                           and s.calibration_age_days
                           <= limits.calibration_max_age_days
                           else "out of spec"),
            })
        return {
            "verdict": "PASS_WITH_BOUNDARIES",
            "source": "real evaluator, demo heads",
            "mode": drift.MODE_SHADOW_ADVISORY,
            "limits": {
                "rate_limit_pct_per_hour": limits.rate_limit_pct_per_hour,
                "step_limit_pct_per_minute": limits.step_limit_pct_per_minute,
                "max_neighbor_deviation_pct": limits.max_neighbor_deviation_pct,
                "max_reading_age_seconds": limits.max_reading_age_seconds,
                "calibration_max_age_days": limits.calibration_max_age_days,
                "low_o2_alarm_pct": limits.low_o2_alarm_pct,
                "normal_baseline_pct": limits.normal_baseline_pct,
            },
            "heads": heads,
            "o2_readings": [{
                "sensor_id": h["sensor_id"],
                "o2_pct": h["raw_o2_pct"],
                "drift_pct_per_hour": h["drift_pct_per_hour"],
                "neighbor_deviation_pct": h["neighbor_deviation_pct"],
                "calibration_age_days": h["calibration_age_days"],
                "calibration_max_age_days":
                    limits.calibration_max_age_days,
                "trust": h["decision"],
                "age_seconds": h["age_seconds"],
            } for h in heads],
            "o2_note": "Demo readings, labeled. No live mine sensors "
                    "feed this page. Should-be: normal baseline "
                    f"{limits.normal_baseline_pct}%, low O2 alarm "
                    f"{limits.low_o2_alarm_pct}%, drift at most "
                    f"{limits.rate_limit_pct_per_hour} %/hour, neighbor "
                    f"deviation at most "
                    f"{limits.max_neighbor_deviation_pct}%, calibration "
                    f"at most {limits.calibration_max_age_days} days old.",
            "accuracy": accuracy,
            "note": "Demo heads through the real Autonomous drift "
                    "evaluator. No live sensor feed reaches this page. "
                    "SHADOW_ADVISORY only: a suspect or untrusted head "
                    "counts as UNKNOWN in the vote. It authorizes "
                    "nothing and stops nothing.",
            "accuracy_note": "No separate accuracy module exists. "
                    "Accuracy is judged in the drift evaluator: within "
                    "spec, span check, and calibration age. Error is "
                    "against the neighbor median. Demo heads, labeled.",
        }

    # -- Spyglass (separate standalone app) --
    def spyglass(self) -> dict:
        candidates = [
            Path.home() / "pulpo-spyglass-app",
            Path.home() / "workspace/projects/pulpo-spyglass-app"
                          "/pulpo-spyglass-app-0.1.0",
            Path.home() / "pulpo-workspace/pulpo-spyglass-app",
        ]
        found = next((p for p in candidates
                      if (p / "spyglass_app/verifier.py").is_file()), None)
        import shutil
        binary = shutil.which("pulpo-spyglass")
        installed = bool(found or binary)
        return {
            "verdict": "INSTALLED" if installed else "NOT INSTALLED",
            "installed": installed,
            "version": "0.1.0" if found else None,
            "path": str(found) if found else binary,
            "verifier_present": bool(found),
            "cryptography_available":
                importlib.util.find_spec("cryptography") is not None,
            "last_result": "UNKNOWN",
            "outcomes": ["MATCH", "MISMATCH", "UNKNOWN/UNVERIFIABLE"],
            "note": "Spyglass is a separate local app. It compares a "
                    "signed transaction manifest with observed output. "
                    "Only MATCH makes release_allowed true, and that "
                    "is a precheck, not release authorization. It "
                    "never accepts a private key and cannot release "
                    "a transaction.",
            "run_note": "Runs standalone on loopback (its default port "
                    "is also 8765 — use a different port while Control "
                    "Center is up). No inspection has run inside "
                    "Control Center, so the last result is UNKNOWN.",
        }

    # -- Sextant (separate product; panel waits for install) --
    def sextant(self) -> dict:
        import shutil
        version = None
        for dist in ("sextant", "pulpo-sextant"):
            try:
                version = importlib.metadata.version(dist)
                break
            except importlib.metadata.PackageNotFoundError:
                continue
        binary = shutil.which("sextant")
        spec = importlib.util.find_spec("sextant")
        origin = getattr(spec, "origin", None) if spec else None
        # A source checkout in the workspace is not an install.
        importable = bool(origin) and "workspace/projects" not in origin
        installed = bool(version or binary or importable)
        settings = load_settings()
        # Sextant IS the drift + accuracy monitor: one product, one
        # surface. When it is absent the monitors are unavailable —
        # no demo readings stand in for an uninstalled product.
        monitors = self.monitors() if installed else None
        return {
            "verdict": "INSTALLED" if installed else "NOT INSTALLED",
            "installed": installed,
            "version": version,
            "binary": binary,
            "cadence_seconds": settings.get("sextant_cadence"),
            "readings": monitors,
            "monitors": monitors,
            "note": "Sextant is a separate product. It reports "
                    "accuracy and calibrated drift as recorded "
                    "signals only. It does not prove source "
                    "authenticity, correctness, or completeness.",
            "status_note": (
                "Installed. Drift and accuracy readings below."
                if installed else
                "Not installed on this machine. Drift and accuracy "
                "monitors are unavailable. No readings are shown "
                "rather than invented. This surface fills in when "
                "Sextant is installed. Sextant stays paused until "
                "it is tested with real data."),
        }

    def status(self) -> dict:
        return {
            "agent": "pulpo-control-center-html",
            "version": "0.1.0-prototype",
            "uptime_seconds": round(time.time() - self._started),
            "kernel": "real" if self.real else "unavailable",
            "import_error": ("kernel unavailable" if self.import_error else None),
            "posture": "watching only, plus signing-key enrollment — no private key, runs nothing, cannot change the record book",
            "loadavg": [round(x, 2) for x in os.getloadavg()],
            "cpu_count": os.cpu_count(),
        }


# ---------------------------------------------------------------- signers
class SignerService:
    """Durable enrollment operator surface. Grants nothing by itself.

    One code path: CLI, this API, and portal handoff all enroll
    through pulpo.signer_enrollment. Private key material refuses
    in the store layer; no form here accepts it.
    """

    def __init__(self, pulpo_path=None, store_dir=None,
                 rp_id=None, origin=None, port=8765):
        candidates = [pulpo_path] if pulpo_path else []
        candidates += [
            str(APP_DIR.parent.parent),
            str(Path.home() / "workspace/projects/pulpo-preview"),
            str(Path.home() / "pulpo-workspace"),
        ]
        for cand in candidates:
            if cand and (Path(cand) / "pulpo").is_dir() \
                    and cand not in sys.path:
                sys.path.insert(0, cand)
                break
        self.store_dir = Path(
            store_dir or os.environ.get("PULPO_SIGNER_STORE")
            or CONFIG_DIR / "signer-enrollment")
        self.rp_id = rp_id or os.environ.get(
            "PULPO_WEBAUTHN_RP_ID", "localhost")
        self.origin = origin or os.environ.get(
            "PULPO_WEBAUTHN_ORIGIN", f"http://localhost:{port}")
        self._pending = {}
        self._pending_test = {}
        self._lock = threading.RLock()
        self.import_error = None
        try:
            from pulpo import authenticator_stepup as stepup
            from pulpo import qr_code
            from pulpo import signer_enrollment as enrollment
            from pulpo.captive_portal import CaptivePortal
            from pulpo.signer_adapters import (
                Bounds, SignedAct, WebAuthnPolicy,
                enroll_webauthn_credential,
                webauthn_authentication_options,
                webauthn_registration_options)
            self._enrollment = enrollment
            self._stepup = stepup
            self._qr_code = qr_code
            self._Bounds = Bounds
            self._WebAuthnPolicy = WebAuthnPolicy
            self._enroll_webauthn = enroll_webauthn_credential
            self._registration_options = webauthn_registration_options
            self._authentication_options = \
                webauthn_authentication_options
            self._SignedAct = SignedAct
            self._CaptivePortal = CaptivePortal
        except Exception as exc:  # surface UNKNOWN, never invent
            self.import_error = str(exc)

    @property
    def available(self):
        return self.import_error is None

    def _store(self):
        return self._enrollment.SignerEnrollmentStore(self.store_dir)

    def _stepup_store(self):
        # Sibling store: step-up credentials are not signers and
        # never construct a signer registry entry.
        return self._stepup.AuthenticatorStepUpStore(
            self.store_dir.parent / "authenticator-stepup")

    @staticmethod
    def _stepup_action_hash(purpose, signer_id, subject, extra=""):
        import hashlib as _hl
        return _hl.sha256(
            f"{purpose}|{signer_id}|{subject}|{extra}".encode()
        ).hexdigest()

    def _require_stepup(self, payload, purpose, signer_id, principal,
                        extra=""):
        """Bind the authenticated principal to the step-up subject.

        Lifecycle examination 2026-12-17: the subject used to be
        caller-chosen (stepup_subject / enrolled_by / revoked_by)
        and step-up silently skipped when that subject had no
        credential -- an installation-token holder could name any
        human, skip MFA, and have evidence imply that human acted.
        Now: principal is required, a supplied stepup_subject must
        equal it, and once ANY operator credential is active the
        principal must be an enrolled operator presenting a token
        bound to this exact action. The off state is first-operator
        bootstrap only: no active credential anywhere."""
        if not principal or not str(principal).strip():
            raise ValueError(
                "named operator principal required "
                "(enrolled_by/revoked_by)")
        principal = str(principal)
        named = payload.get("stepup_subject")
        if named and str(named) != principal:
            raise ValueError(
                "step-up subject does not match the named operator "
                "principal; refusing caller-chosen subject")
        store = self._stepup_store()
        if not store.any_active():
            return  # first-operator bootstrap; nothing to step up to
        if not store.has_active(principal):
            raise ValueError(
                f"no active authenticator for operator "
                f"{principal!r} while other operators are enrolled; "
                "step-up subject must be an enrolled operator")
        store.consume_token(
            payload.get("stepup_token"), purpose=purpose,
            subject=principal,
            action_hash=self._stepup_action_hash(
                purpose, signer_id, principal, extra),
            generation=self.current_generation())

    def stepup_status(self):
        return self._stepup_store().reading()

    def stepup_enroll(self, payload):
        store = self._stepup_store()
        subject = payload.get("subject")
        if store.any_active():
            # Not bootstrap: enrolling another operator's
            # authenticator requires an existing operator's step-up,
            # bound to the new subject. An installation token alone
            # must not mint a new authenticated identity.
            self._require_stepup(
                payload, "enroll-signer", f"stepup:{subject}",
                payload.get("authorizing_subject"))
        result = store.enroll_totp(
            subject=subject,
            account=payload.get("account") or subject)
        # QR is the enrollment path; manual key is the fallback.
        # Rendering failure never fails enrollment -- it names the
        # boundary and the operator types the key instead. The SVG
        # encodes the secret: shown once, never stored or logged.
        try:
            result["qr_svg"] = self._qr_code.qr_svg(
                result["otpauth_uri"])
        except Exception as exc:
            result["qr_svg"] = None
            result["qr_boundary"] = (
                f"QR rendering unavailable ({exc}); "
                "type the manual key instead")
        if not store.any_active():
            result["boundary"] = (
                "first-operator bootstrap: no active authenticator "
                "existed; installation token + physical access are "
                "the bootstrap boundary, stated not hidden")
        return result

    def stepup_confirm(self, payload):
        return self._stepup_store().confirm_totp(
            subject=payload.get("subject"), code=payload.get("code"))

    def stepup_verify(self, payload):
        return self._stepup_store().verify_totp(
            subject=payload.get("subject"), code=payload.get("code"),
            purpose=payload.get("purpose"),
            action_hash=payload.get("action_hash"),
            generation=self.current_generation())

    def stepup_revoke(self, payload):
        store = self._stepup_store()
        subject = payload.get("subject")
        if subject and store.has_active(str(subject)):
            # Revoking an active authenticator is consequential:
            # requires step-up from an enrolled operator (self or
            # another), bound to this subject + reason. Otherwise
            # an installation-token holder could revoke every
            # operator and re-bootstrap as themselves. Pending
            # (unconfirmed) credentials may be cleaned up without
            # step-up -- narrowing only.
            self._require_stepup(
                payload, "revoke-signer", f"stepup:{subject}",
                payload.get("revoked_by"),
                extra=str(payload.get("reason") or ""))
        return store.revoke(
            subject=subject,
            revoked_by=payload.get("revoked_by"),
            reason=payload.get("reason"))

    def reading(self):
        if not self.available:
            return {"verdict": "UNKNOWN", "store_health": "UNKNOWN",
                    "detail": "signer enrollment unavailable: "
                              + str(self.import_error),
                    "signers": {}}
        return self._enrollment.SignerEnrollmentStore.inspect(
            self.store_dir)

    def signers_summary(self):
        """Redacted default reading: counts/status only.

        Signer names, identities, enrolled-by and credential IDs
        live behind Accounts management (step-up reveal). The
        default Signers page must not shoulder-surf the roster:
        anyone glancing at the screen sees how many signers exist
        and whether the store is healthy, never who they are."""
        full = self.reading()
        signers = list((full.get("signers") or {}).values())
        by_kind = {}
        for sg in signers:
            slot = by_kind.setdefault(
                sg.get("kind") or "unknown",
                {"total": 0, "active": 0, "revoked": 0})
            slot["total"] += 1
            if sg.get("status") in slot:
                slot[sg["status"]] += 1
        return {
            "verdict": full.get("verdict"),
            "store_health": full.get("store_health"),
            "detail": full.get("detail"),
            "gap_note": full.get("gap_note"),
            "redacted": True,
            "counts": {
                "total": len(signers),
                "active": sum(1 for sg in signers
                              if sg.get("status") == "active"),
                "revoked": sum(1 for sg in signers
                               if sg.get("status") == "revoked"),
                "by_kind": by_kind,
            },
            "boundary": "names and credential IDs are behind "
                        "Accounts management; step-up reveals "
                        "the roster",
        }

    def stepup_summary(self):
        """Redacted authenticator reading: counts/status only."""
        full = self.stepup_status()
        creds = list((full.get("credentials") or {}).values())
        return {
            "verdict": full.get("verdict"),
            "store_health": full.get("store_health"),
            "detail": full.get("detail"),
            "gap_note": full.get("gap_note"),
            "redacted": True,
            "any_active": any(c.get("status") == "active"
                              for c in creds),
            "counts": {
                "total": len(creds),
                "active": sum(1 for c in creds
                              if c.get("status") == "active"),
                "pending": sum(1 for c in creds
                               if c.get("status") == "pending"),
                "revoked": sum(1 for c in creds
                               if c.get("status") == "revoked"),
                "locked": sum(1 for c in creds if c.get("locked")),
            },
            "boundary": "operator names are behind Accounts "
                        "management; step-up reveals the roster",
        }

    def accounts_roster(self, payload):
        """Full signer + authenticator roster, step-up gated.

        Viewing names is itself a sensitive act: once any operator
        authenticator is active, reveal requires that operator's
        step-up token bound to purpose view-accounts. Before any
        operator exists this is first-operator bootstrap (named
        principal + installation token), stated in the boundary,
        never silent. Reveal grants nothing; enroll/test/revoke
        keep their own gates."""
        operator = payload.get("operator")
        bootstrap = not self._stepup_store().any_active()
        self._require_stepup(
            payload, "view-accounts", "accounts:roster", operator)
        return {
            "verdict": "PASS_WITH_BOUNDARIES" if bootstrap
                       else "PASS",
            "operator": str(operator),
            "signers": self.reading(),
            "stepup": self.stepup_status(),
            "boundary": (
                "first-operator bootstrap: no active authenticator "
                "existed; installation token + named principal "
                "are the boundary, stated not hidden"
                if bootstrap else
                "roster revealed to the stepped-up operator "
                "only; hide it when done"),
        }

    def current_generation(self):
        reading = self.reading()
        generations = [s.get("generation", 0)
                       for s in (reading.get("signers") or {}).values()]
        return max(generations, default=0)

    def _bounds(self, payload):
        def split(value):
            if isinstance(value, str):
                return tuple(v.strip() for v in value.split(",")
                             if v.strip())
            if isinstance(value, list):
                return tuple(value)
            return ()
        max_amount = payload.get("max_amount")
        if max_amount in ("", None):
            max_amount = None
        return self._Bounds(
            verbs=split(payload.get("verbs")),
            target_prefixes=split(payload.get("target_prefixes")),
            max_amount=max_amount,
            envelope_hash=str(payload.get("envelope_hash") or ""))

    def _validity(self, payload):
        days = payload.get("validity_days", 365)
        if not isinstance(days, (int, float)) or isinstance(days, bool) \
                or days <= 0 or days > 3650:
            raise ValueError("validity_days must be 1..3650")
        now_ns = time.time_ns()
        return {"not_before_ns": now_ns,
                "not_after_ns": now_ns + int(days * 86400 * 1_000_000_000)}

    def _authorize_session(self, session_token, action, bounds):
        if session_token:
            PORTAL.authorize(session_token, action, bounds)

    def _complete_session(self, session_token):
        if session_token:
            PORTAL.complete_session(session_token)

    def _enrollment_principal(self, payload, signer_id,
                              session_token):
        """Who evidence may claim enrolled this signer.

        Operator path: the named enrolled_by, step-up bound once
        operators exist. Portal-session path: physical-presence
        code, not a named human -- evidence must not claim a
        caller-chosen human authenticated. Once operator
        credentials exist, a portal session no longer bypasses
        step-up either; the enrolling operator steps up and is
        the recorded principal."""
        if not session_token:
            principal = payload.get("enrolled_by")
            self._require_stepup(
                payload, "enroll-signer", signer_id, principal)
            return principal
        if self._stepup_store().any_active():
            principal = (payload.get("stepup_subject")
                         or payload.get("enrolled_by"))
            self._require_stepup(
                payload, "enroll-signer", signer_id, principal)
            return principal
        return "captive-portal-enrollment-session"

    def enroll_x509(self, payload, session_token=None):
        bounds = self._bounds(payload)
        self._authorize_session(session_token, "enroll_x509", bounds)
        principal = self._enrollment_principal(
            payload, payload.get("signer_id"), session_token)
        def pem_list(value):
            if isinstance(value, str):
                return [value] if value.strip() else []
            if isinstance(value, list):
                return value
            return []
        record = self._store().enroll_x509(
            signer_id=payload.get("signer_id"),
            leaf_certificate=payload.get("leaf_pem") or "",
            trust_anchors=pem_list(payload.get("ca_pem")),
            intermediates=pem_list(payload.get("intermediates_pem")),
            expected_identities=payload.get("identities")
            or payload.get("identity") or [],
            bounds=bounds,
            validity=self._validity(payload),
            revocation_mode=payload.get("revocation_mode") or "crl",
            crls=pem_list(payload.get("crl_pem")),
            allow_cn_identity=bool(payload.get("allow_cn_identity")),
            generation=int(payload.get("generation") or 0),
            enrolled_by=principal,
        )
        self._complete_session(session_token)
        return {"verdict": "PASS", "signer": record,
                "detail": "Enrolled. Enrollment grants nothing by "
                          "itself; signer lane stays flag-off until "
                          "deployment enables it."}

    def webauthn_options(self, payload, session_token=None):
        bounds = self._bounds(payload)
        self._authorize_session(
            session_token, "start_enrollment", bounds)
        policy = self._policy(payload)
        challenge = secrets.token_bytes(32)
        user_handle = secrets.token_bytes(16)
        pending_id = secrets.token_urlsafe(24)
        options = self._registration_options(
            rp_id=self.rp_id, rp_name="Pulpo Control Center",
            user_handle=user_handle,
            user_name=str(payload.get("enrolled_by") or "operator"),
            challenge=challenge, attestation="direct", policy=policy)
        with self._lock:
            self._pending = {
                k: v for k, v in self._pending.items()
                if v["expires_at"] > time.time()}
            self._pending[pending_id] = {
                "challenge": challenge,
                "user_handle": user_handle,
                "payload": dict(payload),
                "bounds": bounds,
                "policy": policy,
                "expires_at": time.time() + 600,
            }
        return {"pending_id": pending_id, "options": options,
                "rp_id": self.rp_id, "origin": self.origin,
                "detail": "Fingerprint/face/PIN unlock stays on the "
                          "device; Pulpo receives only attestation."}

    def _policy(self, payload):
        return self._WebAuthnPolicy(
            require_user_verified=True,
            require_device_bound=bool(
                payload.get("require_device_bound")),
            allow_synced_passkey=bool(
                payload.get("allow_synced_passkey")),
            require_attestation=bool(
                payload.get("require_attestation")))

    def enroll_webauthn(self, payload, session_token=None):
        pending_id = payload.get("pending_id")
        with self._lock:
            pending = self._pending.pop(pending_id, None)
        if pending is None or pending["expires_at"] <= time.time():
            raise ValueError(
                "enrollment ceremony expired or unknown; start again")
        start = pending["payload"]
        bounds = pending["bounds"]
        self._authorize_session(session_token, "enroll_webauthn", bounds)
        merged = dict(start)
        merged.update({k: payload[k] for k in
                       ("stepup_subject", "stepup_token")
                       if k in payload})
        principal = self._enrollment_principal(
            merged, start.get("signer_id"), session_token)
        credential = self._enroll_webauthn(
            attestation_object=payload.get("attestation_object") or "",
            client_data_json=payload.get("client_data_json") or "",
            expected_challenge=pending["challenge"],
            rp_id=self.rp_id, origin=self.origin,
            policy=pending["policy"])
        import base64 as _b64
        user_handle = _b64.urlsafe_b64encode(
            pending["user_handle"]).rstrip(b"=").decode()
        record = self._store().enroll_webauthn(
            signer_id=start.get("signer_id"),
            credential=credential, bounds=bounds,
            validity=self._validity(start), policy=pending["policy"],
            user_handle=user_handle,
            generation=int(start.get("generation") or 0),
            enrolled_by=principal)
        self._complete_session(session_token)
        return {"verdict": "PASS", "signer": record,
                "detail": "Enrolled. UV proved biometric-or-PIN "
                          "unlock on device, not which; template "
                          "never left the device."}

    def _test_signer_record(self, signer_id):
        reading = self.reading()
        record = (reading.get("signers") or {}).get(signer_id)
        if record is None:
            raise ValueError(f"unknown signer {signer_id!r}")
        if record.get("kind") != "webauthn_passkey":
            raise ValueError(
                "test signer supports WebAuthn signers only; "
                f"{signer_id!r} is {record.get('kind')}")
        if record.get("status") != "active":
            raise ValueError(f"signer {signer_id!r} is not active")
        return record

    def webauthn_test_options(self, payload):
        """Start a stated test assertion; grants nothing.

        Subject must name the signer being tested -- naming a
        different subject refuses before any ceremony, so evidence
        can never imply another human/signer authenticated. The
        challenge binds the exact stated test payload (subject,
        purpose, nonce, expiry) inside the signed act.
        """
        signer_id = str(payload.get("signer_id") or "")
        subject = str(payload.get("subject") or signer_id)
        if subject != signer_id:
            raise ValueError(
                "wrong subject: test subject must name the signer "
                f"being tested ({signer_id!r}), not {subject!r}")
        record = self._test_signer_record(signer_id)
        store = self._store().load()
        registry = store.registry()
        reg = registry._signers.get(signer_id)
        if reg is None:
            raise ValueError(f"signer {signer_id!r} not in registry")
        bounds = reg.bounds
        inner = getattr(reg.adapter, "_inner", reg.adapter)
        if not bounds.verbs:
            raise ValueError(
                "signer bounds name no verbs; test act cannot sit "
                "inside signed bounds")
        now_ns = time.time_ns()
        act = {
            "verb": bounds.verbs[0],
            "target": (bounds.target_prefixes[0]
                       if bounds.target_prefixes else "test-signer"),
            "purpose": "test-signer",
            "subject": subject,
            "nonce": secrets.token_urlsafe(18),
        }
        if bounds.max_amount is not None:
            act["amount"] = 0
        signed = self._SignedAct(
            act=act, signer_id=signer_id,
            adapter_kind="webauthn_passkey",
            key_id=reg.adapter.key_id, bounds=bounds,
            issued_at_ns=now_ns,
            expires_at_ns=now_ns + 300_000_000_000,
            generation=int(record.get("generation") or 0),
            signature="")
        options = self._authentication_options(
            rp_id=self.rp_id, payload=signed.payload(),
            credential_id=inner.credential_id,
            policy=inner.policy, timeout_ms=120000)
        pending_id = secrets.token_urlsafe(24)
        with self._lock:
            self._pending_test = {
                k: v for k, v in self._pending_test.items()
                if v["expires_at"] > time.time()}
            self._pending_test[pending_id] = {
                "signed": signed, "subject": subject,
                "expires_at": time.time() + 300}
        return {"pending_id": pending_id, "options": options,
                "subject": subject, "purpose": "test-signer",
                "detail": "Test assertion only: UV proves "
                          "biometric-or-PIN unlock on device, not "
                          "which; grants nothing."}

    def webauthn_test_verify(self, payload):
        pending_id = payload.get("pending_id")
        with self._lock:
            pending = self._pending_test.pop(pending_id, None)
        if pending is None or pending["expires_at"] <= time.time():
            raise ValueError(
                "test ceremony expired, unknown, or already used; "
                "start again (replayed assertions refuse)")
        signed = pending["signed"]
        envelope = {
            "credential_id": payload.get("credential_id") or "",
            "authenticator_data":
                payload.get("authenticator_data") or "",
            "client_data_json":
                payload.get("client_data_json") or "",
            "signature": payload.get("signature") or "",
        }
        if payload.get("user_handle"):
            envelope["user_handle"] = payload["user_handle"]
        import json as _json
        signed = self._SignedAct(
            **{**signed.__dict__,
               "signature": _json.dumps(envelope).encode().hex()})
        store = self._store().load()
        verdict = store.registry().verify_act(
            signed,
            current_generation=self.current_generation())
        return {
            "verdict": ("PASS" if verdict.status == "OK"
                        else verdict.status),
            "reason": verdict.reason,
            "subject": pending["subject"], "purpose": "test-signer",
            "signer_id": signed.signer_id,
            "detail": ("Assertion verified through enrolled "
                       "adapter; sign counter recorded. UV proves "
                       "biometric-or-PIN unlock, not which; test "
                       "grants nothing."
                       if verdict.status == "OK" else
                       "Assertion did not verify; see reason. "
                       "Nothing granted."),
            "evidence": verdict.evidence}

    def revoke(self, payload):
        self._require_stepup(
            payload, "revoke-signer", payload.get("signer_id"),
            payload.get("revoked_by"),
            extra=str(payload.get("reason") or ""))
        record = self._store().revoke(
            payload.get("signer_id"),
            revoked_by=payload.get("revoked_by"),
            reason=payload.get("reason"))
        return {"verdict": "PASS", "signer": record}

# ---------------------------------------------------------------- http

BRIDGE: PulpoBridge
TOKEN: str
SIGNERS: SignerService
PORTAL = None
OIDC = None  # OidcClient when enterprise sign-in is configured



def deployment_health() -> dict:
    """Read-only assembled deployment health (deployment wiring).

    Reads the one config file named by $PULPO_DEPLOYMENT_CONFIG
    (default /etc/pulpo/deployment.toml). No config reads UNKNOWN
    with the path named -- never invented lanes. Grants nothing.
    """
    root = str(APP_DIR.parent.parent)
    if (Path(root) / "pulpo" / "deployment.py").is_file() \
            and root not in sys.path:
        sys.path.insert(0, root)
    try:
        from pulpo.deployment import (Deployment, check_config,
                                      default_config_path, load_config)
    except Exception as exc:
        return {"verdict": "UNKNOWN",
                "detail": f"deployment module unavailable: {exc}",
                "lanes": {}}
    path = default_config_path()
    if not path.exists():
        return {"verdict": "UNKNOWN",
                "detail": f"no deployment config at {path}; lanes "
                          "are not assembled until deployment "
                          "writes one (pulpo deploy example)",
                "lanes": {}}
    try:
        config = load_config(path)
        health = Deployment.build(config).health()
        health["config_check"] = check_config(config)["verdict"]
        return health
    except Exception as exc:
        return {"verdict": getattr(exc, "verdict", "UNKNOWN"),
                "detail": str(exc), "lanes": {}}


class Handler(BaseHTTPRequestHandler):
    server_version = "PulpoControlCenter"
    sys_version = ""
    timeout = 10

    def log_message(self, fmt, *args):  # quiet; receipts over noise
        pass

    def _send(self, code, body: bytes, ctype="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
            "form-action 'self'")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, data):
        self._send(code, json.dumps(data).encode())

    def _session(self):
        if OIDC is None:
            return None
        for part in (self.headers.get("Cookie", "")).split(";"):
            name, _, value = part.strip().partition("=")
            if name == SESSION_COOKIE:
                return OIDC.session(value)
        return None

    def _authed(self) -> bool:
        if self._session() is not None:
            return True
        if OIDC is not None and not OIDC.config.allow_token:
            return False  # enterprise sign-in on: token is break-glass only
        supplied = self.headers.get("X-Pulpo-Token", "")
        try:
            return secrets.compare_digest(
                supplied.encode("ascii"), TOKEN.encode("ascii"))
        except (UnicodeEncodeError, AttributeError):
            return False

    def _redirect(self, location, cookie=None):
        self.send_response(302)
        self.send_header("Location", location)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()


    def _origin_ok(self) -> bool:
        """CSRF strengthening: custom token header already forces a
        preflight cross-origin; when Origin/Referer is present it
        must also match this Host."""
        host = self.headers.get("Host", "")
        for header in ("Origin", "Referer"):
            value = self.headers.get(header)
            if value:
                parsed = urlparse(value)
                if parsed.netloc != host:
                    return False
        return True

    def _read_body(self, limit):
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except (TypeError, ValueError):
            return None, (400, {"error": "bad_content_length"})
        if length < 0:
            return None, (400, {"error": "bad_content_length"})
        if length > limit:
            return None, (413, {"error": "body_too_large",
                                "max_bytes": limit})
        try:
            self.connection.settimeout(10)
            body = self.rfile.read(length) if length else b""
        except (TimeoutError, OSError):
            return None, (400, {"error": "incomplete_body"})
        if len(body) < length:
            return None, (400, {"error": "incomplete_body"})
        return body, None

    def _json_payload(self, limit):
        body, error = self._read_body(limit)
        if error:
            return None, error
        try:
            payload = json.loads(body or b"{}")
        except ValueError:
            return None, (400, {"error": "bad_json"})
        if not isinstance(payload, dict):
            return None, (400, {"error": "payload_must_be_object"})
        return payload, None

    def _signer_error(self, exc):
        verdict = getattr(exc, "verdict", "FAIL")
        code = 503 if verdict == "UNKNOWN" else 400
        return self._json(code, {"verdict": verdict,
                                 "error": getattr(exc, "reason", str(exc))})

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            page = (APP_DIR / "static" / "index.html").read_bytes()
            return self._send(200, page, "text/html; charset=utf-8")
        if parsed.path == "/splash":
            page = (APP_DIR / "static" / "splash.html").read_bytes()
            return self._send(200, page, "text/html; charset=utf-8")
        # Captive-portal front door: probes + read-only page only.
        # No signer data, no config, no enrollment on this surface.
        if PORTAL is not None:
            probe = PORTAL.probe_response(
                parsed.path, self.client_address[0])
            if probe is not None:
                code, headers, body = probe
                self.send_response(code)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                if body:
                    self.wfile.write(body)
                return
            if parsed.path == "/portal":
                if PORTAL is None or not PORTAL.enabled:
                    return self._json(404, {"error": "portal_off",
                        "detail": "captive portal is disabled by default"})
                return self._send(200, PORTAL.portal_page(),
                                  "text/html; charset=utf-8")
            if parsed.path == "/portal/status":
                return self._json(200, PORTAL.public_status() if PORTAL else {"portal_enabled": False})
        if parsed.path == "/auth/login":
            if OIDC is None:
                return self._json(404, {"error": "oidc_not_configured"})
            try:
                return self._redirect(OIDC.login_url())
            except Exception:
                return self._send(503, _sign_in_error_page(
                    "Sign-in is unavailable right now",
                    "Pulpo could not reach your work sign-in service, "
                    "so nobody was signed in. This is fail-closed: "
                    "nothing was approved and nothing changed. "
                    "Try again in a few minutes, or contact your "
                    "administrator if it keeps happening."),
                    "text/html; charset=utf-8")
        if parsed.path == "/auth/callback":
            if OIDC is None:
                return self._json(404, {"error": "oidc_not_configured"})
            try:
                session_id = OIDC.handle_callback(parse_qs(parsed.query))
            except OidcError:
                return self._send(401, _sign_in_error_page(
                    "Sign-in was refused",
                    "Your work sign-in service did not accept that "
                    "sign-in, so nobody was signed in. Nothing was "
                    "approved and nothing changed. Try again, or "
                    "contact your administrator."),
                    "text/html; charset=utf-8")
            except Exception:
                return self._send(503, _sign_in_error_page(
                    "Sign-in is unavailable right now",
                    "Something went wrong finishing sign-in, so "
                    "nobody was signed in. Nothing was approved "
                    "and nothing changed. Try again in a few "
                    "minutes, or contact your administrator."),
                    "text/html; charset=utf-8")
            secure = "; Secure" if OIDC.config.redirect_uri.startswith(
                "https://") else ""
            return self._redirect("/", cookie=(
                f"{SESSION_COOKIE}={session_id}; HttpOnly; "
                f"SameSite=Lax; Path=/{secure}"))
        if parsed.path == "/auth/logout":
            if OIDC is not None:
                for part in (self.headers.get("Cookie", "")).split(";"):
                    name, _, value = part.strip().partition("=")
                    if name == SESSION_COOKIE:
                        OIDC.logout(value)
            return self._redirect("/", cookie=(
                f"{SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; "
                "Max-Age=0"))
        if parsed.path == "/api/session":
            session = self._session()
            return self._json(200, {
                "oidc_configured": OIDC is not None,
                "signed_in": session is not None,
                "name": session["name"] if session else "",
                "role": session["role"] if session else "",
            })
        if not parsed.path.startswith("/api/"):
            return self._json(404, {"error": "not_found"})
        if not self._authed():
            return self._json(401, {"error": "unauthorized",
                                    "detail": "sign-in required"})
        routes = {
            "/api/status": lambda: BRIDGE.status(),
            "/api/activity": lambda: {"activity": BRIDGE.activity()},
            "/api/verify": lambda: BRIDGE.verify_status(),
            "/api/sideband": lambda: BRIDGE.sideband(),
            "/api/settings": lambda: {**load_settings(),
                "_pending_gate_proposals": len(pending_proposals(bank_hash=_live_bank_hash())),
                "_proposed": {k: v for e in pending_proposals(bank_hash=_live_bank_hash())
                              for k, v in e.get("changes", {}).items()}},
            "/api/settings/schema": lambda: {"schema": SETTINGS_SCHEMA},
            "/api/receipts": receipts,
            "/api/agents": lambda: BRIDGE.agents(),
            "/api/evidence": lambda: BRIDGE.evidence(),
            "/api/policy": lambda: BRIDGE.policy(),
            "/api/sensors": lambda: BRIDGE.sensors(),
            "/api/spyglass": lambda: BRIDGE.spyglass(),
            "/api/sextant": lambda: BRIDGE.sextant(),
            "/api/signers": lambda: SIGNERS.signers_summary() if SIGNERS else {"verdict": "UNKNOWN", "detail": "signer service unavailable", "counts": {}},
            "/api/portal/status": lambda: PORTAL.operator_status() if PORTAL else {"enabled": False, "detail": "portal unavailable"},
            "/api/stepup/status": lambda: SIGNERS.stepup_summary() if SIGNERS and SIGNERS.available else {"verdict": "UNKNOWN", "counts": {}},
            "/api/deployment": deployment_health,
            "/api/alerts": alerts_status,
        }
        if parsed.path == "/api/gate":
            q = parse_qs(parsed.query)
            return self._json(200, BRIDGE.gate(
                q.get("verdict", [""])[0], q.get("action", [""])[0],
                q.get("agent", [""])[0]))
        if parsed.path == "/api/evidence/export":
            data = {"exported_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                    "evidence": BRIDGE.evidence(), "verify": BRIDGE.verify_status(),
                    "receipts": receipts()["receipts"],
                    "boundary": "Observer export. Synthetic-chain measurements labeled; "
                                "Beta bench numbers are the should-be, not blended."}
            body = json.dumps(data, indent=2).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Disposition",
                             'attachment; filename="pulpo-evidence-receipt.json"')
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers(); self.wfile.write(body); return
        handler = routes.get(parsed.path)
        if handler is None:
            return self._json(404, {"error": "not_found"})
        return self._json(200, handler())

    def do_POST(self):
        parsed = urlparse(self.path)
        # Portal code form: unauthenticated by design, no-JS form,
        # attempt-limited in the portal layer, enrolls nothing.
        if parsed.path == "/portal/code":
            if PORTAL is None or not PORTAL.enabled:
                return self._json(404, {"error": "portal_off"})
            body, error = self._read_body(MAX_PORTAL_BODY)
            if error:
                return self._json(error[0], error[1])
            form = parse_qs(body.decode("utf-8", "ignore"))
            try:
                result = PORTAL.verify_code(
                    (form.get("code") or [""])[0],
                    client_id=self.client_address[0])
            except Exception as exc:
                return self._send(
                    400, PORTAL.portal_page(
                        getattr(exc, "reason", str(exc))),
                    "text/html; charset=utf-8")
            return self._send(
                200, PORTAL.handoff_page(result["enrollment_session"]),
                "text/html; charset=utf-8")
        enroll_paths = ("/api/signers/enroll-x509",
                        "/api/signers/webauthn/options",
                        "/api/signers/enroll-webauthn")
        session_token = self.headers.get("X-Pulpo-Enrollment-Session")
        if not self._authed() and not (
                parsed.path in enroll_paths and session_token):
            return self._json(401, {"error": "unauthorized",
                                    "detail": "token required"})
        session = self._session()
        if session is not None and session["role"] == "observer":
            return self._json(403, {"error": "observer_read_only",
                "detail": "your role can watch, not change"})
        if not self._origin_ok():
            return self._json(403, {"error": "origin_mismatch",
                "detail": "cross-origin POST refused"})
        limit = MAX_SIGNER_BODY if parsed.path.startswith(
            ("/api/signers", "/api/stepup", "/api/accounts")) \
            else MAX_BODY
        payload, error = self._json_payload(limit)
        if error:
            return self._json(error[0], error[1])
        if parsed.path.startswith("/api/signers") or \
                parsed.path.startswith("/api/stepup") or \
                parsed.path.startswith("/api/accounts") or \
                parsed.path.startswith("/api/portal/"):
            if not SIGNERS.available:
                return self._json(503, {
                    "verdict": "UNKNOWN",
                    "error": "signer enrollment unavailable: "
                             + str(SIGNERS.import_error)})
            try:
                if parsed.path == "/api/signers/enroll-x509":
                    return self._json(200, SIGNERS.enroll_x509(
                        payload, session_token if not self._authed()
                        else None))
                if parsed.path == "/api/signers/webauthn/options":
                    return self._json(200, SIGNERS.webauthn_options(
                        payload, session_token if not self._authed()
                        else None))
                if parsed.path == "/api/signers/enroll-webauthn":
                    return self._json(200, SIGNERS.enroll_webauthn(
                        payload, session_token if not self._authed()
                        else None))
                if parsed.path in (
                        "/api/signers/webauthn/test-options",
                        "/api/signers/webauthn/test-verify"):
                    if not self._authed():
                        return self._json(401, {
                            "error": "unauthorized",
                            "detail": "test signer needs operator "
                                      "token"})
                    if parsed.path.endswith("test-options"):
                        return self._json(
                            200, SIGNERS.webauthn_test_options(payload))
                    return self._json(
                        200, SIGNERS.webauthn_test_verify(payload))
                if parsed.path == "/api/signers/revoke":
                    if not self._authed():
                        return self._json(401, {
                            "error": "unauthorized",
                            "detail": "revoke needs operator token; "
                                      "enrollment sessions are "
                                      "enroll-only"})
                    return self._json(200, SIGNERS.revoke(payload))
                if parsed.path == "/api/accounts/roster":
                    if not self._authed():
                        return self._json(401, {
                            "error": "unauthorized",
                            "detail": "accounts roster needs "
                                      "operator token"})
                    return self._json(
                        200, SIGNERS.accounts_roster(payload))
                if parsed.path.startswith("/api/stepup/"):
                    if not self._authed():
                        return self._json(401, {
                            "error": "unauthorized",
                            "detail": "authenticator step-up needs "
                                      "operator token"})
                    if parsed.path == "/api/stepup/enroll":
                        return self._json(200, SIGNERS.stepup_enroll(payload))
                    if parsed.path == "/api/stepup/confirm":
                        return self._json(200, SIGNERS.stepup_confirm(payload))
                    if parsed.path == "/api/stepup/verify":
                        return self._json(200, SIGNERS.stepup_verify(payload))
                    if parsed.path == "/api/stepup/revoke":
                        return self._json(200, SIGNERS.stepup_revoke(payload))
                    return self._json(404, {"error": "not_found"})
                if parsed.path == "/api/portal/issue-code":
                    if not self._authed():
                        return self._json(401, {"error": "unauthorized"})
                    ceiling = SIGNERS._bounds(payload) \
                        if payload.get("verbs") else None
                    return self._json(200, PORTAL.issue_code(
                        issued_by=payload.get("issued_by"),
                        ceiling=ceiling))
                if parsed.path == "/api/portal/disable":
                    if not self._authed():
                        return self._json(401, {"error": "unauthorized"})
                    return self._json(200, PORTAL.disable())
            except Exception as exc:
                return self._signer_error(exc)
            return self._json(404, {"error": "not_found"})
        if parsed.path == "/api/settings":
            applied, proposals, errors = validate_settings(payload)
            if errors:
                return self._json(400, {"saved": False, "errors": errors})
            settings = load_settings()
            settings.update(applied)
            atomic_write_json(SETTINGS_PATH, settings)
            receipt = record_proposals(proposals,
                                       bank_hash=_live_bank_hash())
            drop_stale_proposals(bank_hash=_live_bank_hash())
            return self._json(200, {"saved": True, "settings": settings,
                "gate_proposals": proposals,
                "proposal_receipt": receipt,
                "pending_gate_proposals": len(pending_proposals(bank_hash=_live_bank_hash())),
                "note": ("Gate-flagged changes recorded as proposals. "
                         "Not applied without gate approval."
                         if proposals else "All changes applied.")})
        if parsed.path == "/api/evidence/verify":
            records = payload.get("records", 100000)
            if not isinstance(records, int) or isinstance(records, bool):
                return self._json(400, {"error": "records_must_be_integer"})
            n = max(1000, min(records, 500000))
            BRIDGE._verify_cache = None
            return self._json(200, BRIDGE.verify_status(n=n, runs=3))
        if parsed.path == "/api/evaluate":
            # Consequential requests go through the permit gate.
            # This evaluates and records; it executes nothing.
            cost = payload.get("cost", 1)
            if (not isinstance(cost, int) or isinstance(cost, bool)
                    or cost < 0 or cost > 1000000):
                return self._json(400, {"error": "cost_must_be_integer_0_to_1000000"})
            for field in ("principal", "action", "resource"):
                if field in payload and not isinstance(payload[field], str):
                    return self._json(400, {"error": f"{field}_must_be_string"})
            entry = BRIDGE.evaluate(
                str(payload.get("principal", "operator"))[:64],
                str(payload.get("action", ""))[:64],
                str(payload.get("resource", ""))[:128],
                cost,
            )
            return self._json(200, entry)
        return self._json(404, {"error": "not_found"})



class PortalHandler(Handler):
    """Setup-network surface: probes + portal page/code only.

    Inherits response helpers; every API/static route refuses here
    so a setup-network client can never reach Control Center APIs
    through the portal listener.
    """

    def do_GET(self):
        parsed = urlparse(self.path)
        if PORTAL is not None:
            probe = PORTAL.probe_response(
                parsed.path, self.client_address[0])
            if probe is not None:
                code, headers, body = probe
                self.send_response(code)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                if body:
                    self.wfile.write(body)
                return
            if parsed.path == "/portal":
                if not PORTAL.enabled:
                    return self._json(404, {"error": "portal_off"})
                return self._send(200, PORTAL.portal_page(),
                                  "text/html; charset=utf-8")
            if parsed.path == "/portal/status":
                return self._json(200, PORTAL.public_status() if PORTAL else {"portal_enabled": False})
            if parsed.path in ("/", "/index.html"):
                return self._send(302, b"", "text/html")
        return self._json(404, {"error": "not_found",
                                "detail": "portal surface only"})

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path != "/portal/code":
            return self._json(404, {"error": "not_found",
                                    "detail": "portal surface only"})
        return Handler.do_POST(self)


def receipts() -> dict:
    """Evidence receipts: numbers with date and conditions."""
    return {"receipts": [
        {"title": "Full-stack verification bench",
         "date": "2026-12-12", "verdict": "PASS_WITH_BOUNDARIES",
         "detail": "500,000 records verified in 1.7641s average, "
                   "11 runs, idle test machine. Baseline was 1.7178s. "
                   "100,000 records took 0.3397s. Language-model records "
                   "took 0.5164s on a different records set, so that "
                   "number is directional only."},
        {"title": "Sideband flood, before and after the fix",
         "date": "2026-12-12", "verdict": "PASS_WITH_BOUNDARIES",
         "detail": "Under a coalesced flood, verification took 6.7182s "
                   "before the fix and 4.3379s after. The rate limit is "
                   "now charged on arrival. 5,134,832 over-limit updates "
                   "were dropped and counted. Producer spin remains the "
                   "caller's CPU. Running the bus in its own process is "
                   "the structural answer."},
        {"title": "Release test gate",
         "date": "2026-12-12", "verdict": "PASS",
         "detail": "2,678 tests passed. The only failure is a known "
                   "test-environment fixture, not product code."},
        {"title": "Anthropic take-home kernel",
         "date": "2026-12-12", "verdict": "PASS",
         "detail": "1,091 cycles. Verified 9 of 9 on the real machine. "
                   "No tests were changed. Evidence wrapped by Pulpo."},
    ]}


def main() -> int:
    global BRIDGE, TOKEN, SIGNERS, PORTAL, OIDC
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--bind", default="127.0.0.1",
                    help="default loopback only")
    ap.add_argument("--pulpo-path", default=None)
    ap.add_argument("--signer-store", default=None,
                    help="durable signer enrollment store directory")
    ap.add_argument("--webauthn-rp-id", default=None)
    ap.add_argument("--webauthn-origin", default=None,
                    help="trusted origin for passkey enrollment")
    ap.add_argument("--box-name", default="Pulpo")
    ap.add_argument("--portal-enabled", action="store_true",
                    help="explicitly enable captive-portal front door "
                    "on the deployment-wired setup network")
    ap.add_argument("--portal-bind", default=None,
                    help="setup interface address for portal listener "
                    "(never wildcard, never production LAN)")
    ap.add_argument("--portal-port", type=int, default=8080)
    args = ap.parse_args()
    if args.bind not in ("127.0.0.1", "::1", "localhost"):
        ap.error(f"refusing non-loopback bind {args.bind!r}: token auth "
                 "over cleartext HTTP is not offered; use loopback and "
                 "a tunnel/VPN for remote access")
    TOKEN = load_or_create_token()
    BRIDGE = PulpoBridge(args.pulpo_path)
    SIGNERS = SignerService(
        args.pulpo_path, store_dir=args.signer_store,
        rp_id=args.webauthn_rp_id, origin=args.webauthn_origin,
        port=args.port)
    if SIGNERS.available:
        PORTAL = SIGNERS._CaptivePortal(
            box_name=args.box_name,
            trusted_origin=SIGNERS.origin,
            setup_state=lambda: ("enrollment open" if PORTAL.enabled
                                 else "setup"),
            store_health=lambda: SIGNERS.reading().get(
                "store_health", "UNKNOWN"),
            generation=SIGNERS.current_generation)
        if args.portal_enabled:
            PORTAL.enable()
        if args.portal_bind:
            from pulpo.captive_portal import validate_setup_bind
            try:
                validate_setup_bind(
                    args.portal_bind,
                    explicitly_enabled=args.portal_enabled)
            except Exception as exc:
                ap.error(str(exc))
            portal_server = ThreadingHTTPServer(
                (args.portal_bind, args.portal_port), PortalHandler)
            threading.Thread(
                target=portal_server.serve_forever, daemon=True).start()
            print(f"Captive portal on http://{args.portal_bind}:"
                  f"{args.portal_port}/portal (setup network only; "
                  "deployment wires that network)")
    server = ThreadingHTTPServer((args.bind, args.port), Handler)
    print(f"Pulpo Control Center agent on http://{args.bind}:{args.port}/")
    print(f"Kernel: {'real' if BRIDGE.real else 'UNAVAILABLE — ' + str(BRIDGE.import_error)}")
    if OidcConfig is not None and OidcConfig().configured:
        OIDC = OidcClient(OidcConfig())
        print(f"Enterprise sign-in: OIDC via {OIDC.config.issuer} "
              f"(token break-glass {'on' if OIDC.config.allow_token else 'off'})")
    else:
        print(f"Token file: {TOKEN_PATH} (0600). Paste its contents into the page once.")
    print("Give AI intelligence. Never give it authority.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
