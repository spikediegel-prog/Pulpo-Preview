"""Deployment wiring: the drop-in assembly layer (Mike, 2026-12-17).

One versioned config a sysadmin reads once, and one builder that
assembles the enterprise stack from it: durable enrollment store,
step-up store, revocation authority, captive portal, AD identity
reader, and the narrow-only kernel wiring lanes. Configure now or
later: every lane defaults off, the portal defaults off, and
enabling a lane is a deliberate, named choice in the config file --
never a silent default, never widened by a missing key.

Doctrine carried through: authentication establishes identity, it
never independently authorizes; step-up is necessary-not-sufficient;
the permit remains the authority boundary; adapters narrow only;
failure reads UNKNOWN/refuse, never silent allow. A lane that fails
to construct degrades that lane to UNKNOWN (the wiring gate denies)
without crashing separable lanes and without granting anything.

Config discipline: strict deserialize. Unknown keys, malformed
values, out-of-range numbers, wildcard portal binds, and unknown
config versions refuse with the field named in plain words. Nothing
is repaired, nothing is silently defaulted wider. State (enrollment
and step-up ledgers) lives outside the config and survives config
version bumps; an unknown future version reads UNKNOWN and refuses
rather than guessing -- downgrade is an operator decision with a
backup, documented in docs/DEPLOYMENT.md.

Boundaries: this assembles library surfaces into a deployment
shape. It is not an ISO rebuild, not a live enterprise proof, and
not canonical adoption. The signed-act provider is verify-only
intake constructed here; signing stays outside Pulpo.
Workspace/GROM/bytecode lane components and
the AD live transport remain deployment-supplied callbacks; enabling
those lanes without a provider reads UNKNOWN in health and denies
at the gate, stated not hidden.
"""
from __future__ import annotations

import datetime
import json
import os
import threading
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

SCHEMA = "pulpo.deployment.v1"
SUPPORTED_CONFIG_VERSIONS = (1,)
PASS = "PASS"
PASS_WITH_BOUNDARIES = "PASS_WITH_BOUNDARIES"
FAIL = "FAIL"
UNKNOWN = "UNKNOWN"

LANES = ("revocation", "workspace", "signer", "grom_bank", "bytecode",
         "stepup", "portal", "ad")

# section -> {key: (kind, default)} ; kind in bool/int/str/path
_SPEC = {
    "deployment": {
        "name": ("str", "Pulpo"),
        "config_version": ("int", 1),
        "state_dir": ("path", "/var/lib/pulpo"),
    },
    "lanes": {lane: ("bool", False) for lane in LANES},
    "stores": {
        "signer_enrollment": ("path", None),
        "stepup": ("path", None),
        "revocation_db": ("path", None),
    },
    "portal": {
        "bind": ("str", None),
        "port": ("int", 8080),
        "trusted_origin": ("str", "http://localhost:8765"),
        "code_ttl_seconds": ("int", 600),
        "session_ttl_seconds": ("int", 900),
    },
    "control_center": {
        "enabled": ("bool", True),
        "bind": ("str", "127.0.0.1"),
        "port": ("int", 8765),
        "token_file": ("path", None),
    },
    "identity": {
        "idp_issuer": ("str", None),
        "idp_audience": ("str", None),
        "jwks_path": ("path", None),
        "crl_refresh_seconds": ("int", 3600),
        "crl_distribution_points": ("str_list", []),
        "ad_snapshot_path": ("path", None),
        "ad_base_dn": ("str", ""),
    },
    "signed_act": {
        "require_stepup": ("bool", False),
        "max_ttl_seconds": ("int", 300),
    },
    "retention": {
        "evidence_days": ("int", 1),
        "portal_session_minutes": ("int", 15),
    },
}
_RANGES = {
    ("portal", "port"): (1, 65535),
    ("portal", "code_ttl_seconds"): (60, 3600),
    ("portal", "session_ttl_seconds"): (60, 7200),
    ("control_center", "port"): (1, 65535),
    ("identity", "crl_refresh_seconds"): (60, 604800),
    ("signed_act", "max_ttl_seconds"): (10, 3600),
    ("retention", "evidence_days"): (1, 1),  # settled: exactly 24h local, neither below nor above
    ("retention", "portal_session_minutes"): (1, 1440),
}


class DeploymentError(ValueError):
    def __init__(self, reason: str, verdict: str = FAIL):
        super().__init__(reason)
        self.reason = reason
        self.verdict = verdict


def _unknown(reason: str) -> DeploymentError:
    return DeploymentError(reason, verdict=UNKNOWN)


@dataclass(frozen=True)
class DeploymentConfig:
    """Validated deployment config. Construct via load/parse only."""

    values: dict
    source: str = "<dict>"

    def get(self, section: str, key: str):
        return self.values[section][key]

    def lane(self, name: str) -> bool:
        return bool(self.values["lanes"][name])

    @property
    def name(self) -> str:
        return self.values["deployment"]["name"]

    def state_path(self, key: str) -> Path:
        """Store path: explicit config, else under state_dir."""
        explicit = self.values["stores"].get(key)
        if explicit:
            return Path(explicit)
        names = {
            "signer_enrollment": "signer-enrollment",
            "stepup": "authenticator-stepup",
            "revocation_db": "revocation.db",
        }
        return Path(self.values["deployment"]["state_dir"]) / names[key]

    def to_dict(self) -> dict:
        return {"schema": SCHEMA, "source": self.source,
                **{s: dict(v) for s, v in self.values.items()}}


def parse_config(data, *, source: str = "<dict>") -> DeploymentConfig:
    """Strict deserialize. Refuse, never repair, never widen."""
    if not isinstance(data, dict):
        raise _unknown("deployment config must be a table of sections")
    unknown_sections = sorted(set(data) - set(_SPEC))
    if unknown_sections:
        raise DeploymentError(
            f"unknown config section(s) {unknown_sections}; known: "
            f"{sorted(_SPEC)} -- refusing rather than guessing")
    values = {}
    for section, keys in _SPEC.items():
        raw = data.get(section, {})
        if not isinstance(raw, dict):
            raise DeploymentError(
                f"[{section}] must be a table, got "
                f"{type(raw).__name__}")
        unknown = sorted(set(raw) - set(keys))
        if unknown:
            raise DeploymentError(
                f"unknown key(s) in [{section}]: {unknown}; known: "
                f"{sorted(keys)} -- a typo must not silently change "
                "what this box enforces")
        values[section] = {}
        for key, (kind, default) in keys.items():
            value = raw.get(key, default)
            if value is not None:
                if kind == "bool" and not isinstance(value, bool):
                    raise DeploymentError(
                        f"[{section}] {key} must be true or false, "
                        f"got {value!r}")
                if kind == "int" and (isinstance(value, bool)
                                      or not isinstance(value, int)):
                    raise DeploymentError(
                        f"[{section}] {key} must be a whole number, "
                        f"got {value!r}")
                if kind in ("str", "path") and not isinstance(value, str):
                    raise DeploymentError(
                        f"[{section}] {key} must be text, got {value!r}")
                if kind in ("str", "path") and not value.strip() \
                        and not (section == "identity"
                                 and key == "ad_base_dn"):
                    raise DeploymentError(
                        f"[{section}] {key} must not be empty")
                if kind == "str_list":
                    if not isinstance(value, list) or not all(
                            isinstance(item, str) and item.strip()
                            for item in value):
                        raise DeploymentError(
                            f"[{section}] {key} must be a list of "
                            f"non-empty text entries, got {value!r}")
                    value = list(value)
                rng = _RANGES.get((section, key))
                if rng and not (rng[0] <= value <= rng[1]):
                    raise DeploymentError(
                        f"[{section}] {key}={value} is outside the "
                        f"supported range {rng[0]}..{rng[1]}")
            values[section][key] = value
    version = values["deployment"]["config_version"]
    if version not in SUPPORTED_CONFIG_VERSIONS:
        raise _unknown(
            f"config_version {version} is not supported by this "
            f"build (supported: {list(SUPPORTED_CONFIG_VERSIONS)}); "
            "refusing rather than guessing -- enrollment/step-up "
            "state on disk is untouched; restore the config version "
            "this build understands or upgrade Pulpo")
    if values["lanes"]["portal"]:
        bind = values["portal"]["bind"]
        if not bind or bind in ("0.0.0.0", "::", "*"):
            raise DeploymentError(
                "[portal] bind must name the dedicated setup "
                "interface address when the portal lane is on; "
                "wildcard binds refuse (never every interface, "
                "never a production LAN)")
    for point in values["identity"]["crl_distribution_points"]:
        if "://" in point and not point.startswith(
                ("http://", "https://", "file://")):
            raise DeploymentError(
                "[identity] crl_distribution_points entry "
                f"{point!r} refused: http(s) CDP URLs, file:// "
                "URLs, or local paths only")
    if values["control_center"]["bind"] in ("0.0.0.0", "::", "*"):
        raise DeploymentError(
            "[control_center] bind must be loopback or a named "
            "management address; wildcard binds refuse")
    return DeploymentConfig(values=values, source=source)


def load_config(path) -> DeploymentConfig:
    path = Path(path)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise _unknown(f"deployment config unreadable at {path}: {exc}")
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise DeploymentError(
            f"deployment config at {path} is not valid TOML: {exc}")
    return parse_config(data, source=str(path))


def example_config() -> str:
    return '''# Pulpo deployment config -- pulpo.deployment.v1
# One file a sysadmin reads once. Every lane defaults OFF; turning
# a lane on is a deliberate choice. Unknown keys refuse. State
# (enrollment + step-up ledgers) lives under state_dir and survives
# config changes. See docs/DEPLOYMENT.md.

[deployment]
name = "Pulpo"
config_version = 1
state_dir = "/var/lib/pulpo"

[lanes]
revocation = true
workspace = false
signer = true
grom_bank = false
bytecode = false
stepup = true
portal = false
ad = false

[stores]
# Defaults under state_dir when omitted:
# signer_enrollment = "/var/lib/pulpo/signer-enrollment"
# stepup = "/var/lib/pulpo/authenticator-stepup"
# revocation_db = "/var/lib/pulpo/revocation.db"

[portal]
# Dedicated setup network only. bind must name the setup interface
# address; wildcard refuses. Portal turns itself off after
# enrollment handoff or TTL.
# bind = "192.168.50.1"
port = 8080
trusted_origin = "http://localhost:8765"
code_ttl_seconds = 600
session_ttl_seconds = 900

[control_center]
enabled = true
bind = "127.0.0.1"
port = 8765
# token_file = "/etc/pulpo/control-center-token"

[identity]
# idp_issuer = "https://login.microsoftonline.com/<tenant>/v2.0"
# idp_audience = "api://pulpo"
# jwks_path = "/etc/pulpo/idp-jwks.json"
crl_refresh_seconds = 3600
# CRL distribution points: one per issuing CA in the pinned chain
# (root + intermediate). http(s) CDP URLs or local paths a sync job
# drops CRL files at. Refresh verifies issuer/signature/freshness/
# monotonic CRL number before pinning; failure retains the old pin
# and reads UNKNOWN after its nextUpdate. Revocation latency bound
# is crl_refresh_seconds once points are configured; with none, it
# is the pinned CRL nextUpdate. See docs/DEPLOYMENT.md.
# crl_distribution_points = ["http://ca.example.local/crl/issuing.crl", "http://ca.example.local/crl/root.crl"]
crl_distribution_points = []
# ad_snapshot_path = "/etc/pulpo/ad-snapshot.json"
ad_base_dn = ""

[signed_act]
# The provider is verify-only intake: signing happens outside
# Pulpo, the finished act is presented and consumed once.
# require_stepup = true also consumes an authenticator token
# bound to the exact act hash at presentation.
require_stepup = false
max_ttl_seconds = 300

[retention]
# Local evidence is kept exactly 24 hours and exactly 10% of disk;
# older evidence belongs on customer external storage. Not selectable.
evidence_days = 1
portal_session_minutes = 15
'''


def check_config(config: DeploymentConfig) -> dict:
    """Per-section verdicts for `pulpo deploy check`. Read-only."""
    sections = {}

    def put(name, verdict, detail):
        sections[name] = {"verdict": verdict, "detail": detail}

    put("deployment", PASS,
        f"{config.name}, config_version "
        f"{config.get('deployment', 'config_version')}, state "
        f"{config.get('deployment', 'state_dir')}")
    on = [lane for lane in LANES if config.lane(lane)]
    put("lanes", PASS_WITH_BOUNDARIES if on else PASS,
        ("enabled: " + ", ".join(on) +
         "; enabled lanes narrow only, failure denies UNKNOWN")
        if on else "all lanes off; kernel behaves as before")
    store_notes = []
    for key in ("signer_enrollment", "stepup", "revocation_db"):
        path = config.state_path(key)
        store_notes.append(
            f"{key}={path} ({'exists' if path.exists() else 'will be created'})")
    put("stores", PASS, "; ".join(store_notes))
    if config.lane("portal"):
        put("portal", PASS_WITH_BOUNDARIES,
            f"bind {config.get('portal', 'bind')}:"
            f"{config.get('portal', 'port')} on the dedicated setup "
            "network; deployment wires that network, portal never "
            "reconfigures host networking")
    else:
        put("portal", PASS, "portal lane off (default)")
    cc = config.values["control_center"]
    put("control_center",
        PASS if cc["enabled"] else PASS_WITH_BOUNDARIES,
        f"{'enabled' if cc['enabled'] else 'disabled'} at "
        f"{cc['bind']}:{cc['port']}")
    ident = config.values["identity"]
    if config.lane("ad") and not ident["ad_snapshot_path"]:
        put("identity", UNKNOWN,
            "AD lane on but no ad_snapshot_path and no live "
            "transport supplied to this check; identity reads "
            "UNKNOWN until deployment supplies one")
    elif ident["idp_issuer"] and not ident["jwks_path"]:
        put("identity", UNKNOWN,
            "IdP issuer set but jwks_path missing; IdP MFA "
            "verification reads UNKNOWN until pinned JWKS supplied")
    else:
        points = ident["crl_distribution_points"]
        put("identity", PASS_WITH_BOUNDARIES,
            "IdP/AD seams configured as named; live proof is a "
            "deployment ceremony, not a config check; CRL refresh "
            + (f"{len(points)} distribution point(s) every "
               f"{ident['crl_refresh_seconds']}s"
               if points else
               "no distribution points configured -- revocation "
               "latency bound is the pinned CRL nextUpdate until "
               "crl_distribution_points are set"))
    if config.lane("signer"):
        put("signed_act", PASS_WITH_BOUNDARIES,
            "verify-only provider constructed from enrollment; "
            "signing stays outside Pulpo, presented acts are "
            "consumed once"
            + ("; authenticator step-up required at presentation"
               if config.get("signed_act", "require_stepup")
               else ""))
    else:
        put("signed_act", PASS, "signer lane off; no provider built")
    put("retention", PASS,
        f"evidence {config.get('retention', 'evidence_days')} days")
    verdicts = [s["verdict"] for s in sections.values()]
    overall = (FAIL if FAIL in verdicts else
               UNKNOWN if UNKNOWN in verdicts else
               PASS_WITH_BOUNDARIES
               if PASS_WITH_BOUNDARIES in verdicts else PASS)
    return {"schema": SCHEMA, "verdict": overall,
            "source": config.source, "sections": sections,
            "boundary": ("config check proves shape, not live "
                         "enterprise proof")}


@dataclass
class Deployment:
    """Assembled deployment: stores, portal, wiring, health.

    Construction never grants authority. Lanes that fail to build
    are recorded in lane_errors and read UNKNOWN in health; the
    wiring gate denies for them. Separable lanes keep working.
    """

    config: DeploymentConfig
    enrollment_store: Any = None
    stepup_store: Any = None
    authority: Any = None
    portal: Any = None
    ad_reader: Any = None
    signed_act_provider: Any = None
    lane_errors: dict = field(default_factory=dict)
    _providers: dict = field(default_factory=dict)
    crl_refresh_state: dict = field(default_factory=lambda: {
        "state": "not_run",
        "detail": "no CRL refresh has run in this process"})
    _crl_fetch: Any = None
    _crl_thread: Any = None
    _crl_stop: Any = None

    # -- construction -------------------------------------------------
    @classmethod
    def build(cls, config: DeploymentConfig, *,
              signed_act_provider: Optional[Callable] = None,
              workspace_gate=None, workspace_provider=None,
              grom_bank_gate=None, grom_subject_provider=None,
              bytecode_program=None, ad_transport=None,
              crl_fetch=None, crl_refresh_background: bool = True,
              clock=None) -> "Deployment":
        dep = cls(config=config)
        dep._crl_fetch = crl_fetch
        dep._providers = {
            "signed_act_provider": signed_act_provider,
            "workspace_gate": workspace_gate,
            "workspace_provider": workspace_provider,
            "grom_bank_gate": grom_bank_gate,
            "grom_subject_provider": grom_subject_provider,
            "bytecode_program": bytecode_program,
        }
        from .authenticator_stepup import AuthenticatorStepUpStore
        from .captive_portal import CaptivePortal, validate_setup_bind
        from .revocation_wiring import CanonicalRevocationAuthority
        from .signer_enrollment import SignerEnrollmentStore

        # Stores always construct (durable state is the product);
        # a corrupt store records UNKNOWN for its lanes, not a crash.
        try:
            dep.enrollment_store = SignerEnrollmentStore(
                config.state_path("signer_enrollment"),
                clock=clock).load()
        except Exception as exc:
            dep.lane_errors["signer"] = (
                f"enrollment store UNKNOWN: {exc}")
        try:
            dep.stepup_store = AuthenticatorStepUpStore(
                config.state_path("stepup"))
            dep.stepup_store.reading()
        except Exception as exc:
            dep.lane_errors["stepup"] = f"step-up store UNKNOWN: {exc}"
        try:
            db = config.state_path("revocation_db")
            db.parent.mkdir(parents=True, exist_ok=True)
            dep.authority = CanonicalRevocationAuthority(str(db))
        except Exception as exc:
            dep.lane_errors["revocation"] = (
                f"revocation authority UNKNOWN: {exc}")
        if config.lane("portal"):
            try:
                bind = validate_setup_bind(
                    config.get("portal", "bind"),
                    explicitly_enabled=True)
                dep.portal = CaptivePortal(
                    box_name=config.name,
                    trusted_origin=config.get("portal",
                                              "trusted_origin"),
                    setup_state=lambda: (
                        "setup" if not dep._any_signer()
                        else "enrolled"),
                    store_health=lambda: dep.health()["verdict"],
                    generation=lambda: (
                        dep.authority.current()
                        if dep.authority else 0),
                    code_ttl_seconds=config.get(
                        "portal", "code_ttl_seconds"),
                    session_ttl_seconds=config.get(
                        "portal", "session_ttl_seconds"))
                dep.portal_bind = bind
            except Exception as exc:
                dep.lane_errors["portal"] = f"portal UNKNOWN: {exc}"
        if config.lane("ad"):
            try:
                dep.ad_reader = cls._build_ad_reader(
                    config, ad_transport)
                if dep.ad_reader is None:
                    dep.lane_errors["ad"] = (
                        "AD lane on but no snapshot path or live "
                        "transport supplied; identity UNKNOWN")
            except Exception as exc:
                dep.lane_errors["ad"] = f"AD reader UNKNOWN: {exc}"
        for lane, provider in (
                ("workspace", workspace_gate),
                ("grom_bank", grom_bank_gate),
                ("bytecode", bytecode_program)):
            if config.lane(lane) and provider is None:
                dep.lane_errors[lane] = (
                    f"{lane} lane on but deployment supplied no "
                    "component; lane denies UNKNOWN until wired")
        if config.lane("signer") and signed_act_provider is None:
            # Assembled provider: verify-only intake constructed
            # from config + enrollment. A deployment-supplied
            # callable (callback/KMS/PKCS#11 service) still wins.
            try:
                from .signed_act_provider import SignedActProvider
                dep.signed_act_provider = SignedActProvider(
                    enrollment_store=dep.enrollment_store,
                    authority=dep.authority,
                    stepup_store=dep.stepup_store,
                    require_stepup=config.get(
                        "signed_act", "require_stepup"),
                    max_ttl_seconds=config.get(
                        "signed_act", "max_ttl_seconds"),
                    replay_path=(Path(config.get(
                        "deployment", "state_dir"))
                        / "signed-act-replay.jsonl"))
                dep._providers["signed_act_provider"] = (
                    dep.signed_act_provider)
            except Exception as exc:
                dep.lane_errors.setdefault(
                    "signer",
                    f"signed-act provider UNKNOWN: {exc}; lane "
                    "denies UNKNOWN until wired")
        elif signed_act_provider is not None:
            dep.signed_act_provider = signed_act_provider
        if crl_refresh_background and config.lane("signer") \
                and config.get("identity",
                               "crl_distribution_points") \
                and dep.enrollment_store is not None:
            dep.start_crl_refresh_thread()
        return dep

    @staticmethod
    def _build_ad_reader(config, ad_transport):
        from .ad_identity import AdIdentityReader, SnapshotTransport
        if ad_transport is not None:
            return AdIdentityReader(
                ad_transport,
                base_dn=config.get("identity", "ad_base_dn"),
                bind_identity_class="deployment-supplied transport",
                source_label="live-transport", live=True)
        snapshot = config.get("identity", "ad_snapshot_path")
        if not snapshot:
            return None
        data = json.loads(Path(snapshot).read_text())
        if not isinstance(data, dict) or not isinstance(
                data.get("entries"), list):
            raise DeploymentError(
                "AD snapshot must be JSON {base_dn, entries: [...]}",
                verdict=UNKNOWN)
        return AdIdentityReader(
            SnapshotTransport(data["entries"], label="snapshot"),
            base_dn=data.get("base_dn",
                             config.get("identity", "ad_base_dn")),
            bind_identity_class="snapshot export (no bind)",
            source_label="snapshot", live=False)

    def _any_signer(self) -> bool:
        try:
            return bool(self.enrollment_store
                        and self.enrollment_store.reading()["signers"])
        except Exception:
            return False


    # -- CRL refresh (deployment layer, never kernel hot path) -------
    def _fetch_crl_source(self, source: str) -> bytes:
        """Fetch one distribution point, size-capped. The CRL is
        verified against the pinned issuer before anything pins;
        transport trust is not revocation trust (CDPs are commonly
        plain HTTP because the CRL itself is signed)."""
        if self._crl_fetch is not None:
            raw = self._crl_fetch(source)
        elif source.startswith(("http://", "https://")):
            import urllib.request
            request = urllib.request.Request(
                source, headers={"User-Agent": "Pulpo-CRL-refresh"})
            with urllib.request.urlopen(request, timeout=10) as resp:
                raw = resp.read(1_048_577)
        else:
            path = source[7:] if source.startswith("file://") \
                else source
            raw = Path(path).read_bytes()[:1_048_577]
        if not isinstance(raw, (bytes, bytearray)) \
                or len(raw) > 1_048_576:
            raise DeploymentError(
                f"CRL source {source} returned oversize/non-bytes "
                "data; refused", verdict=UNKNOWN)
        return bytes(raw)

    def refresh_crls(self, *,
                     refreshed_by: str = "deployment-crl-refresh"
                     ) -> dict:
        """One CRL refresh cycle over the configured distribution
        points. Fetch/verify/pin per (signer, issuer); failure
        retains the old pin and reads UNKNOWN -- freshness is never
        extended silently. A refresh that newly revokes a chain
        certificate drops queued signed acts and bumps the
        revocation authority generation so pending acts/permits
        bound to the old generation drop (drop-not-return).
        Long-lived kernel wiring registries are snapshots: rebuild
        wiring after a revoking refresh (the generation bump
        refuses old-generation acts at the stale registry, and
        provider intake verifies against a fresh registry)."""
        from .ad_identity import refresh_crl_pin
        from .signer_enrollment import EnrollmentStoreError
        points = list(self.config.get(
            "identity", "crl_distribution_points") or [])
        interval = self.config.get("identity", "crl_refresh_seconds")
        results = []
        if self.enrollment_store is None:
            state = {
                "state": UNKNOWN, "verdict": UNKNOWN,
                "detail": "enrollment store unavailable; CRL "
                          "refresh cannot pin, revocation state "
                          "UNKNOWN",
                "distribution_points": points,
                "refresh_interval_seconds": interval,
                "results": [], "generation": None,
                "dropped_pending": 0,
            }
            self.crl_refresh_state = state
            return state
        try:
            targets = self.enrollment_store.crl_refresh_targets()
        except Exception as exc:
            targets = []
            results.append({
                "verdict": UNKNOWN,
                "detail": f"CRL targets UNKNOWN: {exc}"})
        if not points:
            state = {
                "state": "not_configured",
                "verdict": PASS_WITH_BOUNDARIES,
                "detail": ("no crl_distribution_points configured; "
                           "revocation latency bound is the pinned "
                           "CRL nextUpdate -- set distribution "
                           "points to bound it by "
                           "crl_refresh_seconds"),
                "distribution_points": [],
                "refresh_interval_seconds": interval,
                "targets": len(targets),
                "results": results, "generation": None,
                "dropped_pending": 0,
            }
            self.crl_refresh_state = state
            return state
        covered = set()
        bump_required = False
        for source in points:
            try:
                raw = self._fetch_crl_source(source)
            except Exception as exc:
                results.append({
                    "source": source, "verdict": UNKNOWN,
                    "detail": f"CRL fetch failed "
                              f"({type(exc).__name__}: {exc}); "
                              "previous pins retained, freshness "
                              "UNKNOWN after pinned nextUpdate"})
                continue
            try:
                from cryptography import x509 as _x509
                try:
                    fetched = _x509.load_pem_x509_crl(raw)
                except Exception:
                    fetched = _x509.load_der_x509_crl(raw)
                issuer = fetched.issuer.rfc4514_string()
            except Exception:
                results.append({
                    "source": source, "verdict": UNKNOWN,
                    "detail": "fetched CRL unparseable; previous "
                              "pins retained"})
                continue
            matched = [t for t in targets if t["issuer"] == issuer]
            if not matched:
                results.append({
                    "source": source, "issuer": issuer,
                    "verdict": PASS_WITH_BOUNDARIES,
                    "detail": "CRL issuer matches no enrolled "
                              "signer chain; nothing pinned"})
                continue
            for target in matched:
                covered.add((target["signer_id"], issuer))
                previous_pin = None
                if target["pinned_next_update"]:
                    previous_pin = {
                        "crl_number":
                            target["pinned_crl_number"],
                        "this_update":
                            target["pinned_this_update"],
                        "next_update":
                            target["pinned_next_update"],
                    }
                checked = refresh_crl_pin(
                    lambda raw=raw: raw,
                    pinned_ca_pem=target["issuer_pem"].encode(),
                    previous_pin=previous_pin,
                    now=datetime.datetime.now(datetime.timezone.utc))
                if checked["verdict"] != PASS:
                    results.append({
                        "source": source,
                        "signer_id": target["signer_id"],
                        "issuer": issuer, "verdict": UNKNOWN,
                        "detail": "; ".join(
                            checked.get("boundaries") or [])
                        or "CRL verification UNKNOWN; previous "
                           "pin retained"})
                    continue
                try:
                    outcome = self.enrollment_store.refresh_crl(
                        target["signer_id"],
                        checked["pin"]["crl_pem"],
                        refreshed_by=refreshed_by, source=source)
                except EnrollmentStoreError as exc:
                    results.append({
                        "source": source,
                        "signer_id": target["signer_id"],
                        "issuer": issuer, "verdict": exc.verdict,
                        "detail": exc.reason})
                    continue
                bump_required = bump_required or bool(
                    outcome.get("generation_bump_required"))
                results.append({
                    "source": source,
                    "signer_id": target["signer_id"],
                    "issuer": issuer,
                    "verdict": outcome["verdict"],
                    "changed": outcome["changed"],
                    "chain_revoked": outcome["chain_revoked"],
                    "crl_number": outcome["crl_number"],
                    "next_update": outcome["next_update"],
                    "detail": outcome["detail"]})
        for target in targets:
            if (target["signer_id"], target["issuer"]) not in covered:
                results.append({
                    "signer_id": target["signer_id"],
                    "issuer": target["issuer"], "verdict": UNKNOWN,
                    "detail": "no distribution point supplied a "
                              "CRL for this issuer; previous pin "
                              "retained, revocation UNKNOWN after "
                              f"pinned nextUpdate "
                              f"{target['pinned_next_update']}"})
        dropped = 0
        generation = None
        bump_detail = None
        if bump_required:
            provider = self.signed_act_provider
            if provider is not None and hasattr(
                    provider, "drop_pending"):
                dropped = provider.drop_pending(
                    "crl-refresh: certificate revoked")
            if self.authority is not None:
                generation = self.authority.bump(
                    "crl-refresh: certificate revoked")
            if generation is None:
                bump_detail = (
                    "revocation authority generation bump "
                    "unavailable/UNKNOWN; queued acts dropped "
                    "here, but pending permits bound to the old "
                    "generation may not drop until the authority "
                    "is reconciled -- stated, not hidden")
                results.append({"verdict": UNKNOWN,
                                "detail": bump_detail})
        verdicts = [r["verdict"] for r in results]
        if UNKNOWN in verdicts or FAIL in verdicts:
            verdict = UNKNOWN
        elif PASS_WITH_BOUNDARIES in verdicts or bump_required:
            verdict = PASS_WITH_BOUNDARIES
        else:
            verdict = PASS
        state = {
            "state": "ran", "verdict": verdict,
            "detail": ("revocation latency bound is "
                       "crl_refresh_seconds plus fetch time; "
                       "failure retains the old pin and reads "
                       "UNKNOWN after its nextUpdate"),
            "distribution_points": points,
            "refresh_interval_seconds": interval,
            "targets": len(targets),
            "results": results,
            "generation": generation,
            "dropped_pending": dropped,
            "last_run_at": datetime.datetime.now(
                datetime.timezone.utc).isoformat(),
        }
        self.crl_refresh_state = state
        return state

    def start_crl_refresh_thread(self) -> bool:
        """Background refresh loop at crl_refresh_seconds. Runs in
        the deployment layer only; the kernel hot path never
        fetches. First cycle runs immediately."""
        if self._crl_thread is not None \
                and self._crl_thread.is_alive():
            return False
        self._crl_stop = threading.Event()
        interval = self.config.get(
            "identity", "crl_refresh_seconds")

        def loop():
            while not self._crl_stop.is_set():
                try:
                    self.refresh_crls()
                except Exception as exc:  # never kill the loop
                    self.crl_refresh_state = {
                        "state": UNKNOWN, "verdict": UNKNOWN,
                        "detail": f"CRL refresh cycle failed: "
                                  f"{exc}; previous pins retained",
                        "results": []}
                self._crl_stop.wait(interval)

        self._crl_thread = threading.Thread(
            target=loop, name="pulpo-crl-refresh", daemon=True)
        self._crl_thread.start()
        return True

    def stop_crl_refresh_thread(self) -> None:
        if self._crl_stop is not None:
            self._crl_stop.set()

    # -- wiring ---------------------------------------------------------
    def wiring_config(self):
        from .kernel_wiring import WiringConfig
        registry = None
        if self.config.lane("signer") and self.enrollment_store:
            try:
                registry = self.enrollment_store.registry()
            except Exception as exc:
                self.lane_errors["signer"] = (
                    f"signer registry UNKNOWN: {exc}")
        return WiringConfig(
            revocation=self.config.lane("revocation"),
            workspace=self.config.lane("workspace"),
            signer=self.config.lane("signer"),
            grom_bank=self.config.lane("grom_bank"),
            bytecode=self.config.lane("bytecode"),
            authority=self.authority,
            workspace_gate=self._providers.get("workspace_gate"),
            workspace_provider=self._providers.get(
                "workspace_provider"),
            signer_registry=registry,
            signed_act_provider=self._providers.get(
                "signed_act_provider"),
            grom_bank_gate=self._providers.get("grom_bank_gate"),
            grom_subject_provider=self._providers.get(
                "grom_subject_provider"),
            bytecode_program=self._providers.get("bytecode_program"))

    def kernel(self, policy, kernel_secret=None, state=None):
        """GovernanceKernel with this deployment's wiring lanes."""
        from .kernel import GovernanceKernel
        return GovernanceKernel(
            policy, kernel_secret, state=state,
            wiring=self.wiring_config())

    # -- health ---------------------------------------------------------
    def health(self) -> dict:
        lanes = {}
        for lane in LANES:
            enabled = self.config.lane(lane)
            if not enabled:
                lanes[lane] = {"state": "off",
                               "detail": "lane disabled in config"}
            elif lane in self.lane_errors:
                lanes[lane] = {"state": UNKNOWN,
                               "detail": self.lane_errors[lane]}
            else:
                lanes[lane] = {
                    "state": "wired",
                    "detail": "enabled; narrows only, failure "
                              "denies UNKNOWN"}
        stores = {}
        if self.enrollment_store is not None:
            try:
                reading = self.enrollment_store.reading()
                stores["signer_enrollment"] = {
                    "verdict": reading["verdict"],
                    "signers": len(reading["signers"])}
            except Exception as exc:
                stores["signer_enrollment"] = {
                    "verdict": UNKNOWN, "detail": str(exc)}
        else:
            stores["signer_enrollment"] = {"verdict": UNKNOWN}
        if self.stepup_store is not None:
            try:
                reading = self.stepup_store.reading()
                stores["stepup"] = {
                    "verdict": reading.get("verdict", UNKNOWN),
                    "credentials": len(
                        reading.get("credentials") or {})}
            except Exception as exc:
                stores["stepup"] = {"verdict": UNKNOWN,
                                    "detail": str(exc)}
        else:
            stores["stepup"] = {"verdict": UNKNOWN}
        verdicts = [lane["state"] for lane in lanes.values()]
        store_verdicts = [s["verdict"] for s in stores.values()]
        if UNKNOWN in verdicts or UNKNOWN in store_verdicts \
                or self.crl_refresh_state.get("verdict") == UNKNOWN:
            overall = UNKNOWN
        elif any(v == "wired" for v in verdicts):
            overall = PASS_WITH_BOUNDARIES
        else:
            overall = PASS
        return {
            "schema": SCHEMA,
            "verdict": overall,
            "deployment": self.config.name,
            "config_source": self.config.source,
            "lanes": lanes,
            "stores": stores,
            "generation": (self.authority.current()
                           if self.authority else None),
            "signed_act": (
                self.signed_act_provider.reading()
                if hasattr(self.signed_act_provider, "reading")
                else {"state": "deployment-supplied callable"}
                if self.signed_act_provider is not None
                else {"state": "absent",
                      "detail": "signer lane off or provider "
                                "unavailable; lane denies UNKNOWN"}),
            "crl_refresh": dict(self.crl_refresh_state),
            "portal": (self.portal.operator_status()
                       if self.portal else
                       {"enabled": False,
                        "detail": "portal lane off or unavailable"}),
            "boundary": (
                "assembled deployment shape; tested is not live "
                "enterprise proof; authentication establishes "
                "identity, the permit remains the authority "
                "boundary"),
        }


def default_config_path() -> Path:
    override = os.environ.get("PULPO_DEPLOYMENT_CONFIG")
    if override:
        return Path(override)
    return Path("/etc/pulpo/deployment.toml")
