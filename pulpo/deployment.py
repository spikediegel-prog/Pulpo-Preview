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

import json
import os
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
        "ad_snapshot_path": ("path", None),
        "ad_base_dn": ("str", ""),
    },
    "signed_act": {
        "require_stepup": ("bool", False),
        "max_ttl_seconds": ("int", 300),
    },
    "retention": {
        "evidence_days": ("int", 365),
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
    ("retention", "evidence_days"): (1, 36500),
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
evidence_days = 365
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
        put("identity", PASS_WITH_BOUNDARIES,
            "IdP/AD seams configured as named; live proof is a "
            "deployment ceremony, not a config check")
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

    # -- construction -------------------------------------------------
    @classmethod
    def build(cls, config: DeploymentConfig, *,
              signed_act_provider: Optional[Callable] = None,
              workspace_gate=None, workspace_provider=None,
              grom_bank_gate=None, grom_subject_provider=None,
              bytecode_program=None, ad_transport=None,
              clock=None) -> "Deployment":
        dep = cls(config=config)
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
        if UNKNOWN in verdicts or UNKNOWN in store_verdicts:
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
