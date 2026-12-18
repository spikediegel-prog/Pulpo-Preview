"""First-boot provisioner for an installed Pulpo deployment.

The ISO image ships no secrets and no policy: baking either into
an image every install shares would make every box's kernel
secret public. ``pulpo deploy firstboot`` runs once on the
installed system (pulpo-firstboot.service, before kernel and
Control Center) and generates, on that box only:

- ``service-secret`` and ``kernel-secret`` — distinct random
  secrets, mode 0600, never printed, never logged;
- ``policy.json`` — the stated default policy, written LAST as
  the commit marker: ``allowed_actions = ["read", "plan"]``,
  ``max_cost = 1``. That is the narrowest profile the codebase
  names (pulpo.profiles read/plan): no write action is permitted
  until the operator edits the policy file, which is their
  authority act, stated here rather than granted silently. The
  launcher rejects approval-gated policy keys, so there is no
  approval-gated default to write; widening is an operator edit.
- ``deployment.toml`` from the example, only if absent;
- state directories under the deployment state dir, 0700.

Idempotent: a complete provisioned set is verified and left
byte-for-byte untouched. A partial set (some but not all of
policy/secrets) refuses UNKNOWN and writes nothing — a half-
provisioned box is an operator decision, never auto-repaired,
because auto-repair could rotate a secret another component
already trusts or resurrect a policy the operator deleted.

The captive portal is never enabled here: no portal marker, no
portal.env. Portal enablement is a deliberate operator act on a
dedicated setup network (docs/DEPLOYMENT.md).

This module grants no authority. It provisions the files the
kernel launcher requires; every decision still comes from the
kernel under the operator's policy.
"""

from __future__ import annotations

import json
import os
import pwd
import secrets
import stat
from pathlib import Path

DEFAULT_POLICY = {"allowed_actions": ["read", "plan"], "max_cost": 1}
POLICY_NAME = "policy.json"
SERVICE_SECRET_NAME = "service-secret"
KERNEL_SECRET_NAME = "kernel-secret"
CONFIG_NAME = "deployment.toml"
PORTAL_MARKER_NAME = "portal-enabled"
STATE_SUBDIRS = ("control-center", "signer-enrollment",
                 "authenticator-stepup")

BOUNDARY = (
    "secrets generated on this box only, never printed; default "
    "policy permits read/plan at max_cost 1 and nothing else "
    "until the operator edits policy.json; portal stays disabled "
    "until the operator enables it on a setup network"
)


class FirstbootError(Exception):
    def __init__(self, verdict: str, reason: str):
        super().__init__(reason)
        self.verdict = verdict
        self.reason = reason


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_exclusive(path: Path, data: bytes, mode: int) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(path, mode)


def _chown(path: Path, owner: str | None) -> None:
    """Chown to the pulpo system user when we can; never guess.

    Runs as root from the firstboot unit, where the sysusers.d
    entry has created the user. In tests and operator shells the
    owner may not exist or we may not be root: ownership then
    stays with the invoking user and the result says so.
    """
    if not owner or os.geteuid() != 0:
        return
    try:
        entry = pwd.getpwnam(owner)
    except KeyError:
        return
    os.chown(path, entry.pw_uid, entry.pw_gid)


def _verify_existing(etc_dir: Path) -> None:
    """A complete set must also be a sane set, or UNKNOWN."""
    for name in (SERVICE_SECRET_NAME, KERNEL_SECRET_NAME):
        path = etc_dir / name
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise FirstbootError(
                "UNKNOWN",
                f"{name} is group/world-readable (mode {mode:04o}); "
                "refusing to treat this box as provisioned")
        if not path.read_bytes().strip():
            raise FirstbootError("UNKNOWN", f"{name} is empty")
    service = (etc_dir / SERVICE_SECRET_NAME).read_bytes().strip()
    kernel = (etc_dir / KERNEL_SECRET_NAME).read_bytes().strip()
    if service == kernel:
        raise FirstbootError(
            "UNKNOWN",
            "service and kernel secrets are identical; the service "
            "secret must be domain-separated from the kernel secret")
    try:
        policy = json.loads(
            (etc_dir / POLICY_NAME).read_text(encoding="utf-8"))
    except ValueError as exc:
        raise FirstbootError(
            "UNKNOWN", f"policy.json is not valid JSON: {exc}") from exc
    if not isinstance(policy, dict) or set(policy) != {
            "allowed_actions", "max_cost"}:
        raise FirstbootError(
            "UNKNOWN",
            "policy.json must set exactly allowed_actions and max_cost")


def provision_firstboot(etc_dir: Path | str = "/etc/pulpo",
                        state_dir: Path | str = "/var/lib/pulpo",
                        owner: str | None = "pulpo") -> dict:
    """Provision first-boot files; see module docstring.

    Returns a verdict dict with no secret values in it. Raises
    FirstbootError (UNKNOWN) on partial or insane existing state,
    having written nothing.
    """
    etc_dir = Path(etc_dir)
    state_dir = Path(state_dir)
    names = (POLICY_NAME, SERVICE_SECRET_NAME, KERNEL_SECRET_NAME)
    present = [name for name in names if (etc_dir / name).exists()]

    if present and len(present) != len(names):
        missing = [name for name in names if name not in present]
        raise FirstbootError(
            "UNKNOWN",
            "partial first-boot state: present "
            f"{', '.join(present)}; missing {', '.join(missing)}; "
            "refusing to auto-repair — operator decision required")
    if len(present) == len(names):
        _verify_existing(etc_dir)
        verdict = "PASS"
        actions = ["already provisioned; nothing overwritten"]
    else:
        etc_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(etc_dir, 0o750)
        _chown(etc_dir, owner)
        service_secret = secrets.token_urlsafe(48)
        kernel_secret = secrets.token_urlsafe(48)
        while kernel_secret == service_secret:  # practically never
            kernel_secret = secrets.token_urlsafe(48)
        # Secrets first, policy last: policy.json is the commit
        # marker the firstboot unit conditions on, so a crash
        # mid-provision leaves a partial set that refuses loudly
        # instead of a policy with no secrets behind it.
        for name, value in ((SERVICE_SECRET_NAME, service_secret),
                            (KERNEL_SECRET_NAME, kernel_secret)):
            path = etc_dir / name
            _write_exclusive(path, (value + "\n").encode(), 0o600)
            _chown(path, owner)
        policy_path = etc_dir / POLICY_NAME
        _write_exclusive(
            policy_path,
            (json.dumps(DEFAULT_POLICY, indent=2) + "\n").encode(),
            0o600)
        _chown(policy_path, owner)
        _fsync_dir(etc_dir)
        verdict = "PASS_WITH_BOUNDARIES"
        actions = [
            "generated service-secret and kernel-secret (0600, "
            "distinct, not printed)",
            "wrote default policy.json: allowed_actions "
            "read/plan, max_cost 1",
        ]

    config_path = etc_dir / CONFIG_NAME
    if not config_path.exists():
        from .deployment import example_config
        etc_dir.mkdir(parents=True, exist_ok=True)
        _write_exclusive(config_path, example_config().encode(), 0o640)
        _chown(config_path, owner)
        _fsync_dir(etc_dir)
        actions.append("wrote deployment.toml from the example "
                       "(portal lane off)")
    else:
        # The image ships the config root-owned 0644 (the squashfs
        # cannot carry the pulpo group); tighten it now that the
        # pulpo user exists. Content is never touched.
        try:
            os.chmod(config_path, 0o640)
            _chown(config_path, owner)
        except OSError:
            pass

    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    _chown(state_dir, owner)
    for sub in STATE_SUBDIRS:
        path = state_dir / sub
        path.mkdir(exist_ok=True)
        os.chmod(path, 0o700)
        _chown(path, owner)
    actions.append(f"state directories ready under {state_dir} (0700)")

    portal_enabled = (etc_dir / PORTAL_MARKER_NAME).exists()
    if portal_enabled:
        actions.append("portal marker already present (operator-"
                       "enabled earlier); left untouched")
    else:
        actions.append("portal left disabled (no marker written)")

    return {
        "verdict": verdict,
        "etc_dir": str(etc_dir),
        "state_dir": str(state_dir),
        "default_policy": dict(DEFAULT_POLICY),
        "portal_enabled": portal_enabled,
        "actions": actions,
        "boundary": BOUNDARY,
    }
