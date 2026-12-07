"""Destination-local permits — PSAT wire v1.1, Preview port.

This is the wire v1.1 permit model, with the one change that makes
this the first *real* PSAT code instead of the PoC: the pinned
handler is Preview's real ``GovernanceKernel`` (``pulpo/kernel.py``),
pinned at the Preview main commit below — not the PoC's simulated
handler (``psat-poc-simulated-kernel-v1``). The simulated handler
does not exist anywhere in this package.

What stays exactly as in wire v1.1 (private PSAT repo, commit
cff1e1ca):
  * The origin's Ed25519 signature authenticates origin only and
    does NOT carry destination authority. Destination authority is
    a destination-local permit, issued and held under destination
    policy, covering the exact tuple
    (intent_hash, handler_id, handler_version, destination_node_id)
    plus a scope. The origin never creates a permit: it only
    references one, by permit_id, in the envelope's authority layer.
  * Canonical intent is what the destination's pinned handler
    computes — verified at the destination, never a trusted
    transcription. ``recompute_intent`` consults only the
    destination's pinned handler table, built at destination setup
    from local pinned data.

What is new here — the kernel backing:
  * The pinned handler table maps (handler, version, artifact,
    code_hash) to TWO intents for the same action: the PSAT wire
    intent dict (what the envelope hashes) and the real Preview
    ``Intent`` (what the kernel evaluates). Both name the same
    action on the same destination node; they are two spellings of
    one authorized act, and they are compared, never substituted.
  * Issuing a destination-local PSAT permit ALSO mints a real
    kernel permit: the destination asks its ``GovernanceKernel``
    to ``evaluate`` the pinned kernel intent. If the kernel denies,
    no PSAT permit is issued. The kernel's permit token is stored
    alongside the PSAT permit and is spent — once — by
    ``GovernanceKernel.consume`` at execute time. That consume is
    the destination kernel's second permit check: it verifies the
    token, its intent binding, and its expiry, spends it once in
    kernel state, and records the outcome in the kernel audit chain.
  * The kernel's permit TTL must match the PSAT permit TTL
    (60 s, ``DEFAULT_PERMIT_TTL_NS``): build the destination
    kernel's policy with ``permit_ttl_ns=DEFAULT_PERMIT_TTL_NS``.
    If they ever disagree, the kernel's own expiry still fails
    closed at consume — the two expiries can only make a permit
    die sooner, never live longer.

Persistence decision (v1.1, G5 — unchanged): permits live
IN-MEMORY ONLY. A destination restart loses every live permit —
fail-closed. The replay-store recovery checkpoint is the restore
proof and does NOT rely on policy volatility.
"""
import uuid

from pulpo.kernel import GovernanceKernel, Intent
from pulpo.psat.canonical import hash_obj, sha256_hex
from pulpo.psat.drift import GovernedClock

# Pinned handler / kernel identity for the first real build.
# The handler IS Preview's GovernanceKernel, pinned at the Preview
# main commit this branch was built from. The pin is ENFORCED, not
# documentary: DestinationPolicy takes no handler_id /
# handler_version / kernel_commit overrides, and issue_permit
# takes none either — a handler-version or kernel-commit change
# is a code change to these constants, never a silent runtime
# override. (Review F5, 2026-12-03.)
HANDLER_ID = "pulpo.kernel.GovernanceKernel"
HANDLER_VERSION = "1"
KERNEL_COMMIT = "83fc1fbb3efdaf75818fe4f51e9f7d6ea84517cd"

DEFAULT_PERMIT_TTL_NS = 60_000_000_000  # 60 s, as in wire v1.1


class PermitRefused(Exception):
    """A destination-local permit check failed. ``check`` names it."""

    def __init__(self, check: str, reason: str):
        super().__init__(f"{check}: {reason}")
        self.check = check
        self.reason = reason


class IntentRecomputeError(Exception):
    """The destination cannot recompute the canonical intent locally."""


def pinned_handler_table(artifact_name: str, code_hash: str,
                         wire_intent: dict, kernel_intent: Intent) -> dict:
    """Build the pinned handler table for one artifact.

    Called at destination setup, from local pinned data only (the
    artifact bytes the destination holds and the handler it pins).
    Never built from wire bytes. Each entry maps the sealed handler
    identity to the wire intent dict AND the real kernel Intent for
    the same act.
    """
    return {(HANDLER_ID, HANDLER_VERSION, artifact_name, code_hash):
            (dict(wire_intent), kernel_intent)}


def recompute_intent(*, policy: "DestinationPolicy", handler_id: str,
                     handler_version: str, artifact_name: str,
                     code_hash: str) -> tuple[dict, Intent]:
    """Recompute the canonical intent from the destination's pinned
    handler table. Inputs are the sealed handler identity, the
    artifact name, and the sealed code hash — never the origin's
    transcribed intent, which is checked *against* this result by
    the caller. Returns (wire_intent, kernel_intent). Raises
    IntentRecomputeError if no pinned handler computes an intent
    for this tuple.
    """
    key = (handler_id, handler_version, artifact_name, code_hash)
    entry = policy.pinned_intents.get(key)
    if entry is None:
        raise IntentRecomputeError(
            f"no pinned handler computes an intent for "
            f"handler={handler_id} v{handler_version} "
            f"artifact={artifact_name} code_hash={code_hash[:16]}... "
            f"(pinned kernel {policy.kernel_commit})")
    wire_intent, kernel_intent = entry
    return dict(wire_intent), kernel_intent


def _checked_pinned_keys(pinned_keys: dict | None) -> dict[str, tuple[str, str]]:
    """Validate a pinned-keys mapping: each entry a
    (public_hex, fingerprint) pair whose fingerprint is the
    SHA-256 of its public key. A mismatched pin fails closed
    at setup, never at delivery time."""
    checked: dict[str, tuple[str, str]] = {}
    for node_id, entry in dict(pinned_keys or {}).items():
        if (not isinstance(entry, (tuple, list)) or len(entry) != 2):
            raise TypeError(
                f"pinned key for {node_id} must be a "
                "(public_hex, fingerprint) pair")
        public_hex, fingerprint = entry
        if fingerprint != sha256_hex(bytes.fromhex(public_hex)):
            raise TypeError(
                f"pinned key for {node_id}: fingerprint does not "
                "match its public key")
        checked[node_id] = (public_hex, fingerprint)
    return checked


class DestinationPolicy:
    """The destination's local permit registry + pinned handlers,
    backed by the real GovernanceKernel.

    Permits live here, are issued here, and are checked here. The
    envelope carries only a reference (permit_id + the claimed
    tuple) so the destination can look the permit up and compare.
    Each registry permit also holds the real kernel permit token
    minted for the same pinned intent; the token is spent by
    ``GovernanceKernel.consume`` at execute time and by nothing
    else.
    """

    def __init__(self, *, destination_node_id: str,
                 kernel: GovernanceKernel,
                 pinned_intents: dict,
                 pinned_keys: dict | None = None):
        if kernel is None:
            raise TypeError(
                "DestinationPolicy requires a GovernanceKernel: "
                "a destination without a real kernel has no authority")
        self.destination_node_id = destination_node_id
        self.kernel = kernel
        # Pin enforced (review F5): no constructor overrides for
        # handler identity — the pinned constants above are the
        # only values a policy can hold.
        self.handler_id = HANDLER_ID
        self.handler_version = HANDLER_VERSION
        self.kernel_commit = KERNEL_COMMIT
        self.pinned_intents = dict(pinned_intents)
        # Q3 custody: the pinned public keys are part of the
        # destination policy, not a loose roster. node_id ->
        # (public_hex, fingerprint). Initial trust is seeded
        # here at setup from local pinned data; every later
        # mutation goes through pulpo.psat.custody, never
        # through a direct edit of this dict.
        self.pinned_keys = _checked_pinned_keys(pinned_keys)
        # Revoked key fingerprints: fingerprint -> reason.
        # A tombstone is permanent: a revoked fingerprint can
        # never be pinned again.
        self.revoked_key_fingerprints: dict[str, str] = {}
        # Append-only record of every applied trust change
        # (signed pin/rotate records + local revocations).
        # Downstream evidence only, never permission.
        self.trust_changes: list[dict] = []
        self.permits: dict[str, dict] = {}
        self.revoked_ids: dict[str, str] = {}  # permit_id -> reason
        self._kernel_tokens: dict[str, tuple[str, Intent]] = {}

    def seed_pinned_keys(self, roster: dict) -> None:
        """Setup-time initial pinning only.

        Called by ``DestinationNode`` when the policy holds no
        pinned keys yet: the constructor roster seeds initial
        trust from local pinned data, exactly like the pinned
        handler table. If the policy already pins keys, the
        roster must agree exactly — two disagreeing trust
        sources refuse. This is the ONLY write to
        ``pinned_keys`` outside ``pulpo.psat.custody``; every
        later change is a ceremony, never a seed.
        """
        checked = _checked_pinned_keys(roster)
        if self.pinned_keys:
            if checked != self.pinned_keys:
                raise TypeError(
                    "roster disagrees with destination policy pinned keys")
        else:
            self.pinned_keys.update(checked)

    # -- issuance (destination operator only) ------------------------
    def issue_permit(self, *, intent_hash: str, scope: dict,
                     ttl_ns: int = DEFAULT_PERMIT_TTL_NS,
                     issued_at_ns: int | None = None) -> dict:
        """Issue a destination-local permit for one pinned intent,
        and mint the real kernel permit for the same intent.

        Fail-closed at issuance: the (intent_hash, scope) must match
        a pinned intent exactly — the destination only issues permits
        for intents its pinned handler can compute. Otherwise
        ValueError; nothing is issued. Then the kernel must allow
        the pinned kernel intent; if it denies, ValueError and
        nothing is issued — a PSAT permit never exists without a
        live kernel permit behind it.
        """
        # Pin enforced (review F5): issuance is only ever for the
        # pinned handler identity — no caller-supplied override.
        handler_id = self.handler_id
        handler_version = self.handler_version
        match = None
        kernel_intent = None
        for (h_id, h_ver, _artifact, _code_hash), (wire_intent, k_intent) in self.pinned_intents.items():
            if (h_id, h_ver) != (handler_id, handler_version):
                continue
            if hash_obj(wire_intent) != intent_hash:
                continue
            if {"action": wire_intent["action"], "resource": wire_intent["resource"],
                    "cost_ceiling": wire_intent["cost_ceiling"]} != scope:
                continue
            match = wire_intent
            kernel_intent = k_intent
            break
        if match is None or kernel_intent is None:
            raise ValueError(
                "refusing to issue: no pinned intent matches "
                f"(intent_hash={intent_hash[:16]}..., scope={scope})")
        decision = self.kernel.evaluate(kernel_intent)
        if decision.outcome != "allow" or not decision.permit:
            raise ValueError(
                "refusing to issue: GovernanceKernel denied the pinned "
                f"intent ({decision.outcome}: {decision.reason})")
        now = GovernedClock.wall_ns() if issued_at_ns is None else issued_at_ns
        permit = {
            "permit_id": uuid.uuid4().hex,
            "intent_hash": intent_hash,
            "handler_id": handler_id,
            "handler_version": handler_version,
            "destination_node_id": self.destination_node_id,
            "scope": dict(scope),
            "issued_at_ns": now,
            "expires_at_ns": now + ttl_ns,
            "revoked": False,
            "revocation_reason": None,
        }
        self.permits[permit["permit_id"]] = permit
        self._kernel_tokens[permit["permit_id"]] = (decision.permit, kernel_intent)
        return dict(permit)

    # -- lookup --------------------------------------------------------
    def lookup(self, permit_id: str) -> dict | None:
        return self.permits.get(permit_id)

    def kernel_permit(self, permit_id: str) -> tuple[str, Intent] | None:
        """The real kernel permit token + kernel intent behind a
        PSAT permit. None if the PSAT permit was never issued here."""
        return self._kernel_tokens.get(permit_id)

    # -- authorization (destination kernel gate) -----------------------
    def authorize(self, *, permit_id: str, intent_hash: str,
                  handler_id: str, handler_version: str,
                  destination_node_id: str, scope: dict,
                  now_ns: int) -> dict:
        """Check a permit reference against the registry.

        The origin's signature is NOT an input here and is never
        consulted: authentication of origin happened at the transit
        seal. This function answers only "does the destination hold
        a live permit covering exactly this tuple". Raises
        PermitRefused naming the failed check. It does NOT spend
        anything — the kernel token is spent by consume() at
        execute time, never here.
        """
        permit = self.permits.get(permit_id)
        if permit is None:
            raise PermitRefused(
                "permit_not_found",
                f"no destination-local permit for permit_id {permit_id[:16]}...")
        if permit["revoked"] or permit_id in self.revoked_ids:
            raise PermitRefused("permit_revoked",
                                f"permit {permit_id[:16]}... revoked locally")
        if (permit["handler_id"], permit["handler_version"],
                permit["destination_node_id"]) != (handler_id, handler_version, destination_node_id):
            raise PermitRefused(
                "permit_handler",
                f"permit covers handler={permit['handler_id']} "
                f"v{permit['handler_version']} destination={permit['destination_node_id']}, "
                f"not handler={handler_id} v{handler_version} destination={destination_node_id}")
        if permit["intent_hash"] != intent_hash:
            raise PermitRefused("permit_intent",
                                "permit intent hash does not match core intent hash")
        if permit["scope"] != scope:
            raise PermitRefused("permit_scope",
                                "permit scope does not match the referenced scope")
        if permit["expires_at_ns"] is None:
            raise PermitRefused("permit_expiry",
                                "permit expiry missing (must always be present)")
        if now_ns > permit["expires_at_ns"]:
            raise PermitRefused("permit_expired", "permit expired")
        if self.kernel_permit(permit_id) is None:
            raise PermitRefused(
                "permit_not_found",
                f"no kernel permit behind PSAT permit {permit_id[:16]}...")
        return permit

    # -- revocation (local, immediate) ---------------------------------
    def revoke(self, permit_id: str, reason: str) -> None:
        """Revoke locally and immediately. A tombstone is kept even
        for an unknown permit_id, so a later-issued permit cannot
        reuse it."""
        self.revoked_ids[permit_id] = reason
        permit = self.permits.get(permit_id)
        if permit is not None:
            permit["revoked"] = True
            permit["revocation_reason"] = reason
