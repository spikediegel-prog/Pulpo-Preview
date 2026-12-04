"""Shared test/demo world builder — first real PSAT path.

One origin (node-a), one destination (node-b), no relay: one direct
path, LAN Scope A. One artifact (hello-agent-v1.json), one intent,
one runtime state. All state lives under ``base_dir`` (a tmp dir in
tests).

The destination is real in the one place that matters: it holds
Preview's ``GovernanceKernel``. The destination policy issues a
destination-local PSAT permit only by also minting a real kernel
permit for the pinned kernel intent, and execute spends that token
through ``GovernanceKernel.consume``. The kernel secret is generated
fresh per world (``secrets.token_bytes``) — no committed secret, and
a token minted in one world is meaningless in another.

Wire v1.1: permits are issued by the destination policy —
``wrap_one`` issues a fresh one per wrap unless the caller passes
an explicit ``permit_id`` (used by the no-permit negative tests).
Issuance here is a test-setup action standing in for the
destination operator; the origin never issues.
"""
import os
import secrets
import shutil

from pulpo.kernel import GovernanceKernel, Intent, Policy
from pulpo.psat.artifact_store import ArtifactStore
from pulpo.psat.canonical import sha256_hex
from pulpo.psat.clock import ClockDiscipline
from pulpo.psat.drift import DriftMonitor, GovernedClock
from pulpo.psat.envelope import intent_hash, make_intent
from pulpo.psat.keys import NodeKey
from pulpo.psat.node import DestinationNode, LocalChannel, OriginNode
from pulpo.psat.policy import (
    DEFAULT_PERMIT_TTL_NS, HANDLER_ID, HANDLER_VERSION, DestinationPolicy,
    pinned_handler_table,
)
from pulpo.psat.store import ReplayStore

ARTIFACT_NAME = "hello-agent-v1.json"
INTENT = make_intent(actor="psat", action="record", resource="node:node-b",
                     cost_ceiling=10, intent_id="intent-0001")
KERNEL_INTENT = Intent("psat", "record", "node:node-b", 0)
SCOPE = {"action": "record", "resource": "node:node-b", "cost_ceiling": 10}
STATE = {"counter": 0, "mode": "idle"}


def make_world(base_dir: str, *, wall_clock=None):
    """Build a test world.

    ``wall_clock`` is an optional callable returning ns (default
    the real wall clock), injected into the destination's clock
    discipline — tests step it to prove the step-back behavior.
    The discipline is persisted in the replay store, and the
    destination kernel reads it too, so the kernel's own expiry
    check sees the same effective now as the PSAT gate.
    """
    if os.path.exists(base_dir):
        shutil.rmtree(base_dir)
    os.makedirs(os.path.join(base_dir, "artifacts"), exist_ok=True)
    here = os.path.dirname(os.path.abspath(__file__))
    shipped = os.path.join(here, "artifacts", ARTIFACT_NAME)
    with open(shipped, "rb") as f:
        artifact_bytes = f.read()
    store = ArtifactStore(os.path.join(base_dir, "artifacts"))
    store.put(ARTIFACT_NAME, artifact_bytes)

    origin_key = NodeKey.generate()
    dest_key = NodeKey.generate()
    roster = {
        "node-a": (origin_key.public_hex, origin_key.fingerprint),
        "node-b": (dest_key.public_hex, dest_key.fingerprint),
    }
    origin = OriginNode("node-a", origin_key)
    replay = ReplayStore(os.path.join(base_dir, "replay.db"))
    # G1: the destination's clock discipline — effective now is
    # max(wall, persisted high-water mark). The kernel reads the
    # same disciplined clock, so its own expiry check cannot be
    # re-validated by a step-back either.
    clock = ClockDiscipline(store=replay, wall_clock=wall_clock)
    # The real destination kernel: one policy, one action, 60 s TTL
    # to match the PSAT permit TTL. Secret is fresh per world.
    kernel = GovernanceKernel(
        Policy(frozenset({"record"}), 10,
               permit_ttl_ns=DEFAULT_PERMIT_TTL_NS),
        secret=secrets.token_bytes(32),
        clock=clock.now_ns)
    # Destination policy: permit registry + pinned handler table,
    # built at destination setup from local pinned data (the
    # artifact the destination holds + the handler it pins). The
    # origin plays no part in this.
    policy = DestinationPolicy(
        destination_node_id="node-b",
        kernel=kernel,
        pinned_intents=pinned_handler_table(
            ARTIFACT_NAME, sha256_hex(artifact_bytes), INTENT, KERNEL_INTENT),
        # Q3 custody: the pinned publics live in the policy.
        # The node seeds from the same roster at construction
        # and the two must agree; the roster dict itself is
        # never the source of truth after setup.
        pinned_keys=dict(roster))
    dest = DestinationNode("node-b", dest_key, roster, replay, store,
                           runtime_state=dict(STATE), drift=DriftMonitor(),
                           policy=policy, kernel=kernel, clock=clock)
    channel = LocalChannel(delay_ms=1.0)
    return {
        "origin": origin, "dest": dest, "replay": replay,
        "store": store, "channel": channel, "roster": roster,
        "artifact_bytes": artifact_bytes, "base_dir": base_dir,
        "origin_key": origin_key, "dest_key": dest_key,
        "policy": policy, "kernel": kernel, "clock": clock,
    }


def wrap_one(world: dict, **overrides):
    """Wrap one envelope with the standard intent/state/scope.

    The destination policy issues a fresh destination-local permit
    for the standard tuple per wrap (operator action, standing in
    for the destination operator) — and minting that permit also
    mints the real kernel permit behind it. Pass ``permit_id``
    explicitly to skip issuance — the negative tests use that to
    present a reference to a permit the destination never issued.
    ``permit_ttl_ns`` / ``issued_at_ns`` go to issuance; all other
    overrides (scope, destination, handler version, intent, state)
    apply to the envelope reference only, so a reference that
    disagrees with the registry is refused at the destination.
    """
    permit_id = overrides.pop("permit_id", None)
    ttl_ns = overrides.pop("permit_ttl_ns", 60_000_000_000)
    issued_at_ns = overrides.pop("issued_at_ns", None)
    if permit_id is None:
        permit = world["policy"].issue_permit(
            intent_hash=intent_hash(INTENT), scope=dict(SCOPE),
            ttl_ns=ttl_ns, issued_at_ns=issued_at_ns)
        permit_id = permit["permit_id"]
        ref_issued = permit["issued_at_ns"]
        ref_expires = permit["expires_at_ns"]
    else:
        now = GovernedClock.wall_ns() if issued_at_ns is None else issued_at_ns
        ref_issued, ref_expires = now, now + ttl_ns
    kw = {"artifact_bytes": world["artifact_bytes"], "artifact_name": ARTIFACT_NAME,
          "intent": INTENT, "state": STATE, "scope": dict(SCOPE),
          "destination_node_id": "node-b",
          "permit_id": permit_id,
          "permit_issued_at_ns": ref_issued,
          "permit_expires_at_ns": ref_expires,
          "handler_id": HANDLER_ID, "handler_version": HANDLER_VERSION}
    kw.update(overrides)
    return world["origin"].wrap(**kw)


def deliver_and_execute(world: dict, bundle: dict):
    """Full happy path: transfer -> RECEIPT -> kernel execute."""
    out = world["channel"].transfer(bundle, world["dest"])
    executed = world["dest"].execute(bundle["envelope"]["routing"]["envelope_id"])
    return out, executed
