"""Pulpo Secure Agent Transport — first real path (Preview).

PSAT wire v1.1, ported from the private PSAT repo
(spikediegel-prog/PSAT, commit cff1e1ca), with the destination
backed by Preview's real ``GovernanceKernel``. One direct path,
origin -> destination, LAN Scope A only — plus the courier relay
(``RelayNode``: verifies outer integrity, forwards unchanged,
receipts receipt only, never a node, never executes). See
``docs/psat-first-real-path.md`` and ``docs/psat-relay-2026-12-04.md``.
"""
from pulpo.psat.artifact_store import ArtifactStore
from pulpo.psat.buffer import ValidationBuffer
from pulpo.psat.handoff import take_over
from pulpo.psat.clock import ClockDiscipline
from pulpo.psat.custody import (
    TRUST_CHANGE_SCHEMA, CustodyError, NodeKeyStore, TrustAnchor,
    apply_trust_change, propose_trust_change, revoke_key, sign_change,
)
from pulpo.psat.drift import DriftMonitor, GovernedClock
from pulpo.psat.envelope import EnvelopeError, make_intent
from pulpo.psat.keys import NodeKey
from pulpo.psat.node import DestinationNode, LocalChannel, OriginNode, Refusal
from pulpo.psat.relay import RelayNode, relay_once, verify_courier_receipt
from pulpo.psat.router import (
    RouterGate, RouterRefusal, gated_deliver_over_p3,
)
from pulpo.psat.policy import (
    HANDLER_ID, HANDLER_VERSION, KERNEL_COMMIT, DestinationPolicy,
    IntentRecomputeError, PermitRefused, pinned_handler_table,
    recompute_intent,
)
from pulpo.psat.store import ReplayStore

__all__ = [
    "ArtifactStore", "ValidationBuffer", "DriftMonitor", "GovernedClock",
    "ClockDiscipline",
    "EnvelopeError", "make_intent", "NodeKey", "DestinationNode",
    "LocalChannel", "OriginNode", "Refusal", "ReplayStore",
    "DestinationPolicy", "PermitRefused", "IntentRecomputeError",
    "recompute_intent", "pinned_handler_table",
    "HANDLER_ID", "HANDLER_VERSION", "KERNEL_COMMIT",
    "RelayNode", "relay_once", "verify_courier_receipt",
    "NodeKeyStore", "TrustAnchor", "CustodyError",
    "propose_trust_change", "apply_trust_change", "revoke_key",
    "sign_change", "TRUST_CHANGE_SCHEMA",
    "RouterGate", "RouterRefusal", "gated_deliver_over_p3",
    "take_over",
]
