"""Pulpo router as the enforcement point for the governed path.

There is NO router implementation in Preview, and this module
does not add one — AGENTS.md forbids a second router, and the
task forbids duplicating the Pulpo Router. What exists in
Preview is the handoff to the one router that lives outside
this code: ``BoundedIngress.take_for_existing_router()``
(``pulpo/p3/flow.py`` — "Transport-only bounded handoff to an
existing router, never a second router"), and the docs note
that "the SENTRY integration test targets a router Preview
does not have" (``docs/psat-p3-transport.md``). The Pulpo
router is the appliance's one router; PSAT must use it, not
duplicate it.

This module is the enforcement point AT that router: the gate
the governed path passes through between the P3 receiver
handoff and the destination. One choke point, default-deny:

* a PSAT envelope either passes — permit checked (read-only,
  nothing spent), destination pinned — or is dropped, with a
  named check and a hash-chained drop record;
* anything that matches no pass rule is dropped. There is no
  fallback, no alternate path through the gate.

What the gate checks, in order (``RouterGate.inspect``):

1. ``router_envelope`` — the envelope has core / authority /
   routing dicts. (A frame that does not unpack as a PSAT
   container never reaches the gate: ``read_bundle`` refuses
   it as ``P3TransportError`` at the transport layer.)
2. ``router_destination`` — the routing destination is the
   gate's pinned destination (the destination policy's
   node id), and the permit reference names the same
   destination. This is the segmentation: one gate serves one
   destination segment; every other destination is dropped
   here.
3. ``router_key_revoked`` — the transit seal's claimed
   fingerprint is not in the policy's revocation tombstones.
   (Before the source check, so a revocation is named as a
   revocation — the pin is already gone from the roster.)
4. ``router_source`` — the routing source is pinned in the
   destination policy's keys (a rostered origin).
5. ``router_<permit check>`` — the destination policy's
   read-only ``authorize`` (permit exists, not revoked,
   handler / destination / intent / scope match, unexpired,
   kernel token present). The check name is the policy's own
   check name with a ``router_`` prefix, so a drop record
   names exactly which permit check failed, and a router drop
   can never be mistaken for a destination refusal.

What the gate does NOT do (the destination still does it,
the gate is a pre-filter, never a substitute):

* it does not verify the transit seal (CRC / hash /
  signature) — a forged seal passes the gate and is refused
  at the destination;
* it does not spend anything — the kernel permit is spent
  only by the destination kernel at execute time;
* it does not recompute the canonical intent — the
  destination recomputes it from its pinned handler.

Co-location assumption (stated, not hidden): the gate holds
the destination's policy object, so it assumes the router
and the destination policy are co-located on the appliance
— the Pulpo appliance IS the router and the governance node.
A split router / destination would need a permit-check
protocol between them that does not exist yet. See
``docs/psat-router-enforcement-2026-12-04.md`` for the open
decisions (multi-destination routing, non-PSAT traffic on
governed segments, the router's clock source).

Drop records follow Iron's Q7 bundle discipline: one
verifier reads both sides of the wire, and a drop record
proves "this router rejected this envelope" — no
destination-outcome claim may be drawn from a drop record
alone. The gate's evidence log is hash-chained
(``EvidenceLog``) and downstream-only, never permission.

No alternate path: ``gated_deliver_over_p3`` requires a gate
(``TypeError`` without one) and is the governed entry point.
``deliver_over_p3`` accepts an optional ``gate=``; the
governed deployment always passes one, and the ungated call
remains only for destination-isolation tests. In-process code
cannot prevent a local caller from invoking
``destination.deliver`` directly — the no-alternate-path
guarantee is a deployment property (the destination does not
listen on the network; only the router-facing receiver does),
and this module is the code half of it.
"""
import uuid

from pulpo.psat.drift import GovernedClock
from pulpo.psat.node import EvidenceLog
from pulpo.psat.p3_transport import deliver_over_p3
from pulpo.psat.policy import PermitRefused


class RouterRefusal(Exception):
    """The router gate dropped an envelope. ``check`` names
    the failed check; ``envelope_id`` names the envelope."""

    def __init__(self, check: str, reason: str, envelope_id: str = ""):
        super().__init__(f"{check}: {reason}")
        self.check = check
        self.reason = reason
        self.envelope_id = envelope_id


class RouterGate:
    """The enforcement point at the one Pulpo router.

    Built from the destination's policy: the pinned
    destination is the policy's node id, the pinned origins
    are the policy's pinned keys, the revocation tombstones
    are the policy's, and the permit check is the policy's
    read-only ``authorize``. ``now_ns`` is the clock the
    gate's expiry pre-filter reads; it defaults to the wall
    clock. The destination's clock is authoritative at
    deliver — a permit the gate passes may still expire
    before deliver, and the destination re-checks.
    """

    def __init__(self, policy, *, now_ns=None):
        if policy is None:
            raise TypeError(
                "RouterGate requires a DestinationPolicy: a gate "
                "without a permit registry passes nothing")
        self.policy = policy
        self._now_ns = now_ns or GovernedClock.wall_ns
        self.evidence = EvidenceLog()
        self.counts: dict[str, int] = {"pass": 0}

    @property
    def pinned_destination(self) -> str:
        """The one destination this gate forwards to."""
        return self.policy.destination_node_id

    def _drop(self, check: str, reason: str, envelope_id: str = "") -> RouterRefusal:
        # Bundle-format drop record: envelope, failed check,
        # reason — no permit field, no destination-outcome
        # claim. Recorded before raising, so every drop is
        # evidenced even if the caller swallows the refusal.
        self.evidence.append({
            "kind": "router_drop", "drop_id": uuid.uuid4().hex,
            "envelope_id": envelope_id, "failed_check": check,
            "reason": reason, "at_ns": self._now_ns(),
        })
        self.counts[f"drop_{check}"] = self.counts.get(f"drop_{check}", 0) + 1
        return RouterRefusal(check, reason, envelope_id)

    def inspect(self, envelope: dict) -> dict:
        """Pass or drop one unpacked envelope.

        Returns a pass decision dict. Raises RouterRefusal
        (and records the drop) on any failure. Reads the
        permit registry but spends nothing.
        """
        if not isinstance(envelope, dict):
            raise self._drop("router_envelope", "envelope is not a dict")
        core = envelope.get("core")
        authority = envelope.get("authority")
        routing = envelope.get("routing")
        if not isinstance(core, dict) or not isinstance(authority, dict) \
                or not isinstance(routing, dict):
            raise self._drop(
                "router_envelope",
                "envelope missing core / authority / routing layers",
                routing.get("envelope_id", "") if isinstance(routing, dict) else "")
        envelope_id = routing.get("envelope_id", "")
        # 2. Destination pinned (segmentation).
        if routing.get("destination_node_id") != self.pinned_destination:
            raise self._drop(
                "router_destination",
                f"envelope addressed to {routing.get('destination_node_id')}, "
                f"not the pinned destination {self.pinned_destination}",
                envelope_id)
        if authority.get("destination_node_id") != routing.get("destination_node_id"):
            raise self._drop(
                "router_destination",
                "permit reference destination does not match routing destination",
                envelope_id)
        # 3. Revoked key tombstone — before the source check,
        #    so a revocation is named as a revocation: the pin
        #    is already gone from the roster, so without this
        #    order the refusal would read "router_source" and
        #    hide that the key was trusted and then revoked.
        #    The claimed fingerprint is untrusted here — it only
        #    selects the tombstone; the seal still verifies at
        #    the destination.
        transit = envelope.get("transit")
        if not isinstance(transit, dict):
            transit = {}
        if transit.get("signer_fingerprint") in \
                self.policy.revoked_key_fingerprints:
            raise self._drop(
                "router_key_revoked", "signer key revoked locally", envelope_id)
        # 4. Source pinned (rostered origin).
        if routing.get("source_node_id") not in self.policy.pinned_keys:
            raise self._drop(
                "router_source",
                f"source {routing.get('source_node_id')} is not a pinned origin",
                envelope_id)
        # 5. Permit checked, read-only: the policy's authorize
        #    answers "does the destination hold a live permit
        #    covering exactly this tuple". It spends nothing.
        permit_id = authority.get("permit_id")
        try:
            permit = self.policy.authorize(
                permit_id=permit_id,
                intent_hash=core.get("intent_hash"),
                handler_id=core.get("handler_id"),
                handler_version=core.get("handler_version"),
                destination_node_id=self.pinned_destination,
                scope=authority.get("scope"),
                now_ns=self._now_ns())
        except PermitRefused as e:
            raise self._drop(f"router_{e.check}", e.reason, envelope_id)
        except (TypeError, AttributeError) as e:
            raise self._drop(
                "router_permit_not_found",
                f"permit reference is malformed: {e}", envelope_id)
        # The reference's expiry is live data: it must agree
        # with the registry permit's expiry, and the gate's
        # own clock must not be past it either (same G3 rule
        # the destination applies with its own clock).
        ref_expires = authority.get("expires_at_ns")
        if ref_expires is None:
            raise self._drop(
                "router_permit_expired",
                "permit reference expiry missing (must always be present)",
                envelope_id)
        if ref_expires != permit["expires_at_ns"]:
            raise self._drop(
                "router_permit_expired",
                "permit reference expiry does not match destination registry expiry",
                envelope_id)
        if self._now_ns() > ref_expires:
            raise self._drop(
                "router_permit_expired",
                "permit reference expired against router clock",
                envelope_id)
        self.counts["pass"] += 1
        return {"decision": "pass", "envelope_id": envelope_id,
                "permit_id": permit["permit_id"],
                "destination": self.pinned_destination}


async def gated_deliver_over_p3(receiver, destination, gate, *,
                                timeout: float = 5.0) -> dict:
    """The governed delivery path: one bundle, through the gate.

    Reads one bundle from the receiver, runs the router gate,
    and calls ``destination.deliver`` only on a pass. A gate
    drop raises ``RouterRefusal`` and delivers nothing — no
    receipt, no permit spent. A transport failure raises
    ``P3TransportError`` exactly as ``deliver_over_p3`` does.
    The gate is required: an ungated call is a TypeError, not
    a silent fallback.
    """
    if gate is None:
        raise TypeError(
            "gated delivery requires a RouterGate: the governed "
            "path has no ungated entry")
    return await deliver_over_p3(receiver, destination,
                                 timeout=timeout, gate=gate)
