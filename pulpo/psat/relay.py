"""Relay — courier, never a node (Iron Q6, settled 2026-11-29).

A relay verifies outer integrity, forwards unchanged, and receipts
receipt only:

* verify: PSAT fragments (CRC, hash, offset) and the transit seal
  (CRC, then hash, then signature, then roster) over the exact
  bytes received. A failure drops the envelope and names the
  check — nothing is forwarded, nothing is executed.
* forward unchanged: the same sealed body bytes and the same
  envelope dict go on to the next hop. The relay never re-seals,
  never edits routing, never touches the authority layer, and
  never holds a kernel, a permit policy, a replay store, or an
  artifact store. It cannot spend a permit and holds no kernel
  state — by construction it has no such attribute to spend
  from. This is NOT the v0 "full relay" whose re-seal was real;
  that model is superseded by the ruled courier model.
* receipt only: a COURIER_RECEIPT proves this courier received
  and forwarded these exact bytes. It is not a delivery receipt
  (no ``delivered_to``, no permit_id) and not execution evidence.
  A courier receipt alone proves nothing about the destination.

Two layers stay separate at every hop. The mTLS session
authenticates the *courier hop* (the TLS peer's certificate
fingerprint against the hop roster); the PSAT transit seal
authenticates the *origin* (the seal signer is still the origin
after any number of couriers, because the bytes are unchanged).
A destination's mTLS roster therefore allows the relay's
certificate, while its PSAT roster still names the origin.

Loop protection, stated plainly: because the bytes are forwarded
unchanged, neither ``routing.hop_limit`` nor the seal's
``remaining_hops`` decrements at a courier — a courier ring
could otherwise forward one envelope forever. The protection
here is per-relay and per-envelope: a relay forwards the same
envelope at most ``max_forwards_per_envelope`` times (default
3 — enough for a genuine retransmit after a dropped second hop,
small enough that a ring stalls at the first relay it revisits
past the cap) and then refuses ``relay_forward_limit``. The
wire hop limit still binds at the destination, which refuses
``hop_limit`` on an envelope whose limit is already exhausted;
it simply does not count courier hops. That is a known boundary
of the courier model, recorded in docs/psat-relay-2026-12-04.md.

State: a relay keeps no per-envelope state after a forward.
Its validation buffer is released once an envelope is verified
and forwarded (or tombstoned + released on refusal), so a
courier cannot accumulate envelopes for the life of the
process. The destination's buffer does not release — a known
product finding (4 distinct envelopes per destination
lifetime, the 5th refused ``buffer_full`` until restart) —
and is unchanged here.

Scope: this is Scope A with couriers. It proves nothing about
Scope B, which stays a separate, deferred design.
"""
from pulpo.psat.buffer import BufferFullError, ValidationBuffer
from pulpo.psat.canonical import sha256_hex
from pulpo.psat.drift import GovernedClock
from pulpo.psat.envelope import (
    EnvelopeError, fragment_envelope, verify_transit_seal,
)
from pulpo.psat.keys import NodeKey
from pulpo.psat.node import Refusal
from pulpo.psat.p3_transport import (
    DEFAULT_MAX_PAYLOAD, pack_bundle, read_bundle,
)

__all__ = [
    "RelayNode",
    "verify_courier_receipt",
    "relay_once",
]

DEFAULT_MAX_FORWARDS_PER_ENVELOPE = 3


class RelayNode:
    """A PSAT courier.

    Holds an Ed25519 key (to sign its courier receipts), a
    roster for transit-seal verification (node_id ->
    (public_hex, fingerprint)), and a validation buffer used
    only transiently during verification. It holds no kernel,
    no permit policy, no replay store, and no artifact store:
    there is no ``execute`` here and no path that could spend
    a permit. ``forward`` is the whole job.
    """

    def __init__(self, node_id: str, key: NodeKey, roster: dict, *,
                 buffer: ValidationBuffer | None = None,
                 max_forwards_per_envelope: int = DEFAULT_MAX_FORWARDS_PER_ENVELOPE):
        self.node_id = node_id
        self.key = key
        self.roster = dict(roster)
        self.buffer = buffer or ValidationBuffer()
        if type(max_forwards_per_envelope) is not int or max_forwards_per_envelope < 1:
            raise ValueError("max_forwards_per_envelope must be a positive int")
        self.max_forwards_per_envelope = max_forwards_per_envelope
        self.receipts: list[dict] = []
        self.forward_counts: dict[str, int] = {}

    # -- forwarding ----------------------------------------------------
    def forward(self, bundle: dict) -> dict:
        """Verify outer integrity, forward unchanged, receipt only.

        ``bundle`` is a wrap-shaped dict (``envelope`` /
        ``fragments`` / ``body_bytes``). Returns
        ``{"courier_receipt": ..., "bundle": bundle}`` — the
        bundle is the same object, byte for byte: the caller
        sends it on. Raises ``Refusal`` naming the failed check
        on any mismatch; nothing is forwarded then, and no
        receipt is issued.
        """
        envelope = bundle["envelope"]
        body_bytes = bundle["body_bytes"]
        routing = envelope["routing"]
        env_id = routing["envelope_id"]
        received_at_ns = GovernedClock.wall_ns()
        if self.forward_counts.get(env_id, 0) >= self.max_forwards_per_envelope:
            raise Refusal(
                "relay_forward_limit",
                f"envelope already forwarded "
                f"{self.max_forwards_per_envelope} times by this relay",
                env_id)
        if routing["destination_node_id"] == self.node_id:
            # A courier is never a destination: an envelope
            # addressed to the relay is refused here, not
            # delivered, executed, or passed on.
            raise Refusal(
                "relay_destination",
                f"envelope addressed to the relay {self.node_id}; "
                "a courier is never a destination", env_id)
        fragments = bundle.get("fragments")
        if fragments is None:
            fragments = fragment_envelope(body_bytes, env_id)
        record = None
        try:
            # 1. Fragments into the transient buffer (verified only).
            for frag in fragments:
                try:
                    record = self.buffer.accept(frag)
                except BufferFullError as e:
                    raise Refusal("buffer_full", str(e), env_id)
                except EnvelopeError as e:
                    raise Refusal(e.check, e.reason, env_id)
                if record is None:
                    raise Refusal(
                        "fragment_rejected",
                        "a fragment failed CRC/hash/offset and was never buffered",
                        env_id)
            if record is None:
                raise Refusal("fragment_missing", "no fragments accepted", env_id)
            if record.tombstoned:
                raise Refusal("fragment_tombstoned", record.tombstoned, env_id)
            if not record.complete:
                missing = [i for i, ok in enumerate(record.bitmap) if not ok]
                raise Refusal("fragment_missing", f"fragments missing: {missing}", env_id)
            reassembled = record.reassemble()
            if sha256_hex(reassembled) != record.whole_payload_hash:
                raise Refusal("whole_hash",
                              "reassembled whole hash does not match fragment record",
                              env_id, sha256_hex(reassembled))
            if reassembled != body_bytes:
                raise Refusal("whole_hash",
                              "reassembled body does not match the received body bytes",
                              env_id, sha256_hex(reassembled))
            # 2. Transit seal, in check order CRC, then hash, then
            #    signature, then fingerprint/roster — the same order
            #    the destination uses, over the same bytes.
            try:
                verify_transit_seal(body_bytes, envelope["transit"], self.roster)
            except EnvelopeError as e:
                raise Refusal(e.check, e.reason, env_id, sha256_hex(body_bytes))
            # 3. Routing agrees with the seal it carries.
            if routing["source_node_id"] != envelope["transit"]["signer_node_id"]:
                raise Refusal(
                    "relay_source_mismatch",
                    "routing source does not match the transit seal signer",
                    env_id)
            if routing["hop_limit"] <= 0:
                raise Refusal("hop_limit", "hop limit exhausted", env_id)
        except Refusal:
            # A refused envelope leaves no state behind: tombstone
            # any partial record, then release it in the finally
            # below. A courier that drops an envelope forgets it.
            rec = self.buffer.records.get(env_id)
            if rec is not None and not rec.tombstoned:
                self.buffer.tombstone(env_id, "relay refused envelope")
            raise
        finally:
            # Complete (forwarded) or tombstoned (refused) records
            # are released; a live incomplete record — reachable
            # only if an unexpected error escaped above — stays,
            # because this never evicts live work.
            self.buffer.release(env_id)
        # Forwarded unchanged: the bundle object itself goes on.
        # The receipt proves receipt + forward of these exact
        # bytes, and nothing else.
        self.forward_counts[env_id] = self.forward_counts.get(env_id, 0) + 1
        receipt = {
            "kind": "COURIER_RECEIPT",
            "envelope_id": env_id,
            "courier_node_id": self.node_id,
            "courier_fingerprint": self.key.fingerprint,
            "received_at_ns": received_at_ns,
            "forwarded_at_ns": GovernedClock.wall_ns(),
            "from_node_id": routing["source_node_id"],
            "to_node_id": routing["destination_node_id"],
            "body_hash": sha256_hex(body_bytes),
            "hop_index": self.forward_counts[env_id],
        }
        receipt["signature"] = self.key.sign(
            {k: v for k, v in receipt.items() if k != "signature"})
        self.receipts.append(receipt)
        return {"courier_receipt": receipt, "bundle": bundle}


def verify_courier_receipt(receipt: dict, roster: dict) -> bool:
    """Verify a courier receipt against a roster.

    Returns True only if the receipt is a COURIER_RECEIPT whose
    courier is on the roster, whose fingerprint matches the
    roster, and whose signature verifies over the receipt body.
    False otherwise — a courier receipt that fails any of these,
    a receipt of another kind, or a receipt missing a field
    proves nothing, including that the courier ever saw the
    envelope. Raises ValueError only when the receipt is not a
    dict at all, which is a caller error, not a failed proof.
    """
    if not isinstance(receipt, dict):
        raise ValueError("courier receipt must be a dict")
    if receipt.get("kind") != "COURIER_RECEIPT":
        return False
    for field in ("envelope_id", "courier_node_id",
                  "courier_fingerprint", "received_at_ns",
                  "forwarded_at_ns", "from_node_id", "to_node_id",
                  "body_hash", "hop_index", "signature"):
        if field not in receipt:
            return False
    courier_id = receipt["courier_node_id"]
    if courier_id not in roster:
        return False
    pub_hex, fingerprint = roster[courier_id]
    if receipt["courier_fingerprint"] != fingerprint:
        return False
    unsigned = {k: v for k, v in receipt.items() if k != "signature"}
    return NodeKey.verify(pub_hex, unsigned, receipt["signature"])


async def relay_once(receiver, relay: RelayNode, *, sender,
                     stream_id: int = 1,
                     max_payload: int = DEFAULT_MAX_PAYLOAD,
                     timeout: float = 5.0) -> dict:
    """Read one bundle, verify + forward it, send it on.

    ``receiver`` is a ``TCPReceiver`` (plain or mTLS) to read
    from; ``sender`` is an async callable taking the re-packed
    P3 frames for the next hop (e.g. a partial of
    ``mtls_send_frames`` or ``send_frames``). The re-packed
    frames carry the same sealed body bytes and the same
    envelope dict the relay received — the PSAT content is
    unchanged; only the P3 chunking may differ if the next
    hop uses a different ``max_payload``.

    Returns the courier receipt. Raises ``Refusal`` (nothing
    sent) if the relay refuses the envelope, or
    ``P3TransportError`` if the bundle never completes.
    """
    _fragments, envelope, body_bytes = await read_bundle(
        receiver, timeout=timeout)
    bundle = {"envelope": envelope,
              "fragments": _fragments,
              "body_bytes": body_bytes}
    out = relay.forward(bundle)
    frames = pack_bundle(out["bundle"], stream_id=stream_id,
                         max_payload=max_payload)
    await sender(frames)
    return out["courier_receipt"]
