"""PSAT take-over: the handoff at the P3 -> application layer -> PSAT boundary.

Mike's decision (2026-12-04 13:02 MST): "for PSAT and P3, Lets have
P3 internal to the pulpo data flow and then when it reaches the end
to the application layer to build the agent thats when PSAT takes
over when the agent is built."

Mike's refinement (2026-12-04 13:04 MST): "PSAT could have a
function like P3 take over and at the end when the agent is built
it puts it into a PSAT frame."

The handoff is this function — ``take_over`` — not a buffer, not a
P3-side step, not an extra layer around the seal. P3's internal
flow ends, the application layer builds the agent, then ``take_over``
receives the built agent and frames it: a sealed PSAT envelope
(wire v1.1 unchanged). Only the framed agent leaves the function;
an unframed agent never does.

The quarantine is the function's own call frame: the unsealed agent
exists only as the function's arguments and locals during the one
call. There is no persistent holding — no slot, no queue, no store —
so there is nothing to leak, nothing to drop silently, and nothing
for a later step to pick up unframed. The function is stateless:
two calls are independent, and a failed call leaves nothing behind.

What the function does, in order:

* validate the built agent's shape (types, non-empty names, a
  permit reference that is not self-contradictory). Bad shape is a
  named refusal (``handoff_invalid``), raised before anything is
  sealed. Shape is not authority: the permit itself is still
  checked only at the destination kernel.
* hash the built agent (``built_hash``) — artifact hash, name,
  intent, state, scope, destination, permit reference, handler.
  The receipt carries hashes only, never the agent itself.
* seal it through the origin's ``wrap`` — the existing sealing
  mechanism, unchanged. A seal failure is a named refusal
  (``handoff_seal_failed``) with an evidence record, and the
  function returns nothing: no partial bundle, no half-built
  agent, nothing transportable.
* return exactly ``{"bundle", "receipt"}``: the sealed bundle and
  the handoff receipt (``built_hash``, ``sealed_hash`` of the
  sealed body bytes, envelope id, destination, permit reference,
  seal time). The receipt is downstream evidence only — it grants
  nothing, spends nothing, and is not a permit.

Evidence goes to the caller's ``EvidenceLog`` when one is passed
(the same hash-chained log ``pulpo.psat.node`` already uses — no
second ledger, no second audit source). Without one, the receipt
is returned to the caller and nothing is recorded.

The function spends nothing and checks no permit: the destination
kernel's second permit check at execution is unchanged, and a
sealed envelope with no destination-local permit is still refused
there. ``take_over`` is the governed entry to ``OriginNode.wrap``;
``wrap`` itself stays as the sealing mechanism, used directly by
tests and harnesses.
"""
import uuid

from pulpo.psat.canonical import hash_obj, sha256_hex
from pulpo.psat.drift import GovernedClock
from pulpo.psat.node import EvidenceLog, OriginNode, Refusal
from pulpo.psat.policy import HANDLER_ID, HANDLER_VERSION

__all__ = ["take_over"]


def _require(condition, check, reason):
    if not condition:
        raise Refusal(check, reason)


def take_over(origin, *, artifact_bytes, artifact_name, intent, state, scope,
              destination_node_id, permit_id, permit_issued_at_ns,
              permit_expires_at_ns, handler_id=HANDLER_ID,
              handler_version=HANDLER_VERSION, flags_value=0,
              evidence=None) -> dict:
    """Take over a built agent and put it into a PSAT frame.

    ``origin`` is the ``OriginNode`` that seals. The built agent is
    the keyword arguments: artifact bytes + name, intent, state,
    scope, destination, and a reference to a destination-local
    permit (``permit_id`` with its issue/expiry times). Returns
    ``{"bundle": bundle, "receipt": receipt}`` where ``bundle`` is
    the sealed ``OriginNode.wrap`` bundle and ``receipt`` is the
    handoff receipt (hashes only). Raises a named ``Refusal`` —
    ``handoff_invalid`` for bad shape, ``handoff_seal_failed`` when
    sealing fails — and returns nothing on failure. The unsealed
    agent never leaves this function except as the sealed bundle.
    """
    _require(isinstance(origin, OriginNode), "handoff_invalid",
             "origin must be an OriginNode")
    _require(type(artifact_bytes) is bytes and artifact_bytes,
             "handoff_invalid", "artifact_bytes must be non-empty bytes")
    _require(type(artifact_name) is str and artifact_name,
             "handoff_invalid", "artifact_name must be a non-empty string")
    _require(type(intent) is dict, "handoff_invalid",
             "intent must be a dict")
    _require(type(state) is dict, "handoff_invalid",
             "state must be a dict")
    _require(type(scope) is dict, "handoff_invalid",
             "scope must be a dict")
    _require(type(destination_node_id) is str and destination_node_id,
             "handoff_invalid",
             "destination_node_id must be a non-empty string")
    _require(type(permit_id) is str and permit_id,
             "handoff_invalid", "permit_id must be a non-empty string")
    _require(type(permit_issued_at_ns) is int
             and type(permit_expires_at_ns) is int,
             "handoff_invalid",
             "permit issue/expiry times must be ints (ns)")
    _require(permit_expires_at_ns > permit_issued_at_ns,
             "handoff_invalid",
             "permit reference expires before it is issued")
    _require(type(handler_id) is str and handler_id
             and type(handler_version) is str and handler_version,
             "handoff_invalid", "handler id/version must be non-empty strings")
    _require(type(flags_value) is int, "handoff_invalid",
             "flags_value must be an int")
    if evidence is not None:
        _require(isinstance(evidence, EvidenceLog), "handoff_invalid",
                 "evidence must be an EvidenceLog")

    handoff_id = uuid.uuid4().hex
    try:
        built_hash = hash_obj({
            "artifact_sha256": sha256_hex(artifact_bytes),
            "artifact_name": artifact_name,
            "intent": intent,
            "state": state,
            "scope": scope,
            "destination_node_id": destination_node_id,
            "permit_id": permit_id,
            "handler_id": handler_id,
            "handler_version": handler_version,
        })
    except (TypeError, ValueError) as e:
        raise Refusal("handoff_invalid",
                      f"built agent is not canonicalizable: {e}") from e

    try:
        bundle = origin.wrap(
            artifact_bytes=artifact_bytes, artifact_name=artifact_name,
            intent=intent, state=state, scope=scope,
            destination_node_id=destination_node_id,
            permit_id=permit_id,
            permit_issued_at_ns=permit_issued_at_ns,
            permit_expires_at_ns=permit_expires_at_ns,
            handler_id=handler_id, handler_version=handler_version,
            flags_value=flags_value)
    except Refusal:
        raise
    except Exception as e:
        if evidence is not None:
            evidence.append({
                "kind": "handoff_refused", "check": "handoff_seal_failed",
                "reason": f"{type(e).__name__}: {e}",
                "handoff_id": handoff_id, "built_hash": built_hash,
                "destination_node_id": destination_node_id,
                "permit_id": permit_id})
        raise Refusal("handoff_seal_failed",
                      f"sealing the built agent failed: "
                      f"{type(e).__name__}: {e}") from e

    receipt = {
        "kind": "handoff_receipt",
        "handoff_id": handoff_id,
        "built_hash": built_hash,
        "sealed_hash": sha256_hex(bundle["body_bytes"]),
        "envelope_id": bundle["envelope"]["routing"]["envelope_id"],
        "destination_node_id": destination_node_id,
        "permit_id": permit_id,
        "sealed_at_ns": GovernedClock.wall_ns(),
    }
    if evidence is not None:
        evidence.append(dict(receipt))
    return {"bundle": bundle, "receipt": receipt}
