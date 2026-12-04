"""Ported from PSAT wire v1.1 (private repo spikediegel-prog/PSAT, commit cff1e1ca; local beta-poc-v1/). No wire change: the wire format, check order, and refusal names are exactly as in v1.1.
Only the import paths changed, to live under pulpo.psat.
"""
"""Envelope layers — wire v1 (destination-local permit model).

Layers, innermost first: Core, Authority (permit reference),
Routing, Transit. Canonical form everywhere. CRC32C stored in
the header, SHA-256 over header (including CRC) plus full payload,
Ed25519 signs that hash. Verification order: CRC, then hash, then
signature, then destination-local permit.

Wire v1 change (Iron Q2, settled): the Authority layer is a
REFERENCE to a destination-local permit, not an issuer-signed
permit. It carries no signature and no issuer fields. The origin's
Ed25519 signature appears only on the transit seal (and on ABORT),
where it authenticates origin only — it is never destination
authority. The destination checks the reference against its own
permit registry (psat/policy.py) and recomputes the canonical
intent from its pinned handler; a valid origin signature with no
registry permit is refused.

Code travels by hash, not bulk inline: the envelope carries
``code_hash`` and an artifact reference; the destination retrieves the
artifact from its immutable store (see node.py / artifact_store.py).
The "whole payload" that fragments carry is the canonical serialisation
of {core, authority, routing}; its hash lives in the transit seal and
in the fragment record, not inside core (that would be circular).
"""
import base64
import secrets
import uuid

from pulpo.psat import flags
from pulpo.psat.canonical import canonical_bytes, hash_obj, sha256_hex
from pulpo.psat.crc32c import crc32c, crc32c_hex
from pulpo.psat.keys import NodeKey
from pulpo.psat.policy import HANDLER_ID, HANDLER_VERSION

FRAGMENT_SIZE = 8192
MAX_ENVELOPE_BYTES = 1_048_576
HOP_LIMIT = 16


class EnvelopeError(Exception):
    """A decapsulation failure. ``check`` names the failed check."""

    def __init__(self, check: str, reason: str):
        super().__init__(f"{check}: {reason}")
        self.check = check
        self.reason = reason


def make_intent(actor: str, action: str, resource: str, cost_ceiling: int, intent_id: str) -> dict:
    """Canonical intent — candidate fields (v2 p.9), not yet frozen."""
    return {"actor": actor, "action": action, "resource": resource,
            "cost_ceiling": cost_ceiling, "intent_id": intent_id}


def intent_hash(intent: dict) -> str:
    return hash_obj(intent)


def state_hash(state: dict) -> str:
    return hash_obj(state)


def make_permit_ref(*, permit_id: str, intent: dict, scope: dict,
                    handler_id: str, handler_version: str,
                    destination_node_id: str,
                    issued_at_ns: int, expires_at_ns: int) -> dict:
    """Destination-local permit REFERENCE (wire v1).

    This is a pointer, not authority: it names a permit the
    destination is expected to hold in its own registry, and states
    the tuple the request claims that permit covers. It is
    UNSIGNED and carries no issuer fields — there is nothing here
    for the destination to "verify" as a signature, by design. The
    destination looks the permit_id up in its registry and compares
    every field; a reference with no registry entry is refused
    (``permit_not_found``), however well signed the request is.
    expires_at_ns is always present, never null.
    """
    return {
        "permit_id": permit_id,
        "intent_hash": intent_hash(intent),
        "handler_id": handler_id,
        "handler_version": handler_version,
        "destination_node_id": destination_node_id,
        "scope": scope,  # {action, resource, cost_ceiling}
        "issued_at_ns": issued_at_ns,
        "expires_at_ns": expires_at_ns,
    }


def wrap_envelope(*, artifact_bytes: bytes, intent: dict, state: dict,
                  permit: dict, source_node_id: str, destination_node_id: str,
                  sequence: int, origin: NodeKey, flags_value: int = 0,
                  handler_id: str = HANDLER_ID,
                  handler_version: str = HANDLER_VERSION) -> dict:
    """Origin kernel wraps. Returns the envelope dict (wire form).

    The ``permit`` argument is a destination-local permit reference
    (see make_permit_ref), obtained out of band from the destination.
    The origin does not issue permits in wire v1.
    """
    core = {
        "code_hash": sha256_hex(artifact_bytes),
        "intent_hash": intent_hash(intent),
        "state_hash": state_hash(state),
        "handler_id": handler_id,
        "handler_version": handler_version,
    }
    routing = {
        "envelope_id": uuid.uuid4().hex,
        "source_node_id": source_node_id,
        "destination_node_id": destination_node_id,
        "sequence": sequence,
        "nonce": secrets.token_hex(16),  # 128-bit nonce
        "hop_limit": HOP_LIMIT,
        "flags": flags_value,
    }
    body = {"core": core, "authority": permit, "routing": routing}
    body_bytes = canonical_bytes(body)
    if len(body_bytes) > MAX_ENVELOPE_BYTES:
        raise EnvelopeError("size", f"envelope {len(body_bytes)} bytes exceeds max {MAX_ENVELOPE_BYTES}")
    transit = seal_transit(body_bytes, routing["envelope_id"], origin, source_node_id, hop=0)
    return {"core": core, "authority": permit, "routing": routing,
            "transit": transit, "_body_bytes": body_bytes}


def seal_transit(body_bytes: bytes, envelope_id: str, signer: NodeKey,
                 signer_node_id: str, hop: int, prev_seal_hash: str = "0" * 64,
                 remaining_hops: int = HOP_LIMIT) -> dict:
    """Per-hop transit seal. Signs SHA-256(header incl. CRC + payload)."""
    crc = crc32c(body_bytes)
    h = sha256_hex(body_bytes)
    seal_input = {"envelope_id": envelope_id, "hop": hop, "crc32c": format(crc, "08x"),
                  "hash": h, "prev_seal_hash": prev_seal_hash,
                  "remaining_hops": remaining_hops, "signer_node_id": signer_node_id}
    seal = dict(seal_input)
    seal["signer_fingerprint"] = signer.fingerprint
    seal["signature"] = signer.sign(seal_input)
    seal["receipts"] = []
    return seal


def verify_transit_seal(body_bytes: bytes, transit: dict, roster: dict) -> None:
    """Check order: CRC, then hash, then signature, then fingerprint/roster.

    Raises EnvelopeError naming the failed check.
    """
    crc = crc32c(body_bytes)
    if format(crc, "08x") != transit["crc32c"]:
        raise EnvelopeError("crc", f"CRC mismatch: computed {format(crc, '08x')}, sealed {transit['crc32c']}")
    h = sha256_hex(body_bytes)
    if h != transit["hash"]:
        raise EnvelopeError("hash", f"SHA-256 mismatch: computed {h[:16]}..., sealed {transit['hash'][:16]}...")
    signer_id = transit["signer_node_id"]
    if signer_id not in roster:
        raise EnvelopeError("roster", f"signer {signer_id} not on roster")
    pub_hex, fingerprint = roster[signer_id]
    if transit["signer_fingerprint"] != fingerprint:
        raise EnvelopeError("fingerprint", "signer fingerprint does not match roster")
    seal_input = {"envelope_id": transit["envelope_id"], "hop": transit["hop"],
                  "crc32c": transit["crc32c"], "hash": transit["hash"],
                  "prev_seal_hash": transit["prev_seal_hash"],
                  "remaining_hops": transit["remaining_hops"],
                  "signer_node_id": signer_id}
    if not NodeKey.verify(pub_hex, seal_input, transit["signature"]):
        raise EnvelopeError("signature", "transit seal signature invalid")
    if transit["remaining_hops"] <= 0:
        raise EnvelopeError("hop_limit", "hop limit exhausted")


# -- fragments ---------------------------------------------------------

def fragment_envelope(body_bytes: bytes, envelope_id: str) -> list[dict]:
    """Split into 8 KB fragments. Each carries CRC32C + SHA-256 + a
    chain link to the previous fragment's hash."""
    fragments = []
    prev_hash = "0" * 64
    total = (len(body_bytes) + FRAGMENT_SIZE - 1) // FRAGMENT_SIZE
    for i in range(total):
        chunk = body_bytes[i * FRAGMENT_SIZE:(i + 1) * FRAGMENT_SIZE]
        frag = {
            "envelope_id": envelope_id,
            "fragment_index": i,
            "total_fragments": total,
            "offset": i * FRAGMENT_SIZE,
            "length": len(chunk),
            "total_length": len(body_bytes),
            "whole_payload_hash": sha256_hex(body_bytes),
            "crc32c": crc32c_hex(chunk),
            "fragment_hash": sha256_hex(chunk),
            "prev_fragment_hash": prev_hash,
            "data_b64": base64.b64encode(chunk).decode("ascii"),
        }
        prev_hash = frag["fragment_hash"]
        fragments.append(frag)
    return fragments


def fragment_bytes(frag: dict) -> bytes:
    return base64.b64decode(frag["data_b64"])


def verify_fragment(frag: dict) -> None:
    """Per-fragment check, in order: CRC, then hash, then offset."""
    data = fragment_bytes(frag)
    if len(data) != frag["length"]:
        raise EnvelopeError("fragment_length", f"fragment {frag['fragment_index']}: length mismatch")
    if crc32c_hex(data) != frag["crc32c"]:
        raise EnvelopeError("fragment_crc", f"fragment {frag['fragment_index']}: CRC mismatch")
    if sha256_hex(data) != frag["fragment_hash"]:
        raise EnvelopeError("fragment_hash", f"fragment {frag['fragment_index']}: SHA-256 mismatch")
    if frag["offset"] != frag["fragment_index"] * FRAGMENT_SIZE:
        raise EnvelopeError("fragment_offset", f"fragment {frag['fragment_index']}: offset not exact")
