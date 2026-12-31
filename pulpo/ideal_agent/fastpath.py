"""Fast path: two-tier evidence verify + binary canonical encoding.

Mike, Dec 30 evening, after the Beta scaling bench: "anything we can
improve?" -> "Build 0.4: two-tier verify + binary canonical, test and
Beta-bench it."

Probe that motivated this (Beta, 100,000 records): canonical JSON
re-serialization dominated verify; page size hit a floor ~36ms;
fixed-schema binary encoding hashed 5.5x faster; digest-only page
verify ran 2.2ms vs 42ms full re-canonicalization.

Doctrine, unchanged:
- Fast tier proves sealed bytes are unchanged and chained. It does
  NOT prove records decode or mean anything. Audit tier proves that.
- A page without sealed bytes is UNKNOWN to the fast tier, never PASS.
- Binary canonical exists only for operator-enrolled schemas. The
  schema hash is bound into every encoding; unknown schema, missing
  field, extra field, or type mismatch refuses UNKNOWN. The agent
  cannot enroll a schema: enrollment is operator-side, absent from
  the agent surface like approve/enroll everywhere else.
- Correctness != authority: a faster hash earns no permit.
"""
from __future__ import annotations

import hashlib
import struct

from .agent import canonical

MAGIC = b"IA04"  # Ideal Agent 0.4 binary canonical
_TYPES = ("u64", "i64", "bool", "str", "bytes")


def _unknown(reason, **extra):
    return {"verdict": "UNKNOWN", "reason": reason, **extra}


class SchemaRegistry:
    """Operator-enrolled fixed schemas. Enrollment is an operator act;
    this class is never handed to the agent surface."""

    def __init__(self):
        self._schemas: dict[str, tuple] = {}  # schema_hash -> (fields, want, prefix)

    def enroll(self, name: str, fields: list) -> dict:
        """fields: [(field_name, type), ...] in encoding order."""
        fields = tuple((str(n), str(t)) for n, t in fields)
        names = [n for n, _ in fields]
        if len(set(names)) != len(names):
            return _unknown("duplicate field names; schema refused")
        bad = [t for _, t in fields if t not in _TYPES]
        if bad:
            return _unknown(f"unknown field types {bad}; schema refused")
        schema_hash = hashlib.sha256(canonical(
            {"name": name, "fields": [list(f) for f in fields]})).hexdigest()
        self._schemas[schema_hash] = (
            fields, frozenset(names), MAGIC + bytes.fromhex(schema_hash))
        return {"verdict": "PASS", "name": name, "schema_hash": schema_hash,
                "fields": [list(f) for f in fields]}

    def enrolled(self, schema_hash: str) -> bool:
        return schema_hash in self._schemas

    def encode(self, schema_hash: str, record: dict) -> dict:
        """Binary canonical bytes, or UNKNOWN. Exact fields, exact types."""
        entry = self._schemas.get(schema_hash)
        if entry is None:
            return _unknown("schema not enrolled; binary canonical refused, "
                            "never guessed")
        if not isinstance(record, dict):
            return _unknown("record is not an object; refused")
        fields, want, prefix = entry
        if record.keys() != want:
            return _unknown(
                f"field set mismatch: missing={sorted(want - set(record))} "
                f"extra={sorted(set(record) - want)}; refused")
        out = bytearray(prefix)
        for name, typ in fields:
            v = record[name]
            try:
                if typ == "u64":
                    if isinstance(v, bool) or not isinstance(v, int) \
                            or not 0 <= v < 2**64:
                        return _unknown(f"field {name}: not u64; refused")
                    out += struct.pack("<Q", v)
                elif typ == "i64":
                    if isinstance(v, bool) or not isinstance(v, int) \
                            or not -(2**63) <= v < 2**63:
                        return _unknown(f"field {name}: not i64; refused")
                    out += struct.pack("<q", v)
                elif typ == "bool":
                    if not isinstance(v, bool):
                        return _unknown(f"field {name}: not bool; refused")
                    out += b"\x01" if v else b"\x00"
                elif typ == "str":
                    if not isinstance(v, str):
                        return _unknown(f"field {name}: not str; refused")
                    b = v.encode("utf-8")
                    out += struct.pack("<I", len(b)) + b
                elif typ == "bytes":
                    if not isinstance(v, (bytes, bytearray)):
                        return _unknown(f"field {name}: not bytes; refused")
                    out += struct.pack("<I", len(v)) + bytes(v)
            except (struct.error, OverflowError) as e:
                return _unknown(f"field {name}: encode failed ({e}); refused")
        return {"verdict": "PASS", "schema_hash": schema_hash,
                "bytes": bytes(out)}

    def _encode_bytes(self, entry, record):
        fields, want, prefix = entry
        if not isinstance(record, dict) or record.keys() != want:
            return None
        parts = [prefix]
        pack_q = struct.Struct("<Q").pack
        pack_qq = struct.Struct("<q").pack
        pack_i = struct.Struct("<I").pack
        for name, typ in fields:
            v = record[name]
            if typ == "u64":
                if type(v) is not int or not 0 <= v < 2**64:
                    return None
                parts.append(pack_q(v))
            elif typ == "i64":
                if type(v) is not int or not -(2**63) <= v < 2**63:
                    return None
                parts.append(pack_qq(v))
            elif typ == "bool":
                if type(v) is not bool:
                    return None
                parts.append(b"\x01" if v else b"\x00")
            elif typ == "str":
                if type(v) is not str:
                    return None
                b = v.encode("utf-8")
                parts.append(pack_i(len(b)))
                parts.append(b)
            else:  # bytes
                if type(v) not in (bytes, bytearray):
                    return None
                parts.append(pack_i(len(v)))
                parts.append(bytes(v))
        return b"".join(parts)

    def record_hash(self, schema_hash: str, record: dict) -> dict:
        entry = self._schemas.get(schema_hash)
        if entry is None:
            return _unknown("schema not enrolled; binary canonical refused, "
                            "never guessed")
        encoded = self._encode_bytes(entry, record)
        if encoded is None:
            # Slow path only to name the exact refusal.
            return self.encode(schema_hash, record)
        return {"verdict": "PASS", "schema_hash": schema_hash,
                "hash": hashlib.sha256(encoded).hexdigest()}


    def record_hashes(self, schema_hash: str, records: list) -> dict:
        """Batch binary hashes. Whole batch refuses UNKNOWN if any
        record is invalid; no partial hash list is ever returned."""
        entry = self._schemas.get(schema_hash)
        if entry is None:
            return _unknown("schema not enrolled; binary canonical refused")
        hashes = []
        sha256 = hashlib.sha256
        for i, record in enumerate(records):
            encoded = self._encode_bytes(entry, record)
            if encoded is None:
                return _unknown(f"record {i} invalid for enrolled schema; "
                                "whole batch refused, no partial result")
            hashes.append(sha256(encoded).hexdigest())
        return {"verdict": "PASS", "schema_hash": schema_hash,
                "hashes": hashes, "count": len(hashes)}


def verify_fast(pages: list) -> dict:
    """Tier 1: sealed bytes unchanged + chain intact. No decoding,
    no re-canonicalization. Missing sealed bytes -> UNKNOWN."""
    prev, ops = "genesis", 0
    for i, page in enumerate(pages):
        sealed = page.get("sealed_bytes")
        if sealed is None:
            return _unknown(f"page {i} has no sealed bytes; fast tier "
                            "cannot vouch, audit tier required",
                            hash_ops=ops, pages=i)
        ops += 1
        if page.get("prev") != prev:
            return {"verdict": "FAIL", "reason": f"page {i} chain break",
                    "hash_ops": ops}
        if hashlib.sha256(sealed).hexdigest() != page.get("page_hash"):
            return {"verdict": "FAIL",
                    "reason": f"page {i} sealed bytes tampered",
                    "hash_ops": ops}
        prev = page["page_hash"]
    return {"verdict": "PASS", "tier": "fast", "pages": len(pages),
            "hash_ops": ops,
            "proves": "sealed bytes unchanged and chained; "
                      "does not prove records decode"}


def verify_audit(pages: list) -> dict:
    """Tier 2: full re-canonicalization. Records must re-encode to the
    exact sealed bytes (when present) and hash to the page hash."""
    prev, ops = "genesis", 0
    for i, page in enumerate(pages):
        body = {"records": page["records"], "prev": page["prev"]}
        encoded = canonical(body)
        ops += 1
        if page["prev"] != prev:
            return {"verdict": "FAIL", "reason": f"page {i} chain break",
                    "hash_ops": ops}
        if hashlib.sha256(encoded).hexdigest() != page["page_hash"]:
            return {"verdict": "FAIL",
                    "reason": f"page {i} records do not hash to page hash",
                    "hash_ops": ops}
        sealed = page.get("sealed_bytes")
        if sealed is not None and sealed != encoded:
            return {"verdict": "FAIL",
                    "reason": f"page {i} sealed bytes != re-encoded records",
                    "hash_ops": ops}
        prev = page["page_hash"]
    return {"verdict": "PASS", "tier": "audit", "pages": len(pages),
            "hash_ops": ops,
            "proves": "records re-encode to sealed bytes and chain intact"}
