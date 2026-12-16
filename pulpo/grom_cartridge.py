"""GROM cartridge policy packs: stream-and-verify is the only verb.

TI-99 GROM sat behind a port: sequential reads, auto-increment, no
execution, no writes. A Pulpo cartridge is the same shape for policy
distribution — an immutable signed bundle (policy envelope and/or
regulation packs) that can only be streamed and verified, ending in
one all-or-nothing hand-off to a staging sink, or UNKNOWN/quarantine
with LIVE untouched. It never maps policy, never flips a bank, never
executes, and creates no second authority plane.

Library only, unwired from kernel/service/CLI/Control Center. The
staging sink is a caller-owned protocol (bank STAGING prepare() in
the bank design, PR #245); this module has no dependency on bank
code and holds no kernel, state backend, writer, or key. Three
signer trusts stay separate: pack trust (existing loader, unchanged),
envelope era verification (caller-injected), and cartridge
attestation (distribution provenance, substitutes for neither).
Canonical load records and attestation key custody are Austin's
calls, gap-flagged in every reading.
"""

from __future__ import annotations

import json
import re
import tempfile
import time
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Protocol

from .regulation_packs import PackRejected, PackTrustConfig, load_pack_bundle

__all__ = [
    "CARTRIDGE_SCHEMA",
    "CHUNK_BYTES",
    "MAX_CARTRIDGE_BYTES",
    "MAX_ENTRIES",
    "MAX_MANIFEST_BYTES",
    "BindingContext",
    "CartridgeReader",
    "CartridgeRejected",
    "CartridgeTrust",
    "StagingSink",
    "build_cartridge",
    "load_cartridge",
    "open_cartridge",
]

CARTRIDGE_SCHEMA = "pulpo.grom-cartridge.v0"
CHUNK_BYTES = 6 * 1024
MAX_CARTRIDGE_BYTES = 1024 * 1024
MAX_MANIFEST_BYTES = 64 * 1024
MAX_ENTRIES = 17

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SEMVER_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
_HEADER_KEYS = frozenset({
    "schema", "cartridge_id", "issued_at_ns", "expires_ns", "contents",
    "chunk_table", "chunk_table_hash", "target",
    "previous_cartridge_hash", "signature",
})
_CONTENT_KEYS = frozenset({
    "kind", "id", "version", "jurisdiction", "content_hash",
    "byte_len", "chunk_count",
})
_TARGET_KEYS = frozenset({
    "expected_live_bank_hash", "min_bank_epoch",
    "core_version_min", "core_version_max",
    "framework_version_min", "framework_version_max",
    "required_jurisdictions_hash",
})
_KINDS = frozenset({"policy_envelope", "regulation_pack"})

GAP_NOTE = (
    "library only: canonical load records and attestation key custody "
    "are Austin's calls; staging sink is caller-owned; cartridge load "
    "never maps policy or flips a bank"
)


class CartridgeRejected(ValueError):
    """A cartridge failed verification. Nothing was staged."""

    def __init__(self, reason: str, phase: str, detail: str = "",
                 chunk_index: int | None = None) -> None:
        self.reason = reason
        self.phase = phase
        self.chunk_index = chunk_index
        message = f"{phase}:{reason}" + (f": {detail}" if detail else "")
        super().__init__(message)


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _sha(data: bytes) -> str:
    return sha256(data).hexdigest()


def _is_sha(value: Any) -> bool:
    return isinstance(value, str) and _SHA256_RE.match(value) is not None


def _semver(value: Any) -> tuple[int, int, int] | None:
    if not isinstance(value, str) or _SEMVER_RE.match(value) is None:
        return None
    return tuple(int(p) for p in value.split("."))  # type: ignore[return-value]


def _in_range(version: str | None, minimum: Any, maximum: Any) -> bool:
    if minimum is None and maximum is None:
        return True
    parsed = _semver(version)
    if parsed is None:
        return False
    lo, hi = _semver(minimum), _semver(maximum)
    if minimum is not None and (lo is None or parsed < lo):
        return False
    if maximum is not None and (hi is None or parsed > hi):
        return False
    return True


class _Verifier(Protocol):
    authority_id: str

    def verify(self, payload: bytes, signature: str) -> bool: ...


class StagingSink(Protocol):
    """Caller-owned staging destination (bank prepare() shape).

    ``prepare`` receives the verified staging payload exactly once,
    all-or-nothing, and returns a staging identity (bank hash) or
    raises to refuse. The cartridge layer never calls anything else
    on the sink: no flip, no map, no execute verb exists here.
    """

    def prepare(self, payload: Mapping[str, Any]) -> str: ...


@dataclass(frozen=True)
class CartridgeTrust:
    """Three separate trusts. No default trust, no key held here."""

    attestation_signer_id: str
    attestation_verifier: _Verifier | None
    pack_trust: PackTrustConfig | None = None
    # Envelope era verification is caller-injected: receives the exact
    # envelope bundle bytes, returns identity mapping on success,
    # raises or returns None on any failure (chain, dual signatures,
    # veto — the caller's existing checks, unchanged).
    envelope_verifier: Callable[[bytes], Mapping[str, Any] | None] | None = None

    def __post_init__(self) -> None:
        if not self.attestation_signer_id:
            raise CartridgeRejected("attestation_unconfigured", "header",
                                    "attestation signer must be named")
        if self.attestation_verifier is None:
            raise CartridgeRejected("attestation_unconfigured", "header",
                                    "no attestation verifier configured")
        if getattr(self.attestation_verifier, "authority_id", None) != self.attestation_signer_id:
            raise CartridgeRejected("attestation_mismatch", "header",
                                    "attestation verifier does not match named signer")


@dataclass(frozen=True)
class BindingContext:
    """Current LIVE identity the cartridge binds against at load."""

    live_bank_hash: str | None = None
    bank_epoch: int | None = None
    live_policy_hash: str | None = None
    required_jurisdictions_hash: str | None = None
    core_version: str | None = None
    framework_version: str | None = None
    revoked_cartridge_hashes: frozenset[str] = frozenset()
    revocation_fresh: bool = True
    loaded_cartridge_hashes: frozenset[str] = frozenset()
    expected_previous_cartridge_hash: str | None = None


def build_cartridge(
    *,
    cartridge_id: str,
    contents: Iterable[Mapping[str, Any]],
    issued_at_ns: int,
    expires_ns: int,
    signer: Callable[[bytes], str],
    target: Mapping[str, Any] | None = None,
    previous_cartridge_hash: str | None = None,
) -> bytes:
    """Assemble cartridge bytes. Signing is the caller's ceremony:
    ``signer`` receives the cartridge signing bytes and returns the
    attestation signature; this module never holds a key.

    Each content entry: kind, id, version, optional jurisdiction,
    and ``data`` (the bundle's exact signed bytes).
    """

    entries: list[dict[str, Any]] = []
    chunk_table: list[str] = []
    body = bytearray()
    for raw in contents:
        data = raw["data"]
        if not isinstance(data, (bytes, bytearray)) or not data:
            raise CartridgeRejected("content_invalid", "build", "content data must be non-empty bytes")
        data = bytes(data)
        chunks = [data[i:i + CHUNK_BYTES] for i in range(0, len(data), CHUNK_BYTES)]
        chunk_table.extend(_sha(c) for c in chunks)
        entries.append({
            "kind": raw["kind"], "id": raw["id"], "version": raw["version"],
            "jurisdiction": raw.get("jurisdiction"),
            "content_hash": _sha(data), "byte_len": len(data),
            "chunk_count": len(chunks),
        })
        body.extend(data)
    header: dict[str, Any] = {
        "schema": CARTRIDGE_SCHEMA,
        "cartridge_id": cartridge_id,
        "issued_at_ns": issued_at_ns,
        "expires_ns": expires_ns,
        "contents": entries,
        "chunk_table": chunk_table,
        "chunk_table_hash": _sha(_canonical(chunk_table)),
        "target": dict(target or {}),
        "previous_cartridge_hash": previous_cartridge_hash,
    }
    header["signature"] = signer(_canonical(header))
    header_bytes = _canonical(header)
    if len(header_bytes) > MAX_MANIFEST_BYTES:
        raise CartridgeRejected("manifest_over_cap", "build")
    total = len(header_bytes) + 1 + len(body)
    if total > MAX_CARTRIDGE_BYTES:
        raise CartridgeRejected("cartridge_over_cap", "build")
    return header_bytes + b"\n" + bytes(body)


class _SequentialSource:
    """Read-only sequential byte source. No seek exists to call."""

    def __init__(self, source: Any) -> None:
        self._buffer = bytearray()
        self._eof = False
        if isinstance(source, (bytes, bytearray)):
            self._iterator: Iterable[bytes] | None = iter([bytes(source)])
            self._reader = None
        elif hasattr(source, "read"):
            self._iterator = None
            self._reader = source
        else:
            self._iterator = iter(source)
            self._reader = None

    def _fill(self, need: int) -> None:
        while len(self._buffer) < need and not self._eof:
            if self._reader is not None:
                piece = self._reader.read(max(need - len(self._buffer), 8192))
            else:
                try:
                    piece = next(self._iterator)  # type: ignore[arg-type]
                except StopIteration:
                    piece = b""
            if not piece:
                self._eof = True
            elif not isinstance(piece, (bytes, bytearray)):
                raise CartridgeRejected("source_invalid", "stream",
                                        "source must yield bytes")
            else:
                self._buffer.extend(piece)

    def read_exact(self, count: int) -> bytes:
        self._fill(count)
        if len(self._buffer) < count:
            raise CartridgeRejected("stream_truncated", "stream",
                                    f"wanted {count} bytes, stream ended")
        out = bytes(self._buffer[:count])
        del self._buffer[:count]
        return out

    def read_line(self, cap: int) -> bytes:
        while True:
            idx = self._buffer.find(b"\n")
            if idx >= 0:
                if idx > cap:
                    raise CartridgeRejected("manifest_over_cap", "header")
                out = bytes(self._buffer[:idx])
                del self._buffer[:idx + 1]
                return out
            if len(self._buffer) > cap:
                raise CartridgeRejected("manifest_over_cap", "header")
            if self._eof:
                raise CartridgeRejected("header_missing", "header",
                                        "no header line in stream")
            self._fill(len(self._buffer) + 8192)

    def at_eof(self) -> bool:
        self._fill(1)
        return not self._buffer


@dataclass
class CartridgeReader:
    """The port. Sequential next_chunk(), then finish(). Nothing else.

    There is deliberately no seek, rewind, random-access, or
    partial-content accessor; re-reading means re-opening.
    """

    header: Mapping[str, Any]
    cartridge_hash: str
    _source: _SequentialSource
    _trust: CartridgeTrust
    _clock: Callable[[], int]
    _chunk_index: int = 0
    _quarantine: bytearray = field(default_factory=bytearray)
    _finished: bool = False
    _aborted: bool = False

    @property
    def contents(self) -> tuple[Mapping[str, Any], ...]:
        return tuple(self.header["contents"])

    def next_chunk(self) -> bytes | None:
        """Next verified chunk, or None when the content is exhausted.

        Hash is checked as the chunk lands; first mismatch aborts.
        The returned bytes are the caller's copy — staging still
        requires finish(), which re-verifies assembled contents.
        """

        if self._finished or self._aborted:
            raise CartridgeRejected("reader_closed", "stream")
        return self._next_chunk()

    def _next_chunk(self) -> bytes | None:
        if self._aborted:
            raise CartridgeRejected("reader_closed", "stream")
        table: list[str] = self.header["chunk_table"]  # type: ignore[assignment]
        if self._chunk_index >= len(table):
            return None
        remaining = self._remaining_content_bytes()
        size = min(CHUNK_BYTES, remaining)
        try:
            chunk = self._source.read_exact(size)
        except CartridgeRejected as exc:
            self._aborted = True
            exc.chunk_index = self._chunk_index
            raise
        if _sha(chunk) != table[self._chunk_index]:
            self._aborted = True
            raise CartridgeRejected("chunk_hash_mismatch", "stream",
                                    f"chunk {self._chunk_index} hash mismatch",
                                    chunk_index=self._chunk_index)
        self._quarantine.extend(chunk)
        self._chunk_index += 1
        return chunk

    def _remaining_content_bytes(self) -> int:
        total = sum(int(c["byte_len"]) for c in self.header["contents"])  # type: ignore[union-attr]
        return total - len(self._quarantine)

    def finish(
        self,
        *,
        binding: BindingContext,
        sink: StagingSink,
        operator: str,
        load_id: str,
        source_kind: str = "file",
    ) -> dict[str, Any]:
        """Stream the rest, verify everything, stage all-or-nothing.

        Returns a reading; every failure is UNKNOWN/quarantine with
        LIVE untouched stated, never a partial stage.
        """

        records: list[dict[str, Any]] = [{
            "verb": "cartridge_load_started",
            "cartridge_hash": self.cartridge_hash,
            "cartridge_id": self.header["cartridge_id"],
            "source_kind": source_kind,
            "operator": operator,
            "load_id": load_id,
        }]

        def quarantined(exc: CartridgeRejected) -> dict[str, Any]:
            records.append({
                "verb": "cartridge_quarantined",
                "cartridge_hash": self.cartridge_hash,
                "phase": exc.phase, "reason": exc.reason,
                "chunk_index": exc.chunk_index,
                "live_untouched": True,
            })
            return self._reading("UNKNOWN", records, reason=exc.reason,
                                 phase=exc.phase, chunk_index=exc.chunk_index)

        if self._finished:
            return quarantined(CartridgeRejected("reader_closed", "stream"))
        self._finished = True
        try:
            while self._next_chunk() is not None:
                pass
            if not self._source.at_eof():
                raise CartridgeRejected("trailing_bytes", "stream",
                                        "unaccounted bytes after content")
            verified = self._verify_contents(binding)
            records.append({
                "verb": "cartridge_verified",
                "cartridge_hash": self.cartridge_hash,
                "contents": verified["contents"],
                "chunk_count": len(self.header["chunk_table"]),  # type: ignore[arg-type]
                "binding": "ok",
            })
            payload = {
                "schema": "pulpo.grom-staging.v0",
                "source": {"kind": "cartridge",
                           "cartridge_id": self.header["cartridge_id"],
                           "cartridge_hash": self.cartridge_hash},
                "contents": verified["contents"],
                "packs": verified["packs"],
                "envelope": verified["envelope"],
                "expires_ns": self.header["expires_ns"],
            }
            try:
                staging_id = sink.prepare(payload)
            except Exception as exc:
                raise CartridgeRejected("prepare_refused", "prepare",
                                        str(exc)) from exc
            if not isinstance(staging_id, str) or not staging_id:
                raise CartridgeRejected("prepare_refused", "prepare",
                                        "sink returned no staging identity")
        except CartridgeRejected as exc:
            self._quarantine.clear()
            return quarantined(exc)
        records.append({
            "verb": "cartridge_staged",
            "cartridge_hash": self.cartridge_hash,
            "staging_id": staging_id,
        })
        return self._reading("STAGED", records, staging_id=staging_id,
                             contents=verified["contents"])

    def _reading(self, status: str, records: list[dict[str, Any]],
                 **extra: Any) -> dict[str, Any]:
        return {
            "status": status,
            "cartridge_hash": self.cartridge_hash,
            "cartridge_id": self.header["cartridge_id"],
            "authority_effect": "none",
            "records": records,
            "gap_note": GAP_NOTE,
            **extra,
        }

    def _verify_contents(self, binding: BindingContext) -> dict[str, Any]:
        now = self._clock()
        if isinstance(now, bool) or not isinstance(now, int) or now <= 0:
            raise CartridgeRejected("clock_invalid", "content")
        if now >= int(self.header["expires_ns"]):  # type: ignore[arg-type]
            raise CartridgeRejected("cartridge_expired", "content")
        if self.cartridge_hash in binding.revoked_cartridge_hashes:
            raise CartridgeRejected("cartridge_revoked", "binding")
        if self.cartridge_hash in binding.loaded_cartridge_hashes:
            raise CartridgeRejected("cartridge_replay", "binding",
                                    "already loaded; re-stage refused")
        has_envelope = any(c["kind"] == "policy_envelope" for c in self.contents)
        if has_envelope and not binding.revocation_fresh:
            raise CartridgeRejected("revocation_state_stale", "binding",
                                    "envelope aboard, revocation freshness UNKNOWN")
        if (binding.expected_previous_cartridge_hash is not None
                and self.header.get("previous_cartridge_hash")
                != binding.expected_previous_cartridge_hash):
            raise CartridgeRejected("lineage_gap", "binding")
        target: Mapping[str, Any] = self.header["target"]  # type: ignore[assignment]
        if (target.get("expected_live_bank_hash") is not None
                and target["expected_live_bank_hash"] != binding.live_bank_hash):
            raise CartridgeRejected("live_bank_cas_mismatch", "binding")
        if (target.get("min_bank_epoch") is not None
                and (binding.bank_epoch is None
                     or binding.bank_epoch < int(target["min_bank_epoch"]))):
            raise CartridgeRejected("stale_bank_epoch", "binding")
        if (target.get("required_jurisdictions_hash") is not None
                and target["required_jurisdictions_hash"]
                != binding.required_jurisdictions_hash):
            raise CartridgeRejected("required_jurisdictions_mismatch", "binding")
        if not _in_range(binding.core_version, target.get("core_version_min"),
                         target.get("core_version_max")):
            raise CartridgeRejected("core_version_incompatible", "binding")
        if not _in_range(binding.framework_version,
                         target.get("framework_version_min"),
                         target.get("framework_version_max")):
            raise CartridgeRejected("framework_version_incompatible", "binding")

        packs: list[dict[str, Any]] = []
        envelope: dict[str, Any] | None = None
        contents_meta: list[dict[str, Any]] = []
        offset = 0
        for entry in self.contents:
            length = int(entry["byte_len"])
            data = bytes(self._quarantine[offset:offset + length])
            offset += length
            if _sha(data) != entry["content_hash"]:
                raise CartridgeRejected("content_hash_mismatch", "content",
                                        str(entry["id"]))
            if entry["kind"] == "regulation_pack":
                pack = self._verify_pack(data, entry, now)
                packs.append(pack)
            else:
                envelope = self._verify_envelope(data, entry, binding, now)
            contents_meta.append({
                "kind": entry["kind"], "id": entry["id"],
                "version": entry["version"],
                "jurisdiction": entry.get("jurisdiction"),
                "content_hash": entry["content_hash"],
            })
        return {"contents": contents_meta, "packs": packs, "envelope": envelope}

    def _verify_pack(self, data: bytes, entry: Mapping[str, Any],
                     now: int) -> dict[str, Any]:
        if self._trust.pack_trust is None:
            raise CartridgeRejected("pack_signer_unconfigured", "content",
                                    "no pack trust configured")
        # Existing loader verification, unchanged, on the assembled
        # bundle bytes via a scratch file (loader is path-based).
        with tempfile.TemporaryDirectory(prefix="grom-pack-") as tmp:
            bundle_path = Path(tmp) / "bundle.json"
            bundle_path.write_bytes(data)
            try:
                pack = load_pack_bundle(
                    bundle_path, self._trust.pack_trust,
                    clock=lambda: now)
            except PackRejected as exc:
                raise CartridgeRejected(exc.reason, "content",
                                        str(exc)) from exc
        if (pack.pack_id != entry["id"] or pack.version != entry["version"]
                or pack.jurisdiction != entry.get("jurisdiction")):
            raise CartridgeRejected("pack_identity_mismatch", "content",
                                    "manifest entry does not match bundle")
        return {
            "pack_id": pack.pack_id, "version": pack.version,
            "jurisdiction": pack.jurisdiction, "hash": pack.hash,
            "expires_ns": pack.expires_ns, "mode": "shadow",
        }

    def _verify_envelope(self, data: bytes, entry: Mapping[str, Any],
                         binding: BindingContext, now: int) -> dict[str, Any]:
        if self._trust.envelope_verifier is None:
            raise CartridgeRejected("envelope_verifier_unconfigured", "content",
                                    "no envelope era verifier injected")
        try:
            parsed = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise CartridgeRejected("envelope_invalid", "content",
                                    "envelope bundle is not JSON") from exc
        if not isinstance(parsed, dict):
            raise CartridgeRejected("envelope_invalid", "content")
        for forbidden in ("code", "executable", "script"):
            if forbidden in parsed:
                raise CartridgeRejected("envelope_invalid", "content",
                                        "declarative data only")
        try:
            identity = self._trust.envelope_verifier(data)
        except Exception as exc:
            raise CartridgeRejected("envelope_rejected", "content",
                                    str(exc)) from exc
        if not isinstance(identity, Mapping):
            raise CartridgeRejected("envelope_rejected", "content",
                                    "era verification did not hold")
        policy_hash = identity.get("policy_hash", parsed.get("policy_hash"))
        previous = identity.get("previous_policy_hash",
                                parsed.get("previous_policy_hash"))
        version = identity.get("version", parsed.get("version"))
        expires_ns = identity.get("expires_ns", parsed.get("expires_ns"))
        if not _is_sha(policy_hash):
            raise CartridgeRejected("envelope_invalid", "content",
                                    "policy_hash must be SHA-256")
        if (binding.live_policy_hash is not None
                and previous != binding.live_policy_hash):
            raise CartridgeRejected("envelope_chain_mismatch", "binding",
                                    "envelope must chain to LIVE policy")
        if isinstance(expires_ns, int) and now >= expires_ns:
            raise CartridgeRejected("envelope_expired", "content")
        if str(version) != str(entry["version"]):
            raise CartridgeRejected("envelope_identity_mismatch", "content")
        return {
            "policy_hash": policy_hash,
            "previous_policy_hash": previous,
            "version": version,
            "expires_ns": expires_ns,
        }


def _validate_header(header: Any, header_bytes: bytes,
                     trust: CartridgeTrust, now: int) -> str:
    def reject(reason: str, detail: str = "") -> CartridgeRejected:
        return CartridgeRejected(reason, "header", detail)

    if not isinstance(header, dict):
        raise reject("header_invalid", "manifest must be a JSON object")
    unknown = sorted(set(header) - _HEADER_KEYS)
    if unknown:
        raise reject("header_unknown_field", f"unknown fields: {unknown}")
    if header.get("schema") != CARTRIDGE_SCHEMA:
        raise reject("schema_invalid")
    if _canonical(header) != header_bytes:
        raise reject("header_not_canonical")
    if not isinstance(header.get("cartridge_id"), str) or not header["cartridge_id"]:
        raise reject("header_invalid", "cartridge_id must be non-empty text")
    for field_name in ("issued_at_ns", "expires_ns"):
        value = header.get(field_name)
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise reject("header_invalid", f"{field_name} must be positive int")
    if header["expires_ns"] <= header["issued_at_ns"]:
        raise reject("header_invalid", "expiry must follow issue")
    if now >= header["expires_ns"]:
        raise reject("cartridge_expired")
    if header.get("previous_cartridge_hash") is not None and not _is_sha(
            header["previous_cartridge_hash"]):
        raise reject("header_invalid", "previous_cartridge_hash must be SHA-256")
    target = header.get("target")
    if not isinstance(target, dict) or sorted(set(target) - _TARGET_KEYS):
        raise reject("target_invalid")
    contents = header.get("contents")
    if not isinstance(contents, list) or not contents or len(contents) > MAX_ENTRIES:
        raise reject("contents_over_cap", f"1..{MAX_ENTRIES} entries")
    seen_packs: set[str] = set()
    envelopes = 0
    total_bytes = 0
    expected_chunks = 0
    for entry in contents:
        if not isinstance(entry, dict) or sorted(set(entry) - _CONTENT_KEYS):
            raise reject("content_entry_invalid")
        if entry.get("kind") not in _KINDS:
            raise reject("content_kind_invalid", "declarative bundles only")
        if not isinstance(entry.get("id"), str) or not entry["id"]:
            raise reject("content_entry_invalid", "id required")
        if not isinstance(entry.get("version"), str) or not entry["version"]:
            raise reject("content_entry_invalid", "version required")
        if not _is_sha(entry.get("content_hash")):
            raise reject("content_entry_invalid", "content_hash must be SHA-256")
        byte_len, chunk_count = entry.get("byte_len"), entry.get("chunk_count")
        if (isinstance(byte_len, bool) or not isinstance(byte_len, int)
                or byte_len <= 0):
            raise reject("content_entry_invalid", "byte_len positive int")
        want_chunks = (byte_len + CHUNK_BYTES - 1) // CHUNK_BYTES
        if chunk_count != want_chunks:
            raise reject("chunk_arithmetic_invalid",
                         f"{entry['id']}: {chunk_count} != {want_chunks}")
        if entry["kind"] == "regulation_pack":
            if entry["id"] in seen_packs:
                raise reject("duplicate_pack", str(entry["id"]))
            seen_packs.add(entry["id"])
            if not isinstance(entry.get("jurisdiction"), str) or not entry["jurisdiction"]:
                raise reject("content_entry_invalid", "pack jurisdiction required")
        else:
            envelopes += 1
        total_bytes += byte_len
        expected_chunks += want_chunks
    if envelopes > 1:
        raise reject("multiple_envelopes")
    if len(header_bytes) + 1 + total_bytes > MAX_CARTRIDGE_BYTES:
        raise reject("cartridge_over_cap")
    table = header.get("chunk_table")
    if (not isinstance(table, list) or len(table) != expected_chunks
            or not all(_is_sha(item) for item in table)):
        raise reject("chunk_table_invalid")
    if header.get("chunk_table_hash") != _sha(_canonical(table)):
        raise reject("chunk_table_hash_mismatch")
    signature = header.get("signature")
    if not isinstance(signature, str) or not signature:
        raise reject("attestation_missing")
    signing = {k: v for k, v in header.items() if k != "signature"}
    try:
        valid = trust.attestation_verifier.verify(  # type: ignore[union-attr]
            _canonical(signing), signature)
    except Exception:
        valid = False
    if valid is not True:
        raise reject("attestation_invalid")
    return _sha(_canonical(signing))


def open_cartridge(
    source: Any,
    trust: CartridgeTrust,
    *,
    clock: Callable[[], int] | None = None,
) -> CartridgeReader:
    """Open the port: header read + manifest verify before any content
    byte is trusted. Raises CartridgeRejected on header failure."""

    clock = clock or time.time_ns
    now = clock()
    if isinstance(now, bool) or not isinstance(now, int) or now <= 0:
        raise CartridgeRejected("clock_invalid", "header")
    sequential = _SequentialSource(source)
    header_bytes = sequential.read_line(MAX_MANIFEST_BYTES)
    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise CartridgeRejected("header_invalid", "header",
                                "manifest is not JSON") from exc
    cartridge_hash = _validate_header(header, header_bytes, trust, now)
    return CartridgeReader(
        header=header, cartridge_hash=cartridge_hash,
        _source=sequential, _trust=trust, _clock=clock)


def load_cartridge(
    source: Any,
    trust: CartridgeTrust,
    *,
    binding: BindingContext,
    sink: StagingSink,
    operator: str,
    load_id: str,
    source_kind: str = "file",
    clock: Callable[[], int] | None = None,
) -> dict[str, Any]:
    """Full ceremony convenience: open + finish, reading either way."""

    try:
        reader = open_cartridge(source, trust, clock=clock)
    except CartridgeRejected as exc:
        return {
            "status": "UNKNOWN",
            "cartridge_hash": None,
            "authority_effect": "none",
            "reason": exc.reason, "phase": exc.phase,
            "records": [{
                "verb": "cartridge_quarantined", "phase": exc.phase,
                "reason": exc.reason, "live_untouched": True,
            }],
            "gap_note": GAP_NOTE,
        }
    return reader.finish(binding=binding, sink=sink, operator=operator,
                         load_id=load_id, source_kind=source_kind)
