"""Ported from PSAT wire v1.1 (private repo spikediegel-prog/PSAT, commit cff1e1ca; local beta-poc-v1/). No wire change: the wire format, check order, and refusal names are exactly as in v1.1.
Only the import paths changed, to live under pulpo.psat.
"""
"""Destination validation buffer — v2 p.8.

At the end of the chain, before reassembly. Only verified fragments
enter. A fragment that fails any check is dropped immediately, logged
with envelope_id / index / failed check, and never buffered.

Bounded and governed: max envelopes in flight, fragments per
envelope, total bytes. A full buffer refuses new work; it never
evicts live work. Incomplete after transit timeout: dropped and
tombstoned with the reason. The buffer cannot spend a permit, write
to the canonical chain, or execute; acceptance there is provisional.

Lifetime semantics (fix 2026-12-04, ValidationBuffer cap finding):
the cap bounds *concurrent unprocessed* envelopes, not lifetime
deliveries. A record's job ends at reassembly: the destination
releases a completed record once the envelope is reassembled
(``DestinationNode.deliver``), and the cap counts only live
(incomplete, untombstoned) records. A completed record left in
the buffer by a direct buffer user never blocks new work, but
its bytes stay held until that user releases it. Tombstoned
records are kept deliberately — a refused envelope stays refused
on re-presentation — so they are not counted either, but they
are also not released by the destination. Replay defence does
NOT live here: it lives in the replay store and the kernel
permit spend, which are consulted after reassembly. Releasing a
completed record therefore cannot let a replay execute.
"""
import time

from pulpo.psat.envelope import EnvelopeError, fragment_bytes, verify_fragment


class BufferFullError(Exception):
    pass


class FragmentRecord:
    def __init__(self, envelope_id: str, total_fragments: int, total_length: int,
                 whole_payload_hash: str, timeout_s: float = 5.0):
        self.envelope_id = envelope_id
        self.total_fragments = total_fragments
        self.total_length = total_length
        self.whole_payload_hash = whole_payload_hash
        self.bitmap = [False] * total_fragments
        self.chunks: dict[int, bytes] = {}
        self.first_seen = time.monotonic()
        self.last_seen = self.first_seen
        self.timeout_s = timeout_s
        self.tombstoned = None  # reason string once dropped

    @property
    def complete(self) -> bool:
        return all(self.bitmap)

    @property
    def expired(self) -> bool:
        return (time.monotonic() - self.first_seen) > self.timeout_s

    def reassemble(self) -> bytes:
        return b"".join(self.chunks[i] for i in range(self.total_fragments))


class ValidationBuffer:
    def __init__(self, max_envelopes: int = 4, max_fragments_per_envelope: int = 128,
                 max_total_bytes: int = 4 * 1024 * 1024):
        self.max_envelopes = max_envelopes
        self.max_fragments_per_envelope = max_fragments_per_envelope
        self.max_total_bytes = max_total_bytes
        self.records: dict[str, FragmentRecord] = {}
        self.dropped_log: list[dict] = []  # {envelope_id, index, check, reason}
        self.bytes_held = 0

    @property
    def live_envelopes(self) -> int:
        """Envelopes currently being reassembled: incomplete and
        not tombstoned. This is what the cap bounds — never
        lifetime deliveries. A completed record is finished work
        (released by the destination after reassembly); a
        tombstoned record is dead work (kept so a refused envelope
        stays refused). Neither is in flight."""
        return sum(1 for rec in self.records.values()
                   if not rec.complete and not rec.tombstoned)

    def _drop(self, envelope_id, index, check, reason):
        self.dropped_log.append({"envelope_id": envelope_id, "fragment_index": index,
                                 "check": check, "reason": reason})

    def accept(self, frag: dict) -> FragmentRecord | None:
        """Validate one fragment; buffer it only if it passes.

        Returns the FragmentRecord (complete or not), or None if the
        fragment was dropped. Raises EnvelopeError on whole-envelope
        tamper (duplicate with different content, overlap).
        """
        env_id = frag["envelope_id"]
        idx = frag["fragment_index"]
        # 1. Per-fragment CRC, then hash, then offset — before buffering.
        try:
            verify_fragment(frag)
        except EnvelopeError as e:
            self._drop(env_id, idx, e.check, e.reason)
            return None
        # 2. Bounds: never evict live work. The cap counts live
        # (incomplete, untombstoned) envelopes only — a completed
        # record is finished work and a tombstoned record is dead
        # work, so neither blocks new deliveries.
        if env_id not in self.records and self.live_envelopes >= self.max_envelopes:
            raise BufferFullError(f"validation buffer full ({self.max_envelopes} envelopes in flight)")
        if frag["total_fragments"] > self.max_fragments_per_envelope:
            self._drop(env_id, idx, "fragment_count", "too many fragments for one envelope")
            return None
        if self.bytes_held + frag["length"] > self.max_total_bytes:
            raise BufferFullError("validation buffer byte budget exceeded")
        # 3. Record / duplicate / overlap.
        rec = self.records.get(env_id)
        if rec is None:
            rec = FragmentRecord(env_id, frag["total_fragments"], frag["total_length"],
                                 frag["whole_payload_hash"])
            self.records[env_id] = rec
        if rec.tombstoned:
            return None
        if idx >= rec.total_fragments:
            self._drop(env_id, idx, "fragment_index", "index beyond total_fragments")
            return None
        data = fragment_bytes(frag)
        if rec.bitmap[idx]:
            # Duplicate: same content is ignored; different content is tampering.
            if rec.chunks[idx] != data:
                self.tombstone(env_id, "duplicate fragment with different content")
                raise EnvelopeError("fragment_duplicate",
                                    f"fragment {idx}: same index, different content — drop whole envelope")
            return rec
        # Exact offset already verified in verify_fragment; a second
        # fragment claiming the same offset with a different index cannot
        # pass the offset check, so overlap is refused there.
        rec.chunks[idx] = data
        rec.bitmap[idx] = True
        rec.last_seen = time.monotonic()
        self.bytes_held += len(data)
        return rec

    def release(self, envelope_id: str) -> bool:
        """Drop a finished record and free its bytes.

        A courier (relay) releases an envelope once it has been
        verified and forwarded: the courier keeps no per-envelope
        state after the forward, so a completed record must not
        occupy the buffer for the rest of the process lifetime.
        The destination does the same after reassembly (see
        ``DestinationNode.deliver``): the buffer's job ends when
        the envelope is reassembled, and delivery state from then
        on lives in the destination's delivered bundle, receipt,
        evidence log, and replay store. Releasing a completed
        record cannot let a replay execute — replay is refused by
        the replay store and the kernel spend, never by the
        buffer. Releasing live (incomplete) work is refused —
        callers release only after a terminal verify/forward
        outcome — so this never evicts work still in flight.
        Returns True if a record was released.
        """
        rec = self.records.get(envelope_id)
        if rec is None:
            return False
        if not rec.complete and not rec.tombstoned:
            return False
        self.bytes_held -= sum(len(c) for c in rec.chunks.values())
        del self.records[envelope_id]
        return True

    def tombstone(self, envelope_id: str, reason: str):
        rec = self.records.get(envelope_id)
        if rec:
            rec.tombstoned = reason
            self.bytes_held -= sum(len(c) for c in rec.chunks.values())
            rec.chunks.clear()
            rec.bitmap = [False] * rec.total_fragments

    def expire_incomplete(self):
        """Drop + tombstone records past their transit timeout."""
        expired = []
        for env_id, rec in list(self.records.items()):
            if not rec.complete and rec.expired and not rec.tombstoned:
                self.tombstone(env_id, "incomplete reassembly expired")
                expired.append(env_id)
        return expired
