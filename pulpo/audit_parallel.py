"""Optional multi-core audit verification with bounded coordinator-side caching.

This module accelerates decoding and hashing only. It does not decide authority,
issue permits, mutate policy, write audit state, or replace canonical chain
verification. The coordinating process still checks current chain links and
compares every stored hash on every verification pass.
"""

from __future__ import annotations

from collections import OrderedDict
from itertools import islice
from .audit_worker_pool import DigestWorkerPool
import json
import sys
from threading import RLock
from typing import Iterable

AuditRow = tuple[str, str, str, int, str]
AuditBodyKey = tuple[str, str, str, int]


def audit_row_has_valid_types(row: object) -> bool:
    """Validate stored values before decoding, cache lookup, or worker dispatch.

    Python considers 1, 1.0 and True equal as dictionary keys. Only the exact
    canonical types may participate in a digest cache; never coerce audit bytes.
    """
    if not isinstance(row, (tuple, list)) or len(row) != 5:
        return False
    event, encoded, previous, timestamp, digest = row
    # C-level hex check: str.strip removes leading/trailing characters
    # in the given set, so for a 64-character string the result is ""
    # if and only if every character is a lowercase hex digit — exactly
    # the old per-character loop, ~5x faster (Beta M3b: 0.76 vs 3.72
    # us/row). Equivalence is proven by the fuzz test in
    # tests/test_memory_first_byte_identity.py, not assumed.
    return (type(event) is str and type(encoded) is str and type(timestamp) is int
            and all(type(value) is str and len(value) == 64
                    and value.strip("0123456789abcdef") == ""
                    for value in (previous, digest)))


# Preserve Preview's canonical helper and its tested encoding semantics.
_CANONICAL_ENCODER = json.JSONEncoder(sort_keys=True, separators=(",", ":"))


def _canonical(value: object) -> bytes:
    return _CANONICAL_ENCODER.encode(value).encode()


from ._audit_calculation import digest_body as _digest_body


class AuditDigestCache:
    """Bounded exact-input LRU cache for expected audit-record digests."""

    def __init__(self, max_entries: int = 4096) -> None:
        if not isinstance(max_entries, int) or isinstance(max_entries, bool) or max_entries < 0:
            raise ValueError("max_entries must be a non-negative integer")
        self.max_entries = max_entries
        self._values: OrderedDict[AuditBodyKey, str] = OrderedDict()
        self._lock = RLock()

    def get(self, key: AuditBodyKey) -> str | None:
        if self.max_entries == 0:
            return None
        with self._lock:
            value = self._values.get(key)
            if value is None:
                return None
            self._values.move_to_end(key)
            return value

    def put(self, key: AuditBodyKey, digest: str) -> None:
        if self.max_entries == 0:
            return
        with self._lock:
            self._values[key] = digest
            self._values.move_to_end(key)
            while len(self._values) > self.max_entries:
                self._values.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._values.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._values)


class AuditVerificationEngine:
    """Reusable optional accelerator for immutable audit decoding and hashing.

    The first uncached verification is intentionally local. A process pool is
    created lazily only on a later substantial uncached verification. Parallel
    work is dispatched in bounded batches to avoid per-record Windows IPC and
    pickling overhead. Cache hits reuse only the expected digest for an exact
    immutable row body; current chain links and stored hashes are still checked
    every time.
    """

    def __init__(
        self,
        *,
        workers: int = 0,
        cache_size: int = 4096,
        parallel_threshold: int = 256,
        batch_size: int = 4096,
    ) -> None:
        if not isinstance(workers, int) or isinstance(workers, bool) or workers < 0:
            raise ValueError("workers must be a non-negative integer")
        if not isinstance(parallel_threshold, int) or isinstance(parallel_threshold, bool) or parallel_threshold <= 0:
            raise ValueError("parallel_threshold must be a positive integer")
        if not isinstance(batch_size, int) or isinstance(batch_size, bool) or batch_size <= 0:
            raise ValueError("batch_size must be a positive integer")
        self.workers = workers
        self.parallel_threshold = parallel_threshold
        self.batch_size = batch_size
        self.cache = AuditDigestCache(cache_size)
        self._executor: DigestWorkerPool | None = None
        self._primed = False
        self._lock = RLock()

    def _executor_for_work(self) -> DigestWorkerPool:
        with self._lock:
            if self._executor is None:
                self._executor = DigestWorkerPool(self.workers)
            return self._executor

    def verify_rows(self, rows: Iterable[AuditRow]) -> bool:
        with self._lock:
            return self._verify_rows(rows)

    def _verify_rows(self, rows: Iterable[AuditRow]) -> bool:
        # Streamed, chunked verification: rows are consumed in chunks
        # of at most max(batch_size, parallel_threshold) and each chunk
        # is shape/link/cache-checked, digested, and compared before
        # the next chunk is read, so the whole chain is never held in
        # memory at once. Verdicts are identical to the materialized
        # path: every row is type/shape/link-checked in order, every
        # stored hash is compared against its recomputed digest, and
        # the first failure returns False. A one-shot iterable (such
        # as the state's checked row stream) is closed here, whether
        # verification succeeds, fails, or raises.
        iterator = iter(rows)
        # The digest LRU only pays when the chain fits in it. Above the
        # cache size a re-verified chain thrashes the cache while every
        # row still pays a locked get/put (Beta M6: warm 1.01 s vs 0.98 s
        # cache-free at 100k, and the LRU measurement in
        # bench-2026-12-10-profile/lru-decision). Skip the cache for
        # oversized chains; the fingerprint short-circuit (kernel, no
        # engine) is what saves repeat verifies there (Beta: 0.95 ms
        # at 100k). Verdict-neutral: the cache only supplies expected
        # digests, and bypassing recomputes them. The decision still
        # uses the whole-chain length -- a stream's row_count, or
        # len() for a sized iterable. For an unsized iterable of
        # unknown length the cache stays off, which is likewise
        # verdict-neutral.
        total = getattr(rows, "row_count", None)
        if total is None:
            try:
                total = len(rows)  # type: ignore[arg-type]
            except TypeError:
                total = None
        use_cache = total is not None and total <= self.cache.max_entries
        previous = "0" * 64
        try:
            while True:
                chunk = list(
                    islice(iterator, max(self.batch_size, self.parallel_threshold))
                )
                if not chunk:
                    break
                ok, previous = self._verify_chunk(chunk, previous, use_cache)
                if not ok:
                    return False
            self._primed = True
        finally:
            close = getattr(rows, "close", None)
            if callable(close):
                close()
        return True

    def _verify_chunk(
        self, chunk: list[AuditRow], previous: str, use_cache: bool
    ) -> tuple[bool, str]:
        """Verify one chunk; returns (ok, previous hash after the chunk).

        The coordinator loop, the digest dispatch, and the compare are
        the materialized path's, scoped to one chunk: shape check
        (#192) before any digest is trusted, chain links checked in
        order, cache lookups only for exact body keys, digests via the
        pool exactly when the whole-chain path would use it for a miss
        batch of this size (primed, unfrozen, workers > 1, misses >=
        parallel_threshold), then every stored hash compared.
        """
        misses: list[tuple[int, AuditBodyKey]] = []
        expected: list[str | None] = [None] * len(chunk)

        # These checks are deliberately coordinator-side and repeat on every pass.
        for index, row in enumerate(chunk):
            if not audit_row_has_valid_types(row):
                return False, previous
            event, payload_json, previous_hash, timestamp_ns, stored_hash = row
            # The digest covers the payload JSON as given, so a
            # hash-consistent row whose payload is not a dict (or
            # whose payload JSON does not decode at all) would pass
            # on hash math alone. Decode and check the shape before
            # any digest is trusted or dispatched to a worker.
            try:
                payload = json.loads(payload_json)
            except (TypeError, ValueError):
                return False, previous
            if not isinstance(payload, dict):
                return False, previous
            if previous_hash != previous:
                return False, previous
            if not isinstance(stored_hash, str) or len(stored_hash) != 64:
                return False, previous
            key: AuditBodyKey = (event, payload_json, previous_hash, timestamp_ns)
            cached = self.cache.get(key) if use_cache else None
            if cached is None:
                misses.append((index, key))
            else:
                expected[index] = cached
            previous = stored_hash

        if misses:
            keys = [key for _, key in misses]
            use_pool = (
                self._primed
                # A frozen sys.executable is the application, not a Python
                # interpreter. Keep the same strict coordinator verification
                # locally; never relaunch the governor as a worker.
                and not getattr(sys, "frozen", False)
                and self.workers > 1
                and len(keys) >= self.parallel_threshold
            )
            if use_pool:
                batches = [
                    keys[start : start + self.batch_size]
                    for start in range(0, len(keys), self.batch_size)
                ]
                digest_batches = self._executor_for_work().digest_batches(batches)
                digests = [digest for batch in digest_batches for digest in batch]
            else:
                digests = [_digest_body(key) for key in keys]

            # Digest work happened for this chunk, so a later call may
            # use the pool -- the same priming the materialized path
            # does once its digests are computed. One verdict-neutral
            # difference: a verify that fails in a later chunk's
            # coordinator loop leaves the engine primed here, where the
            # materialized path would have computed no digests at all
            # and stayed unprimed. Priming only chooses pool vs local
            # digests on later calls; it never changes a verdict.
            self._primed = True

            for (index, key), digest in zip(misses, digests):
                expected[index] = digest
                if use_cache:
                    self.cache.put(key, digest)

        for row, digest in zip(chunk, expected):
            if digest is None or row[4] != digest:
                return False, previous
        return True, previous

    def close(self) -> None:
        with self._lock:
            executor = self._executor
            self._executor = None
            self._primed = False
        try:
            if executor is not None:
                executor.shutdown(wait=True, cancel_futures=True)
        finally:
            self.cache.clear()

    def __enter__(self) -> "AuditVerificationEngine":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
