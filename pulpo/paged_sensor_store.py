"""Paged sensor store: hardware paging + predictive cache, in SQLite.

The mechanism, in hardware terms: sensor observations are written into
fixed-size logical pages. A page table (the manifest) in SQLite says
where each page is, how many records it holds, whether it is sealed,
and its hash + Hamming ECC. Only a bounded resident set of pages lives
in RAM; touching a non-resident sealed page is a page fault that loads
and verifies it; eviction drops the RAM copy, never the data. A
predictive cache (stride prefetcher + Markov next-page predictor)
faults pages in before they are asked for. Scan-resistant admission
keeps a full sequential scan from flushing hot pages.

Cylinder model (Mike, 2026-12-16): the paging cards sit in a revolver
cylinder, alternating write, read, write, read. One write chamber is
under the hammer (the pinned open page, the only mutable card); sealed
chambers rotate away and flush -- hash, Hamming ECC, SQLite manifest,
checkpoint -- during their dwell, off the append path, because "it
gives time for a proper flush." Sealing is indexing: an atomic
generation-pointer swap, and the writer is immediately on the next
write chamber. Readers pin a chamber generation and read immutable
sealed snapshots; a chamber empties only after its flush completed
and no reader holds it. If the writer comes all the way around and
every write chamber is still flushing, appends refuse with stated
backpressure -- an unflushed chamber is never overwritten.

Boundaries, stated once and enforced in the tests:
- This is a separate, deletable telemetry database. It is NOT canonical
  Pulpo state, not a second ledger, not an audit source, and holds no
  authority. Deleting the file loses sensor history and nothing else.
- Telemetry durability is synchronous=NORMAL under WAL -- deliberately
  weaker than canonical evidence (synchronous=FULL), and never
  conflated with it. A crash may lose recent observations; readings
  then read UNKNOWN, never green.
- Eviction is not amnesia and absence is not evidence: a missing,
  retained-out, or unverifiable page reads UNKNOWN.
- Prefetch moves data only. No speculative authority anywhere; a
  misprediction costs one wasted read and nothing else.
- Sensors price decisions, the gate makes them, the chain proves them.
  Counters here are a sensor reading: Recorded, never Verified.
"""

from __future__ import annotations

import hashlib
import json
import queue
import sqlite3
import time
import threading
from collections import Counter, OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass, field
from threading import Condition, Lock, RLock

from .hamming_secded import ecc_encode, verify_page_payload



# -- verb grammar (enumerated from Preview code, 2026-12-15) ----------
#
# Mike's principle: Pulpo's scope is limited (govern and report), so
# the verb/state space is small and enumerable -- the transition
# table can be seeded from the grammar instead of learned cold.
# Enumerated, not invented:
# - SERVICE_VERBS: the 21 verbs in KernelService._verbs
#   (pulpo/service.py). Callable surface.
# - AUDIT_EVENTS: event names appended to canonical audit
#   (pulpo/kernel.py _append/_state.append, pulpo/state.py,
#   pulpo/accountability.py). Audit-only: appended, not callable.
#   Note "issue"/"expire" are NOT verbs here -- evaluate returns a
#   Decision carrying a permit; expiry surfaces as permit_rejected.
# - SIDEBAND_TOPICS: topics actually published (audit_parallel.py
#   "audit.dispatch", sideband_net.py HELLO_TOPIC "net.hello").
# This module imports none of those files (no-authority AST test);
# the names are copied as data, like a page table copied from ROM.
SERVICE_VERBS = (
    "evaluate", "evaluate_with_approval", "consume", "lock_target",
    "get_locked_target", "resolve_locked_target",
    "evaluate_locked_target", "projection_evaluate",
    "activate_directive", "revoke_directive",
    "bind_permit_to_directive", "record_target_completion",
    "record_domain_outcome_memory", "directive_status",
    "directive_hash_status", "budget_spent", "audit",
    "verify_audit", "verify_audit_report", "state_source_id",
    "policy_hash",
)
AUDIT_EVENTS = (
    "accountability_context_activated",
    "accountability_context_observation",
    "accountability_context_revoked", "approval_rejected",
    "decision", "deletion_executed", "deletion_rejected",
    "directive_activated", "directive_denial", "directive_revoked",
    "evidence_created", "lease_command_consumed", "lease_fallback",
    "lease_rejected", "pack_decision", "pack_lifecycle",
    "permit_bound_to_directive", "permit_consumed",
    "permit_consumption_rejected", "permit_rejected",
    "policy_veto_fallback_requested", "policy_veto_standing_lifted",
    "policy_veto_standing_renewed", "policy_veto_standing_set",
    "policy_veto_targeted", "retention_evaluated",
    "target_completed", "target_locked", "target_resolution",
)
SIDEBAND_TOPICS = ("audit.dispatch", "net.hello")
GRAMMAR_TOPICS = frozenset(SERVICE_VERBS + AUDIT_EVENTS
                           + SIDEBAND_TOPICS)

# Grammar transitions topic -> {next topic: prior weight}. The main
# road: evaluate appends decision, decision leads to consume,
# consume appends permit_consumed (or permit_rejected), completion
# and audit follow. Weights are pseudo-counts (see blending rule in
# PagedSensorStore): a prior of 4 is outweighed by 5 contrary
# learned demand transitions. Priors move pages only -- cache the
# road, never cache authority.
GRAMMAR_TRANSITIONS = {
    "evaluate": {"decision": 4.0, "consume": 3.0},
    "evaluate_with_approval": {"decision": 4.0, "consume": 3.0},
    "evaluate_locked_target": {"decision": 4.0, "consume": 3.0},
    "projection_evaluate": {"decision": 3.0, "directive_denial": 2.0},
    "decision": {"consume": 4.0, "audit": 1.0},
    "consume": {"permit_consumed": 4.0, "permit_rejected": 1.0},
    "permit_consumed": {"record_target_completion": 3.0,
                        "target_completed": 2.0, "audit": 1.0},
    "permit_rejected": {"evaluate": 3.0, "audit": 1.0},
    "record_target_completion": {"target_completed": 4.0},
    "target_completed": {"evaluate": 3.0, "audit": 2.0},
    "lock_target": {"target_locked": 4.0},
    "target_locked": {"evaluate_locked_target": 3.0,
                      "get_locked_target": 2.0},
    "resolve_locked_target": {"target_resolution": 4.0},
    "activate_directive": {"directive_activated": 4.0},
    "directive_activated": {"evaluate": 3.0, "directive_status": 2.0},
    "revoke_directive": {"directive_revoked": 4.0},
    "directive_revoked": {"evaluate": 2.0, "audit": 2.0},
    "bind_permit_to_directive": {"permit_bound_to_directive": 4.0},
    "permit_bound_to_directive": {"consume": 3.0},
    "audit": {"verify_audit": 3.0, "audit.dispatch": 2.0},
    "verify_audit": {"audit.dispatch": 3.0,
                     "verify_audit_report": 2.0},
    "verify_audit_report": {"audit": 2.0, "evaluate": 2.0},
    "audit.dispatch": {"audit.dispatch": 4.0},
    "net.hello": {"net.hello": 4.0},
    "directive_denial": {"evaluate": 2.0, "audit": 2.0},
    "pack_decision": {"decision": 3.0},
    "budget_spent": {"evaluate": 2.0},
    "policy_hash": {"evaluate": 2.0},
    "directive_status": {"evaluate": 2.0},
    "record_domain_outcome_memory": {"evaluate": 2.0},
}
GRAMMAR_PRIOR_WEIGHT = 1.0   # multiplier on the weights above

def _canonical_record(record: dict) -> bytes:
    return json.dumps(record, sort_keys=True,
                      separators=(",", ":")).encode()


def _page_payload(records: list[dict]) -> bytes:
    return b"\n".join(_canonical_record(r) for r in records)


class CylinderBackpressureError(RuntimeError):
    """Every write chamber is still flushing; append refused, counted.

    Stated refusal, never silent loss and never an overwritten
    unflushed chamber. The caller (e.g. the sideband subscriber)
    counts it as an append error and the reading goes UNKNOWN.
    """


@dataclass
class Chamber:
    """One cylinder slot. Write/read parity is fixed by index."""
    index: int
    role: str                 # write | read
    state: str = "empty"      # empty|open|flushing|ready|prefetched|
    #                           evictable|failed
    page_id: int | None = None
    records: tuple | None = None   # immutable snapshot when sealed
    verify_status: str = ""
    ecc_checked: bool = False
    ecc_status: str = ""


@dataclass
class PageRead:
    status: str            # OK | UNKNOWN
    page_id: int
    records: list | None = None
    source: str = ""       # resident | fault | prefetch_hit | open_page
    verify_status: str = ""   # VERIFIED_CLEAN | CORRECTED_AND_HASH_VERIFIED
    corrected_bits: list = field(default_factory=list)
    detail: str = ""
    # Hash-first accounting: ecc_checked False means the page hash
    # was exact and ECC was not consulted -- stated, never implied
    # clean. Resident hits carry the state from their fault-in.
    ecc_checked: bool = False
    ecc_status: str = ""


class PredictivePageCache:
    """Bounded resident set with stride + Markov prefetch prediction.

    Admission is scan-resistant and segmented (Beta finding
    2026-12-15: sequential recall 0.226 at resident=8 because every
    demanded page became protected forever, the resident set filled
    with protected pages, and prefetch admission was bypassed from
    then on -- prediction was fine, residency policy starved it):

    - Pages land in probation (scan, prefetch, first demand fault).
    - A page earns protection only by a resident demand hit, never
      by first touch -- frequency admission, not scan admission.
    - The protected segment is capped at half the resident set
      (stated bound below); promoting past the cap demotes the
      least-recently-used protected page back to probation. Hot
      pages stay; yesterday's hot pages make room.
    - Scan/prefetch admission evicts probation only, and never a
      prefetched page that has not been used yet: evicting an
      unused prefetch to admit the next one is the recall leak.
      Prefetch distance is one page, inside the probation bound.
    - A full sequential scan still cannot flush the hot set.

    Memory bound, stated: at most ``capacity`` sealed pages resident
    (``protected_capacity`` of them protected), each at most
    ``records_per_page`` records, plus the pinned open page.
    """

    def __init__(self, capacity_pages: int):
        if capacity_pages < 1:
            raise ValueError("capacity_pages must be >= 1")
        self.capacity = capacity_pages
        # Segment bound: half the resident set may be protected, so
        # probation always has room for prefetches to land and be
        # used. Capacity 1 degenerates to the single page.
        self.protected_capacity = max(1, capacity_pages // 2)
        self._resident: OrderedDict[int, dict] = OrderedDict()
        # page_id -> {records, protected, prefetched_unused}
        self._last_demand: list[int] = []          # recent demand pages
        self._transitions: dict[int, Counter] = {}  # Markov counts
        self.counters = Counter()
        # Cylinder hooks: pages a reader generation currently holds
        # are never eviction victims; admission/eviction keep the
        # chamber ring's read slots honest.
        self.held_pages: set[int] = set()
        self.on_admit = None    # fn(page_id, prefetched)
        self.on_evict = None    # fn(page_id)

    def __contains__(self, page_id: int) -> bool:
        return page_id in self._resident

    def resident_pages(self) -> list[int]:
        return list(self._resident)

    def get(self, page_id: int) -> dict | None:
        entry = self._resident.get(page_id)
        if entry is None:
            return None
        self._resident.move_to_end(page_id)
        return entry

    def admit(self, page_id: int, records: list, *,
              scan: bool = False, prefetched: bool = False,
              verify_status: str = "", ecc_checked: bool = False,
              ecc_status: str = "") -> bool:
        """Admit a page; return False if scan-resistant bypass applies."""
        if page_id in self._resident:
            return True
        if len(self._resident) >= self.capacity:
            victim = self._victim(scan_or_prefetch=scan or prefetched)
            if victim is None:
                self.counters["admission_bypassed"] += 1
                return False
            evicted = self._resident.pop(victim)
            self.counters["evictions"] += 1
            if evicted["prefetched_unused"]:
                self.counters["mispredictions"] += 1
            if self.on_evict is not None:
                self.on_evict(victim)
        self._resident[page_id] = {
            "records": records,
            "protected": False,
            "prefetched_unused": prefetched,
            "verify_status": verify_status,
            "ecc_checked": ecc_checked,
            "ecc_status": ecc_status,
        }
        if self.on_admit is not None:
            self.on_admit(page_id, prefetched)
        return True

    def _victim(self, *, scan_or_prefetch: bool) -> int | None:
        # LRU probation first, but never an unused prefetch: that
        # page was faulted in for the next demand, and evicting it
        # to admit a scan/prefetch page is exactly the sequential
        # recall leak measured on Beta.
        for page_id, entry in self._resident.items():
            if (not entry["protected"]
                    and not entry["prefetched_unused"]
                    and page_id not in self.held_pages):
                return page_id
        if scan_or_prefetch:
            return None        # scans/prefetches never flush hot pages
        # Demand admission may take an unused prefetch (counted as a
        # misprediction by the caller), then LRU protected. A page a
        # reader generation holds is never a victim: the chamber
        # empties only after the reader epoch passes.
        for page_id, entry in self._resident.items():
            if not entry["protected"] and page_id not in self.held_pages:
                return page_id
        for page_id in self._resident:
            if page_id not in self.held_pages:
                return page_id
        return None

    def _promote(self, page_id: int) -> None:
        """Protect a page, demoting LRU protected past the segment cap."""
        entry = self._resident.get(page_id)
        if entry is None:
            return
        entry["protected"] = True
        entry["prefetched_unused"] = False
        self._resident.move_to_end(page_id)
        protected = [pid for pid, e in self._resident.items()
                     if e["protected"]]
        excess = len(protected) - self.protected_capacity
        for pid in protected[:max(0, excess)]:
            if pid != page_id:
                self._resident[pid]["protected"] = False
                self.counters["demotions"] += 1

    def note_demand(self, page_id: int, *,
                    resident_hit: bool = False) -> int | None:
        """Record a demand access; return the predicted next page.

        Stride first: a repeated delta predicts page+delta. Otherwise
        the Markov predictor: the page most often demanded after this
        one. Otherwise plain sequential, page+1.
        """
        if self._last_demand:
            prev = self._last_demand[-1]
            if prev != page_id:
                self._transitions.setdefault(prev, Counter())[page_id] += 1
        self._last_demand = (self._last_demand + [page_id])[-3:]
        entry = self._resident.get(page_id)
        if entry is not None:
            entry["prefetched_unused"] = False
            # Protection is earned by a resident hit, not first
            # touch: a page faulted in by this very demand stays in
            # probation until demanded again while resident.
            if resident_hit:
                self._promote(page_id)
        if len(self._last_demand) == 3:
            a, b, c = self._last_demand
            if b - a == c - b and c - b != 0:
                return c + (c - b)
        nxt = self._transitions.get(page_id)
        if nxt:
            return nxt.most_common(1)[0][0]
        return page_id + 1

    def drop(self, page_id: int) -> None:
        if self._resident.pop(page_id, None) is not None \
                and self.on_evict is not None:
            self.on_evict(page_id)


class PagedSensorStore:
    """Append-only paged telemetry store over one SQLite file."""

    def __init__(self, path: str = ":memory:", *,
                 records_per_page: int = 64,
                 resident_pages: int = 8,
                 max_sealed_pages: int | None = None,
                 sqlite_page_size: int = 8192,
                 cache_kib: int = 2000,
                 seed_grammar: bool = True):
        # seed_grammar default-on: the verb space is enumerable, so
        # cold-start prediction should not wait for traffic to learn
        # evaluate->decision->consume. Caller can disable; priors
        # are pseudo-counts learned demand transitions outweigh.
        if records_per_page < 1:
            raise ValueError("records_per_page must be >= 1")
        self.records_per_page = records_per_page
        self.max_sealed_pages = max_sealed_pages
        self.cache = PredictivePageCache(resident_pages)
        # Cylinder geometry. Strict write/read alternation at the
        # SAME total resident bound would halve the read chambers
        # and tax recall (the parity risk in the sketch); the ratio
        # is the tuning knob, so read chambers keep the resident
        # capacity the predictor was measured at. Write chambers
        # are sized for flush dwell: enough rotation that a sealed
        # chamber's paperwork completes before the writer comes
        # around at burst fill rates (minimum 16; a tight append
        # loop can seal a small page in microseconds while the
        # maintenance thread waits for the GIL). Total bound is
        # stated in the reading, never hidden. One write chamber
        # is open under the hammer; the rest are flush dwell.
        self.read_chambers = resident_pages
        self.write_chambers = max(16, resident_pages)
        self._chambers: list[Chamber] = []
        wi = ri = 0
        while wi < self.write_chambers or ri < self.read_chambers:
            # Proportional interleave: write, read, write, read...
            # at parity, write-heavy when dwell sizing demands it.
            if wi < self.write_chambers and (
                    ri >= self.read_chambers
                    or wi * self.read_chambers
                    <= ri * self.write_chambers):
                self._chambers.append(Chamber(len(self._chambers),
                                              "write"))
                wi += 1
            else:
                self._chambers.append(Chamber(len(self._chambers),
                                              "read"))
                ri += 1
        self._generation = 0
        self._slot_refs = [0] * len(self._chambers)
        # Lock split (the cylinder designs the old one-RLock meeting
        # out): appenders take _writer_lock among themselves and
        # _db_lock for brief SQL; readers take _reader_lock for
        # cache/predictor mutation; _gen_lock only to pin/publish a
        # chamber generation. No path holds one across hash/ECC or
        # a page verify.
        self._writer_lock = RLock()
        self._reader_lock = RLock()
        self._db_lock = RLock()
        self._gen_lock = Lock()
        self._meta_lock = Lock()
        self._lock = self._reader_lock   # legacy alias, adapter only
        self._flush_queue: queue.Queue = queue.Queue()
        self._flush_thread: threading.Thread | None = None
        self._flush_cond = Condition()
        self._flush_pending = 0
        self._closed = False
        self.cache.on_admit = self._chamber_admitted
        self.cache.on_evict = self._chamber_evicted
        # Sideband callbacks append from the bus dispatcher thread
        # while readings happen on caller threads and flush runs on
        # the maintenance thread: one connection, brief SQL under
        # _db_lock, usable across threads.
        self._conn = sqlite3.connect(path, check_same_thread=False)
        # page_size must be set before the database is created to take
        # effect; on an existing file SQLite keeps its size and
        # settings() reports the truth either way.
        self._conn.execute(f"PRAGMA page_size={int(sqlite_page_size)}")
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute(f"PRAGMA cache_size=-{int(cache_kib)}")
        # Telemetry durability, deliberately not canonical FULL.
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.executescript("""
            CREATE TABLE IF NOT EXISTS pages (
                page_id INTEGER PRIMARY KEY,
                first_seq INTEGER, last_seq INTEGER,
                record_count INTEGER NOT NULL DEFAULT 0,
                state TEXT NOT NULL DEFAULT 'open',
                page_hash TEXT, ecc BLOB, payload_len INTEGER);
            CREATE TABLE IF NOT EXISTS observations (
                seq INTEGER PRIMARY KEY,
                page_id INTEGER NOT NULL,
                topic TEXT NOT NULL,
                fields_json TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS observations_page
                ON observations(page_id, seq);
        """)
        self._conn.commit()
        row = self._conn.execute(
            "SELECT COALESCE(MAX(seq), 0) FROM observations").fetchone()
        self._next_seq = row[0] + 1
        open_row = self._conn.execute(
            "SELECT page_id FROM pages WHERE state='open' "
            "ORDER BY page_id DESC LIMIT 1").fetchone()
        self.counters = Counter()
        self._failed_pages: dict[int, str] = {}
        self._held_counts: Counter = Counter()
        self._last_purge: dict | None = None
        if open_row:
            self._open_page = open_row[0]
            self._open_records = self._load_records_unverified(self._open_page)
        else:
            self._open_page = self._new_page()
            self._open_records = []
        self._open_chamber = self._claim_write_chamber(
            self._open_page, "open")
        # Crash mid-flush reconciliation: a page left 'flushing'
        # with its full sealed record count present is re-queued
        # for flush (hash/ECC recomputed over the exact rows);
        # a short page is torn -- it reads UNKNOWN, never sealed
        # over a gap.
        for pid, count in self._conn.execute(
                "SELECT page_id, record_count FROM pages "
                "WHERE state='flushing' ORDER BY page_id").fetchall():
            records = self._load_records_unverified(pid)
            if count and len(records) == count:
                chamber = self._claim_write_chamber(pid, "flushing")
                if chamber is None:
                    self._failed_pages[pid] = (
                        "flushing page could not reclaim a chamber")
                    self.counters["flush_failures"] += 1
                else:
                    chamber.records = tuple(records)
                    self._enqueue_flush(chamber)
                    self.counters["flush_reconciled"] += 1
            else:
                self._failed_pages[pid] = (
                    f"crash mid-flush: {len(records)}/{count} records "
                    "present; window UNKNOWN")
                self.counters["flush_failures"] += 1
        self.counters["appended"] = self._conn.execute(
            "SELECT COUNT(*) FROM observations").fetchone()[0]
        self.counters["pages_sealed"] = self._conn.execute(
            "SELECT COUNT(*) FROM pages WHERE state='sealed'"
        ).fetchone()[0]
        # Grammar-seeded topic predictor. The store keys page
        # prediction by page_id; the grammar keys by topic. Mapping,
        # stated: a demanded page's topic is its last record's
        # topic; the predicted next topic maps to the earliest
        # sealed page after the demanded page containing that topic,
        # prefetched into probation. Learned topic transitions come
        # from demand reads only, so filling the store does not
        # contaminate cold-start measurement.
        self.seed_grammar = seed_grammar
        self._topic_priors = {
            src: {dst: w * GRAMMAR_PRIOR_WEIGHT
                  for dst, w in nxt.items()}
            for src, nxt in GRAMMAR_TRANSITIONS.items()
        } if seed_grammar else {}
        self._topic_learned: dict[str, Counter] = {}
        self._last_demand_topic: str | None = None
        self._last_append_topic: str | None = None
        self._off_grammar_examples: list[str] = []
        self._page_topics: dict[int, set] = {}
        self._page_last_topic: dict[int, str] = {}
        for pid, topic in self._conn.execute(
                "SELECT page_id, topic FROM observations ORDER BY seq"):
            self._page_topics.setdefault(pid, set()).add(topic)
            self._page_last_topic[pid] = topic
            self._last_append_topic = topic

    # -- cylinder chambers ----------------------------------------------

    def _count(self, name, n=1):
        with self._meta_lock:
            self.counters[name] += n

    def _claim_write_chamber(self, page_id, state):
        """Next write chamber in rotation, or None if all flushing."""
        with self._gen_lock:
            writes = [c for c in self._chambers if c.role == "write"]
            # Rotate: start after the chamber most recently claimed.
            start = getattr(self, "_write_cursor", 0)
            for k in range(len(writes)):
                chamber = writes[(start + k) % len(writes)]
                if chamber.state in ("empty", "evictable") and \
                        self._slot_refs[chamber.index] == 0:
                    chamber.state = state
                    chamber.page_id = page_id
                    chamber.records = None
                    self._write_cursor = (start + k + 1) % len(writes)
                    self._generation += 1
                    return chamber
            return None

    def _chamber_admitted(self, page_id, prefetched):
        with self._gen_lock:
            for chamber in self._chambers:
                if chamber.role == "read" and \
                        chamber.page_id == page_id:
                    chamber.state = "prefetched" if prefetched \
                        else "ready"
                    return
            for chamber in self._chambers:
                if chamber.role != "read":
                    continue
                # Reclaim a slot whose page left residency without
                # the callback (direct cache manipulation in tests).
                if chamber.state == "empty" or (
                        chamber.page_id not in self.cache._resident
                        and self._slot_refs[chamber.index] == 0):
                    chamber.page_id = page_id
                    chamber.state = "prefetched" if prefetched \
                        else "ready"
                    chamber.records = None
                    self._generation += 1
                    return

    def _chamber_evicted(self, page_id):
        with self._gen_lock:
            for chamber in self._chambers:
                if chamber.role == "read" and \
                        chamber.page_id == page_id:
                    if self._slot_refs[chamber.index] == 0:
                        chamber.state = "empty"
                        chamber.page_id = None
                    else:
                        chamber.state = "evictable"
                    self._generation += 1
                    return

    def chamber_states(self) -> list[dict]:
        with self._gen_lock:
            return [{"index": c.index, "role": c.role,
                     "state": c.state, "page_id": c.page_id,
                     "reader_refs": self._slot_refs[c.index]}
                    for c in self._chambers]

    @contextmanager
    def chamber_snapshot(self):
        """Pin the current chamber generation for a reader.

        The pin is one brief lock; record access after it is on
        immutable snapshots. Held chambers are unevictable until
        the epoch passes (context exit), so a seal/eviction
        mid-reading can neither double-count nor drop a page.
        """
        with self._gen_lock:
            generation = self._generation
            pinned = [c for c in self._chambers
                      if c.page_id is not None]
            for chamber in pinned:
                self._slot_refs[chamber.index] += 1
            held = {c.page_id for c in pinned}
        with self._reader_lock:
            for pid in held:
                self._held_counts[pid] += 1
            self.cache.held_pages = {pid for pid, n
                                     in self._held_counts.items()
                                     if n > 0}
        try:
            yield {"generation": generation,
                   "chambers": [{"index": c.index, "role": c.role,
                                 "state": c.state,
                                 "page_id": c.page_id,
                                 "records": c.records}
                                for c in pinned]}
        finally:
            with self._gen_lock:
                for chamber in pinned:
                    self._slot_refs[chamber.index] -= 1
                    if self._slot_refs[chamber.index] == 0 and \
                            chamber.state == "evictable":
                        chamber.state = "empty"
                        chamber.page_id = None
                        chamber.records = None
            with self._reader_lock:
                for pid in held:
                    self._held_counts[pid] -= 1
                self.cache.held_pages = {pid for pid, n
                                         in self._held_counts.items()
                                         if n > 0}

    @contextmanager
    def _pin_page(self, page_id):
        """Pin one page's chamber for a demand read (reader epoch)."""
        with self._gen_lock:
            pinned = [c for c in self._chambers
                      if c.page_id == page_id]
            for chamber in pinned:
                self._slot_refs[chamber.index] += 1
        with self._reader_lock:
            self._held_counts[page_id] += 1
            self.cache.held_pages.add(page_id)
        try:
            yield
        finally:
            with self._gen_lock:
                for chamber in pinned:
                    self._slot_refs[chamber.index] -= 1
                    if self._slot_refs[chamber.index] == 0 and \
                            chamber.state == "evictable":
                        chamber.state = "empty"
                        chamber.page_id = None
                        chamber.records = None
            with self._reader_lock:
                self._held_counts[page_id] -= 1
                if self._held_counts[page_id] <= 0:
                    self.cache.held_pages.discard(page_id)

    # -- settings / manifest -------------------------------------------

    def settings(self) -> dict:
        """Actual SQLite paging settings, read back, not assumed."""
        with self._db_lock:
            def pragma(name):
                return self._conn.execute(
                    f"PRAGMA {name}").fetchone()[0]
            return {
                "page_size": pragma("page_size"),
                "journal_mode": pragma("journal_mode"),
                "cache_size": pragma("cache_size"),
                "synchronous": pragma("synchronous"),  # 1=NORMAL
                "page_count": pragma("page_count"),
                "freelist_count": pragma("freelist_count"),
            }

    def manifest(self) -> list[dict]:
        with self._db_lock:
            rows = self._conn.execute(
                "SELECT page_id, first_seq, last_seq, record_count, "
                "state, page_hash FROM pages ORDER BY page_id"
            ).fetchall()
        return [{"page_id": r[0], "first_seq": r[1], "last_seq": r[2],
                 "record_count": r[3], "state": r[4], "page_hash": r[5]}
                for r in rows]

    # -- append / seal / flush -------------------------------------------

    def _new_page_locked(self) -> int:
        cur = self._conn.execute("INSERT INTO pages DEFAULT VALUES")
        return cur.lastrowid

    def _new_page(self) -> int:
        with self._db_lock:
            page_id = self._new_page_locked()
            self._conn.commit()
            return page_id

    def append(self, topic: str, fields: dict) -> int:
        """Append to the chamber under the hammer; seal indexes.

        The append that fills a page does no hash/ECC/flush work:
        sealing publishes the chamber FLUSHING, enqueues its dwell
        flush, and indexes the writer to the next write chamber.
        If no write chamber has come around flushed, the append
        refuses with CylinderBackpressureError, counted -- seq is
        not consumed, nothing is silently dropped.
        """
        with self._writer_lock:
            if self._closed:
                raise RuntimeError("store is closed")
            if self._open_page is None:
                self._reopen_after_backpressure()
            if self._open_page is None:
                # Bounded dwell wait: rotation may wait a stated
                # bound for a chamber to finish flushing before
                # refusing. Never overwrite, never wait unbounded.
                self._count("backpressure_waits")
                deadline = time.monotonic() + 0.1
                while self._open_page is None and \
                        time.monotonic() < deadline:
                    with self._flush_cond:
                        self._flush_cond.wait(timeout=0.005)
                    self._reopen_after_backpressure()
            if self._open_page is None:
                self._count("backpressure_refusals")
                raise CylinderBackpressureError(
                    "all write chambers still flushing; append "
                    "refused, observation not stored")
            seq = self._next_seq
            record = {"seq": seq, "topic": topic, "fields": fields}
            sealing = len(self._open_records) + 1 >= \
                self.records_per_page
            # Claim the next write chamber before the transaction
            # so seal+index is ONE commit: observation insert,
            # flushing manifest row, next open page row.
            nxt_chamber = self._claim_write_chamber(None, "open") \
                if sealing else None
            next_page_id = None
            with self._db_lock:
                self._conn.execute(
                    "INSERT INTO observations VALUES (?, ?, ?, ?)",
                    (seq, self._open_page, topic,
                     json.dumps(fields, sort_keys=True,
                                separators=(",", ":"))))
                if sealing:
                    records = self._open_records + [record]
                    self._conn.execute(
                        "UPDATE pages SET first_seq=?, last_seq=?, "
                        "record_count=?, state='flushing' "
                        "WHERE page_id=?",
                        (records[0]["seq"], records[-1]["seq"],
                         len(records), self._open_page))
                    if nxt_chamber is not None:
                        next_page_id = self._new_page_locked()
                self._conn.commit()
            self._next_seq += 1
            self._open_records.append(record)
            self._count("appended")
            with self._meta_lock:
                self._page_topics.setdefault(
                    self._open_page, set()).add(topic)
                self._page_last_topic[self._open_page] = topic
            self._note_append_topic(topic)
            if sealing:
                self._index_cylinder(nxt_chamber, next_page_id)
            return seq

    def _index_cylinder(self, nxt, next_page_id) -> None:
        """Seal = index: publish FLUSHING, writer to next chamber."""
        chamber = self._open_chamber
        records = tuple(self._open_records)
        with self._gen_lock:
            chamber.state = "flushing"
            chamber.records = records
            if nxt is not None:
                nxt.page_id = next_page_id
            self._generation += 1
        self._enqueue_flush(chamber)
        threading.Event().wait(0)   # scheduler hint for dwell
        self._open_records = []
        if nxt is None:
            # Full ring still flushing: stated backpressure from
            # the next append until a chamber completes its dwell.
            self._open_page = None
            self._open_chamber = None
            self._count("backpressure_events")
            return
        self._open_page = next_page_id
        self._open_chamber = nxt

    def _reopen_after_backpressure(self) -> None:
        nxt = self._claim_write_chamber(None, "open")
        if nxt is None:
            return
        with self._db_lock:
            page_id = self._new_page_locked()
            self._conn.commit()
        with self._gen_lock:
            nxt.page_id = page_id
            self._generation += 1
        self._open_page = page_id
        self._open_chamber = nxt
        self._open_records = []

    def _enqueue_flush(self, chamber) -> None:
        with self._flush_cond:
            self._flush_pending += 1
            if self._flush_thread is None:
                self._flush_thread = threading.Thread(
                    target=self._flush_loop, daemon=True,
                    name="paged-sensor-flush")
                self._flush_thread.start()
        self._flush_queue.put(chamber)

    def _flush_loop(self) -> None:
        while True:
            chamber = self._flush_queue.get()
            if chamber is None:
                return
            # Group flush: chambers that sealed during the dwell
            # share one manifest transaction + checkpoint, the
            # way the cylinder presents them -- together.
            batch = [chamber]
            while len(batch) < self.write_chambers:
                try:
                    nxt = self._flush_queue.get_nowait()
                except queue.Empty:
                    break
                if nxt is None:
                    self._flush_queue.put(None)
                    break
                batch.append(nxt)
            try:
                self._flush_batch(batch)
            finally:
                with self._flush_cond:
                    self._flush_pending -= len(batch)
                    self._flush_cond.notify_all()

    def _flush_batch(self, batch) -> None:
        ready = []
        for chamber in batch:
            try:
                records = list(chamber.records or ())
                payload = _page_payload(records)
                ready.append((chamber, records, payload,
                              hashlib.sha256(payload).hexdigest(),
                              ecc_encode(payload)))
            except Exception as exc:  # priced, never silent
                self._flush_failed(chamber, exc)
        if not ready:
            return
        try:
            with self._db_lock:
                for chamber, _records, payload, page_hash, ecc \
                        in ready:
                    self._conn.execute(
                        "UPDATE pages SET state='sealed', "
                        "page_hash=?, ecc=?, payload_len=? "
                        "WHERE page_id=?",
                        (page_hash, ecc, len(payload),
                         chamber.page_id))
                self._conn.commit()
                # Checkpoint is dwell hygiene, amortized: every
                # batch checkpointing taxed append p99 (~10 ms
                # quantized on Beta) through the shared connection.
                self._flush_batches = getattr(
                    self, "_flush_batches", 0) + 1
                if self._flush_batches % 32 == 0:
                    try:
                        self._conn.execute(
                            "PRAGMA wal_checkpoint(PASSIVE)"
                        ).fetchone()
                    except sqlite3.Error:
                        pass  # dwell hygiene, not a verdict
        except Exception as exc:
            for chamber, *_ in ready:
                self._flush_failed(chamber, exc)
            return
        for chamber, records, *_ in ready:
            self._count("pages_sealed")
            self._count("flushes_completed")
            with self._meta_lock:
                self._failed_pages.pop(chamber.page_id, None)
            # Sealed page may stay resident in a read chamber, in
            # probation: just written, not yet proven hot. The
            # write chamber empties only now, after flush.
            with self._reader_lock:
                self.cache.admit(
                    chamber.page_id, records,
                    verify_status="SEALED_HASH_ECC",
                    ecc_checked=False, ecc_status="sealed_in_dwell")
            with self._gen_lock:
                if self._slot_refs[chamber.index] == 0:
                    chamber.state = "empty"
                    chamber.page_id = None
                    chamber.records = None
                else:
                    chamber.state = "evictable"
                self._generation += 1
        self._apply_retention()

    def _flush_failed(self, chamber, exc) -> None:
        with self._gen_lock:
            chamber.state = "failed"
            self._generation += 1
        with self._meta_lock:
            self._failed_pages[chamber.page_id] = (
                f"flush failed: {type(exc).__name__}: {exc}")
        self._count("flush_failures")

    def wait_flushed(self, timeout=None) -> bool:
        """Wait until no chamber is flushing. Test/reading sync."""
        with self._flush_cond:
            return self._flush_cond.wait_for(
                lambda: self._flush_pending == 0, timeout)

    def retry_failed_flushes(self) -> int:
        """Re-queue failed chambers; UNKNOWN until one succeeds."""
        retried = 0
        with self._gen_lock:
            failed = [c for c in self._chambers
                      if c.state == "failed" and c.records]
            for chamber in failed:
                chamber.state = "flushing"
                self._generation += 1
        for chamber in failed:
            self._enqueue_flush(chamber)
            retried += 1
        return retried

    def _apply_retention(self) -> None:
        """Bound sealed pages; oldest telemetry pages are removable.

        Retention deletes sensor history only, and only pages no
        reader generation holds. A retained-out page later reads
        UNKNOWN -- absence is never read as evidence.
        """
        if self.max_sealed_pages is None:
            return
        with self._reader_lock:
            held = set(self.cache.held_pages)
        with self._db_lock:
            sealed = [r[0] for r in self._conn.execute(
                "SELECT page_id FROM pages WHERE state='sealed' "
                "ORDER BY page_id")]
            excess = [pid for pid in
                      sealed[:max(0, len(sealed)
                                  - self.max_sealed_pages)]
                      if pid not in held]
            for page_id in excess:
                self._conn.execute(
                    "DELETE FROM observations WHERE page_id=?",
                    (page_id,))
                self._conn.execute(
                    "DELETE FROM pages WHERE page_id=?", (page_id,))
            if excess:
                self._conn.commit()
        for page_id in excess:
            with self._reader_lock:
                self.cache.drop(page_id)
            with self._meta_lock:
                self._page_topics.pop(page_id, None)
                self._page_last_topic.pop(page_id, None)
            self._count("pages_retained_out")


    # -- verb-grammar predictor -----------------------------------------

    def _note_off_grammar(self, example: str) -> None:
        with self._meta_lock:
            self.counters["off_grammar_transitions"] += 1
            if len(self._off_grammar_examples) < 8:
                self._off_grammar_examples.append(example)

    def _note_append_topic(self, topic: str) -> None:
        """Off-grammar visibility: counted, never silently absorbed.

        An unknown topic, or a known-topic transition the grammar
        does not contain, is an anomaly signal for the reading --
        not a verdict, and it never forces UNKNOWN by itself.
        """
        with self._meta_lock:
            prev = self._last_append_topic
            self._last_append_topic = topic
        if topic not in GRAMMAR_TOPICS:
            self._note_off_grammar(f"topic:{topic}")
        elif (prev is not None and prev in GRAMMAR_TOPICS
              and topic not in GRAMMAR_TRANSITIONS.get(prev, {})):
            self._note_off_grammar(f"{prev}->{topic}")

    def predict_next_topic(self, topic: str) -> str | None:
        """Most likely next topic: prior pseudo-counts + learned.

        Blending rule: score = grammar prior weight (seeded, fixed)
        + learned demand-transition count (1 per observed demand
        transition). Priors wash out naturally -- five contrary
        learned transitions outweigh a prior of 4. No decay term:
        demand counts are the evidence, priors are the cold start.
        Caller holds _reader_lock (or single-threaded setup).
        """
        scores: dict[str, float] = dict(self._topic_priors.get(topic, {}))
        for dst, count in self._topic_learned.get(topic, {}).items():
            scores[dst] = scores.get(dst, 0.0) + count
        if not scores:
            return None
        return max(sorted(scores), key=lambda d: scores[d])

    def _grammar_prefetch(self, demanded_page: int) -> None:
        """Caller holds _reader_lock."""
        with self._meta_lock:
            topic = self._page_last_topic.get(demanded_page)
            page_topics = {pid: set(t) for pid, t
                           in self._page_topics.items()}
            open_page = self._open_page
        if topic is None:
            return
        prev = self._last_demand_topic
        if prev is not None and prev != topic:
            self._topic_learned.setdefault(prev, Counter())[topic] += 1
        self._last_demand_topic = topic
        predicted = self.predict_next_topic(topic)
        if predicted is None:
            return
        candidates = [pid for pid, topics in page_topics.items()
                      if pid > demanded_page and predicted in topics
                      and pid != open_page]
        if not candidates:
            return
        target = min(candidates)
        if target not in self.cache:
            self._count("grammar_prefetches")
            self._prefetch(target)

    # -- read path: fault, verify, predict ------------------------------

    def _load_records_unverified(self, page_id: int) -> list[dict]:
        with self._db_lock:
            rows = self._conn.execute(
                "SELECT seq, topic, fields_json FROM observations "
                "WHERE page_id=? ORDER BY seq", (page_id,)).fetchall()
        return [{"seq": s, "topic": t, "fields": json.loads(f)}
                for s, t, f in rows]

    def _chamber_for(self, page_id: int):
        with self._gen_lock:
            for chamber in self._chambers:
                if chamber.page_id == page_id and \
                        chamber.state in ("flushing", "failed"):
                    return chamber
            return None

    def _fault_in(self, page_id: int) -> PageRead:
        """Load a sealed page from SQLite and verify hash + ECC.

        A page still in its flush dwell serves its immutable
        chamber snapshot, stated FLUSH_PENDING -- present data,
        not yet hash/ECC-sealed, never claimed verified. A failed
        flush reads UNKNOWN. SQL is brief under _db_lock; the
        verify walk holds no lock.
        """
        chamber = self._chamber_for(page_id)
        if chamber is not None and chamber.state == "flushing" \
                and chamber.records is not None:
            return PageRead(
                "OK", page_id, records=list(chamber.records),
                source="flushing_chamber",
                verify_status="FLUSH_PENDING",
                detail="sealed chamber in flush dwell; hash/ECC "
                       "not yet landed, not claimed verified")
        with self._meta_lock:
            failed = self._failed_pages.get(page_id)
        if failed:
            return PageRead("UNKNOWN", page_id,
                            verify_status="UNKNOWN", detail=failed)
        with self._db_lock:
            row = self._conn.execute(
                "SELECT state, page_hash, ecc, payload_len FROM pages "
                "WHERE page_id=?", (page_id,)).fetchone()
            raw_rows = []
            if row is not None and row[0] == "sealed":
                raw_rows = self._conn.execute(
                    "SELECT seq, topic, fields_json FROM observations "
                    "WHERE page_id=? ORDER BY seq",
                    (page_id,)).fetchall()
        if row is None:
            return PageRead("UNKNOWN", page_id,
                            detail="page missing (never existed or "
                                   "retained out); absence is not evidence")
        state, page_hash, ecc, payload_len = row
        if state != "sealed":
            return PageRead(
                "UNKNOWN", page_id,
                detail=f"page state {state}; no sealed hash to verify")
        try:
            records = [{"seq": s, "topic": t, "fields": json.loads(f)}
                       for s, t, f in raw_rows]
            payload = _page_payload(records)
        except (ValueError, TypeError):
            payload = b""
            records = []
        if len(payload) != payload_len:
            payload = self._raw_payload(raw_rows, payload_len)
        verdict = verify_page_payload(payload, bytes(ecc), page_hash)
        if verdict.ecc_checked:
            self._count("ecc_checks")
        else:
            self._count("ecc_skipped_hash_exact")
        if verdict.status == "UNKNOWN":
            self._count("page_verify_unknown")
            return PageRead("UNKNOWN", page_id, verify_status="UNKNOWN",
                            detail=verdict.detail,
                            ecc_checked=verdict.ecc_checked,
                            ecc_status=verdict.ecc_status)
        records = [json.loads(line) for line in
                   verdict.payload.decode().split("\n") if line]
        return PageRead("OK", page_id, records=records, source="fault",
                        verify_status=verdict.status,
                        corrected_bits=(verdict.ecc.corrected_bits
                                        if verdict.ecc else []),
                        detail=verdict.detail,
                        ecc_checked=verdict.ecc_checked,
                        ecc_status=verdict.ecc_status)

    @staticmethod
    def _raw_payload(raw_rows, payload_len: int) -> bytes:
        """Best-effort raw sealed bytes when a row no longer parses.

        Only used so the ECC syndrome can locate single-bit damage;
        the hash still disposes, so a wrong reconstruction reads
        UNKNOWN, never a silent repair.
        """
        lines = []
        for seq, topic, fields_json in raw_rows:
            lines.append(
                '{"fields":' + fields_json +
                ',"seq":' + str(seq) +
                ',"topic":' + json.dumps(topic) + '}')
        return "\n".join(lines).encode()[:payload_len].ljust(
            payload_len, b"\x00")

    def read_page(self, page_id: int, *, scan: bool = False,
                  predict: bool = True) -> PageRead:
        """Demand-read a page: resident hit, or fault + verify.

        Readers pin the chamber generation, then work on immutable
        snapshots; appends are never blocked by a reading except
        for brief SQL/generation locks. After a demand read the
        predictor pre-rotates the likely next page into a read
        chamber. Prefetch is data movement only.
        """
        with self._writer_lock:
            open_page, open_records = self._open_page, \
                list(self._open_records)
        if page_id == open_page:
            return PageRead("OK", page_id, records=open_records,
                            source="open_page",
                            detail="chamber under the hammer, "
                                   "not yet sealed")
        with self._pin_page(page_id):
            with self._reader_lock:
                self.cache.counters["demand_reads"] += 1
                if not scan and \
                        self.cache.counters["demand_reads"] > 1:
                    self.cache.counters["prefetchable_demands"] += 1
                entry = self.cache.get(page_id)
                resident_hit = entry is not None
                if resident_hit:
                    was_prefetched = entry["prefetched_unused"]
                    self.cache.counters["hits"] += 1
                    if was_prefetched:
                        self.cache.counters["prefetch_useful"] += 1
                    result = PageRead(
                        "OK", page_id,
                        records=list(entry["records"]),
                        source="prefetch_hit" if was_prefetched
                        else "resident",
                        verify_status=entry.get("verify_status", ""),
                        ecc_checked=entry.get("ecc_checked", False),
                        ecc_status=entry.get("ecc_status", ""))
                else:
                    self.cache.counters["misses"] += 1
                    self.cache.counters["faults"] += 1
                    result = None
            if result is None:
                result = self._fault_in(page_id)
                if result.status != "OK":
                    return result
                if result.source != "flushing_chamber":
                    with self._reader_lock:
                        self.cache.admit(
                            page_id, result.records, scan=scan,
                            verify_status=result.verify_status,
                            ecc_checked=result.ecc_checked,
                            ecc_status=result.ecc_status)
            if not scan:
                with self._reader_lock:
                    predicted = self.cache.note_demand(
                        page_id, resident_hit=resident_hit)
                    if predict:
                        if predicted is not None:
                            self._prefetch(predicted)
                        self._grammar_prefetch(page_id)
            return result

    def _prefetch(self, page_id: int) -> None:
        """Caller holds _reader_lock; fault verify drops it briefly
        only via _fault_in's own brief locks (RLock re-entry)."""
        if page_id in self.cache:
            return
        with self._writer_lock:
            open_page = self._open_page
        if page_id == open_page:
            self.cache.counters["mispredictions"] += 1
            return
        with self._db_lock:
            exists = self._conn.execute(
                "SELECT 1 FROM pages WHERE page_id=? AND "
                "state IN ('sealed', 'flushing')",
                (page_id,)).fetchone()
        if not exists:
            self.cache.counters["mispredictions"] += 1
            return
        self.cache.counters["prefetches_issued"] += 1
        result = self._fault_in(page_id)
        if result.status != "OK" or \
                result.source == "flushing_chamber":
            # Already rotating in a write chamber; prefetching it
            # into a read chamber too would double-count residency.
            self.cache.counters["mispredictions"] += 1
            return
        if not self.cache.admit(
                page_id, result.records, prefetched=True,
                verify_status=result.verify_status,
                ecc_checked=result.ecc_checked,
                ecc_status=result.ecc_status):
            self.cache.counters["mispredictions"] += 1

    def scan_pages(self, page_ids=None) -> list[PageRead]:
        """Sequential scan; admission stays scan-resistant.

        Includes flushing chambers (snapshot, FLUSH_PENDING) so a
        reading window never silently drops the newest sealed page
        just because its paperwork is still in the dwell.
        """
        if page_ids is None:
            page_ids = [p["page_id"] for p in self.manifest()
                        if p["state"] in ("sealed", "flushing")]
        return [self.read_page(pid, scan=True, predict=False)
                for pid in page_ids]

    def reading_window(self):
        """One consistent window: page ids + open snapshot, atomic.

        Replaces holding a store lock across a whole reading: the
        window is captured in one brief writer-lock hold, then
        pages are read from immutable snapshots while appends run.
        """
        with self._writer_lock:
            open_page = self._open_page
            open_records = tuple(self._open_records)
            with self._db_lock:
                page_ids = [r[0] for r in self._conn.execute(
                    "SELECT page_id FROM pages WHERE state IN "
                    "('sealed', 'flushing') ORDER BY page_id")]
            return page_ids, open_page, open_records

    # -- moon clip -------------------------------------------------------
    # Mike's joke that turned out to be the mechanism: pages held
    # together as one clip for atomic load (prefetch/recovery) and
    # eject (retention/eviction). A clip is a manifest bundle --
    # member page ids plus a clip hash over member page hashes --
    # so a group load/eject either matches the manifest exactly
    # or refuses as UNKNOWN; a member changed under the clip can
    # never be silently loaded or ejected as part of it.

    def moon_clip(self, page_ids=None) -> dict:
        """Bundle pages as one clip. Default: resident sealed set."""
        if page_ids is None:
            with self._reader_lock:
                page_ids = sorted(self.cache.resident_pages())
        manifest = {p["page_id"]: p for p in self.manifest()}
        members, unknown = [], []
        for pid in sorted(page_ids):
            page = manifest.get(pid)
            if page is None or page["state"] != "sealed" or \
                    not page["page_hash"]:
                unknown.append(pid)
            else:
                members.append((pid, page["page_hash"]))
        clip_hash = None
        if members and not unknown:
            clip_hash = hashlib.sha256("\n".join(
                f"{pid}:{h}" for pid, h in members).encode()
            ).hexdigest()
        return {"page_ids": sorted(page_ids),
                "clip_hash": clip_hash,
                "unknown_members": unknown,
                "status": "OK" if clip_hash else "UNKNOWN"}

    def _clip_matches(self, clip) -> bool:
        current = self.moon_clip(clip.get("page_ids", []))
        return bool(clip.get("clip_hash")) and \
            current["clip_hash"] == clip["clip_hash"]

    def load_clip(self, clip) -> dict:
        """Atomically verify the clip, then fault members resident."""
        if not self._clip_matches(clip):
            return {"status": "UNKNOWN", "loaded": [],
                    "detail": "clip hash does not match manifest; "
                              "refusing group load"}
        loaded = []
        for pid in clip["page_ids"]:
            page = self.read_page(pid, predict=False)
            if page.status != "OK":
                return {"status": "UNKNOWN", "loaded": loaded,
                        "detail": f"page {pid} UNKNOWN on clip load"}
            loaded.append(pid)
        self._count("clip_loads")
        return {"status": "OK", "loaded": loaded}

    def eject_clip(self, clip) -> dict:
        """Eject the whole clip (retention) in one transaction.

        Refuses UNKNOWN if the clip hash no longer matches the
        manifest or a reader generation holds a member -- eject
        is all-or-nothing, never a partial clip.
        """
        if not self._clip_matches(clip):
            return {"status": "UNKNOWN", "ejected": [],
                    "detail": "clip hash does not match manifest; "
                              "refusing group eject"}
        with self._reader_lock:
            held = [pid for pid in clip["page_ids"]
                    if pid in self.cache.held_pages]
        if held:
            return {"status": "UNKNOWN", "ejected": [],
                    "detail": f"reader holds clip member(s) {held}"}
        with self._db_lock:
            for pid in clip["page_ids"]:
                self._conn.execute(
                    "DELETE FROM observations WHERE page_id=?", (pid,))
                self._conn.execute(
                    "DELETE FROM pages WHERE page_id=?", (pid,))
            self._conn.commit()
        for pid in clip["page_ids"]:
            with self._reader_lock:
                self.cache.drop(pid)
            with self._meta_lock:
                self._page_topics.pop(pid, None)
                self._page_last_topic.pop(pid, None)
            self._count("pages_retained_out")
        self._count("clip_ejects")
        return {"status": "OK", "ejected": list(clip["page_ids"])}

    def purge_clip(self, clip=None) -> dict:
        """Moon clip purge: eject the whole clip atomically.

        Mike's direction, mechanism literal: the clip manifest
        binds member pages under the clip hash, and purge ejects
        the clip as one unit -- never page-by-page partial.
        Default clip is every sealed page in the cylinder.
        Safety, stated: never purge the open/write chamber, a
        flushing chamber, or a reader-held chamber; those refuse
        the whole purge, counted and deferred in the reading.
        Purging an already-purged/missing clip reads UNKNOWN,
        not success. The purged range thereafter reads
        UNKNOWN/retained-out -- never as nothing happened.
        """
        if clip is None:
            sealed = [p["page_id"] for p in self.manifest()
                      if p["state"] == "sealed"]
            clip = self.moon_clip(sealed)
        page_ids = list(clip.get("page_ids", []))
        if not page_ids or not self._clip_matches(clip):
            self._count("purge_refusals")
            return {"status": "UNKNOWN", "purged": [],
                    "clip_hash": clip.get("clip_hash"),
                    "detail": "clip missing, already purged, or "
                              "hash does not bind members; "
                              "purge refused"}
        with self._writer_lock:
            open_page = self._open_page
        chambers = {c["page_id"]: c for c in self.chamber_states()
                    if c["page_id"] is not None}
        with self._reader_lock:
            held = [pid for pid in page_ids
                    if pid in self.cache.held_pages]
        blockers = []
        for pid in page_ids:
            chamber = chambers.get(pid)
            if pid == open_page or (chamber and
                                    chamber["state"] == "open"):
                blockers.append((pid, "open/write chamber"))
            elif chamber and chamber["state"] in ("flushing",
                                                  "failed"):
                blockers.append((pid, f"{chamber['state']} chamber"))
            elif pid in held:
                blockers.append((pid, "reader-held chamber"))
        if blockers:
            self._count("purge_refusals")
            self._count("purge_deferred")
            return {"status": "UNKNOWN", "purged": [],
                    "clip_hash": clip["clip_hash"],
                    "deferred": blockers,
                    "detail": "purge deferred whole-clip; "
                              "no member ejected"}
        result = self.eject_clip(clip)
        if result["status"] != "OK":
            self._count("purge_refusals")
            return {"status": "UNKNOWN", "purged": [],
                    "clip_hash": clip["clip_hash"],
                    "detail": result["detail"]}
        with self._meta_lock:
            self._last_purge = {
                "clip_hash": clip["clip_hash"],
                "page_ids": page_ids,
                "count": len(page_ids),
            }
        self._count("moon_clip_purges")
        return {"status": "OK", "purged": page_ids,
                "clip_hash": clip["clip_hash"]}

    # -- sensor reading ----------------------------------------------------

    def sensor_reading(self) -> dict:
        """Cache/paging/cylinder counters as a sensor reading.

        Recorded, never Verified. Empty store, failed flush, and
        backpressure read UNKNOWN in the dispatch discipline:
        absence or refusal of signal is not health.
        """
        with self._reader_lock:
            c = Counter(self.cache.counters)
            resident = self.cache.resident_pages()
            transitions = {k: Counter(v) for k, v
                           in self.cache._transitions.items()}
            topic_states = len(self._topic_learned)
            topic_entries = sum(len(v)
                                for v in self._topic_learned.values())
        with self._meta_lock:
            counters = Counter(self.counters)
            failed = dict(self._failed_pages)
            off_examples = list(self._off_grammar_examples)
        chambers = self.chamber_states()
        flushing = [ch["page_id"] for ch in chambers
                    if ch["state"] == "flushing"]
        hits, misses = c["hits"], c["misses"]
        issued, useful = c["prefetches_issued"], c["prefetch_useful"]
        prefetchable = c["prefetchable_demands"]
        unknown = []
        if counters["appended"] == 0:
            unknown.append("no observations in store; reading untrusted")
        if counters["page_verify_unknown"]:
            unknown.append(
                f"{counters['page_verify_unknown']} page(s) failed "
                "hash/ECC verification and read UNKNOWN")
        if failed:
            unknown.append(
                f"{len(failed)} page(s) failed flush and read "
                f"UNKNOWN: {sorted(failed)}")
        if counters["backpressure_refusals"]:
            unknown.append(
                f"{counters['backpressure_refusals']} append(s) "
                "refused by cylinder backpressure; window has holes")
        total_chambers = len(chambers)
        return {
            "appended": counters["appended"],
            "pages_sealed": counters["pages_sealed"],
            "pages_retained_out": counters["pages_retained_out"],
            "resident_pages": resident,
            "hits": hits, "misses": misses, "faults": c["faults"],
            "hit_rate": (hits / (hits + misses)) if hits + misses else None,
            "prefetches_issued": issued,
            "prefetch_useful": useful,
            "mispredictions": c["mispredictions"],
            "demand_reads": c["demand_reads"],
            "prefetchable_demands": prefetchable,
            "prefetch_precision": (useful / issued) if issued else None,
            "prefetch_recall": (useful / prefetchable)
                if prefetchable else None,
            "demand_coverage": (hits / (hits + misses))
                if hits + misses else None,
            "mispredict_waste": (c["mispredictions"]
                                 / (useful + c["mispredictions"]))
                if useful + c["mispredictions"] else None,
            "transition_states": len(transitions),
            "transition_entries": sum(len(v)
                                      for v in transitions.values()),
            "evictions": c["evictions"],
            "admission_bypassed": c["admission_bypassed"],
            "demotions": c["demotions"],
            # Cylinder bound, stated: read chambers keep the
            # measured resident capacity; write chambers match
            # them for flush dwell. Total resident records bound
            # is chambers x records_per_page -- the parity cost
            # is memory, stated, not recall.
            "resident_capacity_pages": self.cache.capacity,
            "protected_capacity_pages": self.cache.protected_capacity,
            "cylinder_chambers": total_chambers,
            "read_chambers": self.read_chambers,
            "write_chambers": self.write_chambers,
            "chamber_states": chambers,
            "chamber_generation": self._generation,
            "flushing_pages": flushing,
            "failed_flush_pages": sorted(failed),
            "flushes_completed": counters["flushes_completed"],
            "flush_failures": counters["flush_failures"],
            "flush_reconciled": counters["flush_reconciled"],
            "backpressure_events": counters["backpressure_events"],
            "backpressure_refusals":
                counters["backpressure_refusals"],
            "backpressure_waits": counters["backpressure_waits"],
            "moon_clip": self.moon_clip(resident),
            "clip_loads": counters["clip_loads"],
            "clip_ejects": counters["clip_ejects"],
            "moon_clip_purges": counters["moon_clip_purges"],
            "purge_refusals": counters["purge_refusals"],
            "purge_deferred": counters["purge_deferred"],
            "last_moon_clip_purge": self._last_purge,
            "max_resident_records": (total_chambers
                                     * self.records_per_page),
            "grammar_seeded": self.seed_grammar,
            "grammar_topics": len(GRAMMAR_TOPICS),
            "grammar_transition_entries": sum(
                len(v) for v in GRAMMAR_TRANSITIONS.values()),
            "topic_transition_states": topic_states,
            "topic_transition_entries": topic_entries,
            "grammar_prefetches": counters["grammar_prefetches"],
            "off_grammar_transitions":
                counters["off_grammar_transitions"],
            "off_grammar_examples": off_examples,
            "ecc_checks": counters["ecc_checks"],
            "ecc_skipped_hash_exact":
                counters["ecc_skipped_hash_exact"],
            "unknown": unknown,
        }

    def close(self) -> None:
        """Drain flush dwell, stop maintenance thread, close DB."""
        with self._writer_lock:
            if self._closed:
                return
            self._closed = True
        self.wait_flushed()
        if self._flush_thread is not None:
            self._flush_queue.put(None)
            self._flush_thread.join(timeout=5)
            self._flush_thread = None
        with self._db_lock:
            self._conn.close()
