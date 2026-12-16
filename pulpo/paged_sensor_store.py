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
import sqlite3
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from functools import wraps
from threading import RLock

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


def _locked(fn):
    """Serialize store access across publisher/reader threads."""
    @wraps(fn)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return fn(self, *args, **kwargs)
    return wrapper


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
        self._resident[page_id] = {
            "records": records,
            "protected": False,
            "prefetched_unused": prefetched,
            "verify_status": verify_status,
            "ecc_checked": ecc_checked,
            "ecc_status": ecc_status,
        }
        return True

    def _victim(self, *, scan_or_prefetch: bool) -> int | None:
        # LRU probation first, but never an unused prefetch: that
        # page was faulted in for the next demand, and evicting it
        # to admit a scan/prefetch page is exactly the sequential
        # recall leak measured on Beta.
        for page_id, entry in self._resident.items():
            if not entry["protected"] and not entry["prefetched_unused"]:
                return page_id
        if scan_or_prefetch:
            return None        # scans/prefetches never flush hot pages
        # Demand admission may take an unused prefetch (counted as a
        # misprediction by the caller), then LRU protected.
        for page_id, entry in self._resident.items():
            if not entry["protected"]:
                return page_id
        return next(iter(self._resident), None)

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
        self._resident.pop(page_id, None)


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
        self._lock = RLock()
        # Sideband callbacks append from the bus dispatcher thread
        # while readings happen on caller threads: one connection,
        # serialized by _lock, usable across threads.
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
        if open_row:
            self._open_page = open_row[0]
            self._open_records = self._load_records_unverified(self._open_page)
        else:
            self._open_page = self._new_page()
            self._open_records = []
        self.counters = Counter()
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

    # -- settings / manifest -------------------------------------------

    @_locked
    def settings(self) -> dict:
        """Actual SQLite paging settings, read back, not assumed."""
        def pragma(name):
            return self._conn.execute(f"PRAGMA {name}").fetchone()[0]
        return {
            "page_size": pragma("page_size"),
            "journal_mode": pragma("journal_mode"),
            "cache_size": pragma("cache_size"),
            "synchronous": pragma("synchronous"),   # 1=NORMAL telemetry
            "page_count": pragma("page_count"),
            "freelist_count": pragma("freelist_count"),
        }

    @_locked
    def manifest(self) -> list[dict]:
        rows = self._conn.execute(
            "SELECT page_id, first_seq, last_seq, record_count, state, "
            "page_hash FROM pages ORDER BY page_id").fetchall()
        return [{"page_id": r[0], "first_seq": r[1], "last_seq": r[2],
                 "record_count": r[3], "state": r[4], "page_hash": r[5]}
                for r in rows]

    # -- append / seal ---------------------------------------------------

    def _new_page(self) -> int:
        cur = self._conn.execute("INSERT INTO pages DEFAULT VALUES")
        self._conn.commit()
        return cur.lastrowid

    @_locked
    def append(self, topic: str, fields: dict) -> int:
        """Append one observation to the pinned open page; seal at capacity."""
        seq = self._next_seq
        self._next_seq += 1
        record = {"seq": seq, "topic": topic, "fields": fields}
        self._conn.execute(
            "INSERT INTO observations VALUES (?, ?, ?, ?)",
            (seq, self._open_page, topic,
             json.dumps(fields, sort_keys=True, separators=(",", ":"))))
        self._open_records.append(record)
        self.counters["appended"] += 1
        self._page_topics.setdefault(self._open_page, set()).add(topic)
        self._page_last_topic[self._open_page] = topic
        self._note_append_topic(topic)
        if len(self._open_records) >= self.records_per_page:
            self._seal_open_page()
        else:
            self._conn.commit()
        return seq

    def _seal_open_page(self) -> None:
        records = self._open_records
        payload = _page_payload(records)
        self._conn.execute(
            "UPDATE pages SET first_seq=?, last_seq=?, record_count=?, "
            "state='sealed', page_hash=?, ecc=?, payload_len=? "
            "WHERE page_id=?",
            (records[0]["seq"], records[-1]["seq"], len(records),
             hashlib.sha256(payload).hexdigest(), ecc_encode(payload),
             len(payload), self._open_page))
        self._conn.commit()
        self.counters["pages_sealed"] += 1
        # The sealed page may stay resident, in probation: it was just
        # written, not yet proven hot by a demand read.
        self.cache.admit(self._open_page, records)
        self._open_page = self._new_page()
        self._open_records = []
        self._apply_retention()

    def _apply_retention(self) -> None:
        """Bound sealed pages; oldest telemetry pages are removable.

        Retention deletes sensor history only. A retained-out page
        later reads UNKNOWN -- absence is never read as evidence.
        """
        if self.max_sealed_pages is None:
            return
        sealed = [r[0] for r in self._conn.execute(
            "SELECT page_id FROM pages WHERE state='sealed' "
            "ORDER BY page_id")]
        excess = sealed[:max(0, len(sealed) - self.max_sealed_pages)]
        for page_id in excess:
            self._conn.execute(
                "DELETE FROM observations WHERE page_id=?", (page_id,))
            self._conn.execute(
                "DELETE FROM pages WHERE page_id=?", (page_id,))
            self.cache.drop(page_id)
            self._page_topics.pop(page_id, None)
            self._page_last_topic.pop(page_id, None)
            self.counters["pages_retained_out"] += 1
        if excess:
            self._conn.commit()


    # -- verb-grammar predictor -----------------------------------------

    def _note_off_grammar(self, example: str) -> None:
        self.counters["off_grammar_transitions"] += 1
        if len(self._off_grammar_examples) < 8:
            self._off_grammar_examples.append(example)

    def _note_append_topic(self, topic: str) -> None:
        """Off-grammar visibility: counted, never silently absorbed.

        An unknown topic, or a known-topic transition the grammar
        does not contain, is an anomaly signal for the reading --
        not a verdict, and it never forces UNKNOWN by itself.
        """
        prev = self._last_append_topic
        if topic not in GRAMMAR_TOPICS:
            self._note_off_grammar(f"topic:{topic}")
        elif (prev is not None and prev in GRAMMAR_TOPICS
              and topic not in GRAMMAR_TRANSITIONS.get(prev, {})):
            self._note_off_grammar(f"{prev}->{topic}")
        self._last_append_topic = topic

    def predict_next_topic(self, topic: str) -> str | None:
        """Most likely next topic: prior pseudo-counts + learned.

        Blending rule: score = grammar prior weight (seeded, fixed)
        + learned demand-transition count (1 per observed demand
        transition). Priors wash out naturally -- five contrary
        learned transitions outweigh a prior of 4. No decay term:
        demand counts are the evidence, priors are the cold start.
        """
        scores: dict[str, float] = dict(self._topic_priors.get(topic, {}))
        for dst, count in self._topic_learned.get(topic, {}).items():
            scores[dst] = scores.get(dst, 0.0) + count
        if not scores:
            return None
        return max(sorted(scores), key=lambda d: scores[d])

    def _grammar_prefetch(self, demanded_page: int) -> None:
        topic = self._page_last_topic.get(demanded_page)
        if topic is None:
            return
        # Learn from the demand sequence (not appends).
        prev = self._last_demand_topic
        if prev is not None and prev != topic:
            self._topic_learned.setdefault(prev, Counter())[topic] += 1
        self._last_demand_topic = topic
        predicted = self.predict_next_topic(topic)
        if predicted is None:
            return
        # Earliest sealed page after the demanded page containing
        # the predicted topic: next occurrence on the road, not the
        # latest page in the store.
        candidates = [pid for pid, topics in self._page_topics.items()
                      if pid > demanded_page and predicted in topics
                      and pid != self._open_page]
        if not candidates:
            return
        target = min(candidates)
        if target not in self.cache:
            self.counters["grammar_prefetches"] += 1
            self._prefetch(target)

    # -- read path: fault, verify, predict ------------------------------

    def _load_records_unverified(self, page_id: int) -> list[dict]:
        rows = self._conn.execute(
            "SELECT seq, topic, fields_json FROM observations "
            "WHERE page_id=? ORDER BY seq", (page_id,)).fetchall()
        return [{"seq": s, "topic": t, "fields": json.loads(f)}
                for s, t, f in rows]

    def _fault_in(self, page_id: int) -> PageRead:
        """Load a sealed page from SQLite and verify hash + ECC exactly."""
        row = self._conn.execute(
            "SELECT state, page_hash, ecc, payload_len FROM pages "
            "WHERE page_id=?", (page_id,)).fetchone()
        if row is None:
            return PageRead("UNKNOWN", page_id,
                            detail="page missing (never existed or "
                                   "retained out); absence is not evidence")
        state, page_hash, ecc, payload_len = row
        if state != "sealed":
            return PageRead("UNKNOWN", page_id,
                            detail="page not sealed; no sealed hash to verify")
        raw_rows = self._conn.execute(
            "SELECT seq, topic, fields_json FROM observations "
            "WHERE page_id=? ORDER BY seq", (page_id,)).fetchall()
        # Rebuild the sealed payload bytes from stored rows. If a stored
        # byte was flipped, the payload differs from the sealed bytes
        # and Hamming + hash get their say below.
        try:
            records = [{"seq": s, "topic": t, "fields": json.loads(f)}
                       for s, t, f in raw_rows]
            payload = _page_payload(records)
        except (ValueError, TypeError):
            payload = b""
            records = []
        if len(payload) != payload_len:
            # Length moved: not single-bit damage. Reconstruct the raw
            # byte stream as stored so ECC can still locate a flipped
            # byte inside fields_json that broke JSON parsing.
            payload = self._raw_payload(raw_rows, payload_len)
        verdict = verify_page_payload(payload, bytes(ecc), page_hash)
        # Hash-first accounting, priced into the reading: clean
        # pages skip the syndrome walk and say so; ECC runs only
        # when the hash fails.
        if verdict.ecc_checked:
            self.counters["ecc_checks"] += 1
        else:
            self.counters["ecc_skipped_hash_exact"] += 1
        if verdict.status == "UNKNOWN":
            self.counters["page_verify_unknown"] += 1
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

    @_locked
    def read_page(self, page_id: int, *, scan: bool = False,
                  predict: bool = True) -> PageRead:
        """Demand-read a page: resident hit, or fault + verify.

        After a demand read the predictor faults the likely next page
        into probation. Prefetch is data movement only.
        """
        if page_id == self._open_page:
            return PageRead("OK", page_id,
                            records=list(self._open_records),
                            source="open_page",
                            detail="pinned append page, not yet sealed")
        # Recall accounting: every non-open demand read is a chance
        # the predictor could have covered, except the very first
        # (nothing preceded it to predict from) and scan reads
        # (predictor deliberately not running).
        self.cache.counters["demand_reads"] += 1
        if not scan and self.cache.counters["demand_reads"] > 1:
            self.cache.counters["prefetchable_demands"] += 1
        entry = self.cache.get(page_id)
        resident_hit = entry is not None
        if resident_hit:
            was_prefetched = entry["prefetched_unused"]
            self.cache.counters["hits"] += 1
            if was_prefetched:
                self.cache.counters["prefetch_useful"] += 1
            result = PageRead(
                "OK", page_id, records=entry["records"],
                source="prefetch_hit" if was_prefetched else "resident",
                verify_status=entry.get("verify_status", ""),
                ecc_checked=entry.get("ecc_checked", False),
                ecc_status=entry.get("ecc_status", ""))
        else:
            self.cache.counters["misses"] += 1
            self.cache.counters["faults"] += 1
            result = self._fault_in(page_id)
            if result.status != "OK":
                return result
            self.cache.admit(page_id, result.records, scan=scan,
                             verify_status=result.verify_status,
                             ecc_checked=result.ecc_checked,
                             ecc_status=result.ecc_status)
        if predict and not scan:
            predicted = self.cache.note_demand(
                page_id, resident_hit=resident_hit)
            if predicted is not None:
                self._prefetch(predicted)
            self._grammar_prefetch(page_id)
        elif not scan:
            self.cache.note_demand(page_id, resident_hit=resident_hit)
        return result

    def _prefetch(self, page_id: int) -> None:
        if page_id in self.cache:
            return
        if page_id == self._open_page:
            # Predicted a sealed page that does not exist yet.
            self.cache.counters["mispredictions"] += 1
            return
        exists = self._conn.execute(
            "SELECT 1 FROM pages WHERE page_id=? AND state='sealed'",
            (page_id,)).fetchone()
        if not exists:
            self.cache.counters["mispredictions"] += 1
            return
        self.cache.counters["prefetches_issued"] += 1
        result = self._fault_in(page_id)
        if result.status != "OK":
            self.cache.counters["mispredictions"] += 1
            return
        if not self.cache.admit(
                page_id, result.records, prefetched=True,
                verify_status=result.verify_status,
                ecc_checked=result.ecc_checked,
                ecc_status=result.ecc_status):
            # Admission bypassed (probation full of unused
            # prefetches / protected hot set): the read was wasted,
            # counted as such -- never silently dropped.
            self.cache.counters["mispredictions"] += 1

    @_locked
    def scan_pages(self, page_ids=None) -> list[PageRead]:
        """Sequential scan; admission stays scan-resistant throughout."""
        if page_ids is None:
            page_ids = [p["page_id"] for p in self.manifest()
                        if p["state"] == "sealed"]
        return [self.read_page(pid, scan=True, predict=False)
                for pid in page_ids]

    # -- sensor reading ----------------------------------------------------

    @_locked
    def sensor_reading(self) -> dict:
        """Cache/paging counters as an observation-only sensor reading.

        Recorded, never Verified. Empty store reads UNKNOWN, in the
        dispatch-sensor discipline: absence of signal is not health.
        """
        c = self.cache.counters
        hits, misses = c["hits"], c["misses"]
        issued = c["prefetches_issued"]
        useful = c["prefetch_useful"]
        prefetchable = c["prefetchable_demands"]
        transitions = self.cache._transitions
        unknown = []
        if self.counters["appended"] == 0:
            unknown.append("no observations in store; reading untrusted")
        if self.counters["page_verify_unknown"]:
            unknown.append(
                f"{self.counters['page_verify_unknown']} page(s) failed "
                "hash/ECC verification and read UNKNOWN")
        return {
            "appended": self.counters["appended"],
            "pages_sealed": self.counters["pages_sealed"],
            "pages_retained_out": self.counters["pages_retained_out"],
            "resident_pages": self.cache.resident_pages(),
            "hits": hits, "misses": misses, "faults": c["faults"],
            "hit_rate": (hits / (hits + misses)) if hits + misses else None,
            "prefetches_issued": issued,
            "prefetch_useful": useful,
            "mispredictions": c["mispredictions"],
            # Predictor quality, named plainly. Pulpo's scope is
            # limited -- a small enumerable verb/state space -- so
            # recall is the headline: of the demands that could
            # have been prefetched, how many were. Precision prices
            # the waste; coverage is resident hits over all demands.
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
            # Transition-table completeness vs the limited scope:
            # states seen and transitions learned, so a report can
            # state how near-complete the table is.
            "transition_states": len(transitions),
            "transition_entries": sum(len(v)
                                      for v in transitions.values()),
            "evictions": c["evictions"],
            "admission_bypassed": c["admission_bypassed"],
            "demotions": c["demotions"],
            # Resident bound, stated: capacity sealed pages (half
            # protectable) of records_per_page records each, plus
            # the pinned open page. Nothing resident beyond this.
            "resident_capacity_pages": self.cache.capacity,
            "protected_capacity_pages": self.cache.protected_capacity,
            "max_resident_records": (self.cache.capacity
                                     * self.records_per_page),
            # Hash-first ECC accounting: checks actually run vs
            # skipped because the page hash was exact.
            # Verb-grammar seeding + off-grammar visibility.
            "grammar_seeded": self.seed_grammar,
            "grammar_topics": len(GRAMMAR_TOPICS),
            "grammar_transition_entries": sum(
                len(v) for v in GRAMMAR_TRANSITIONS.values()),
            "topic_transition_states": len(self._topic_learned),
            "topic_transition_entries": sum(
                len(v) for v in self._topic_learned.values()),
            "grammar_prefetches": self.counters["grammar_prefetches"],
            "off_grammar_transitions":
                self.counters["off_grammar_transitions"],
            "off_grammar_examples": list(self._off_grammar_examples),
            "ecc_checks": self.counters["ecc_checks"],
            "ecc_skipped_hash_exact":
                self.counters["ecc_skipped_hash_exact"],
            "unknown": unknown,
        }

    @_locked
    def close(self) -> None:
        self._conn.close()
