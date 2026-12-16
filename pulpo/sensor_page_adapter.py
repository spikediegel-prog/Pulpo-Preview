"""Dispatch-sensor observations in, sensor reading out, via the pages.

The observation shape is the real dispatch_observations() shape from
pulpo/audit_parallel.py, as published on the sideband topic
"audit.dispatch" and consumed by pulpo/dispatch_sensors.py. The full
published field shape is preserved in the pages (rows / depth / pool /
utilization / load / collect_wait_s / digest_s / coord_s / batches /
ready_batches / rows_remaining / workers, plus the observation's
source and timestamp_ns). The drop/stale calibrations are imported
from dispatch_sensors so the two sensor surfaces cannot drift apart.

Live wiring is observation-only: DispatchPageSubscriber attaches to a
SidebandBus and appends each audit.dispatch observation into a
PagedSensorStore. It holds no kernel/permit/policy/state reference,
its callback never raises into the bus, and its per-observation work
is one bounded store append on the bus dispatcher thread -- never on
a producer's thread. If appends fall behind a flood, the bus queue
drops oldest observations and counts them, and the reading goes
UNKNOWN past the drop threshold: loss is priced, never hidden, and
never back-pressures the verify path.

Doctrine, unchanged: sensors price decisions, the gate makes them,
the chain proves them. A reading here is Recorded, never Verified,
and drop/stale/empty read UNKNOWN -- absence of signal is not health.
"""

from __future__ import annotations

import time
from threading import Lock

from .dispatch_sensors import DROP_UNKNOWN_RATE

STALE_LIMIT_S = 30.0    # dispatch_sensors.read_dispatch default
TOPIC = "audit.dispatch"

# The full audit.dispatch published shape (audit_parallel.py), in
# publish order. Stored verbatim, scalar only, so a reading can be
# re-derived from the pages without the live bus.
DISPATCH_FIELDS = (
    "rows", "depth", "pool", "utilization", "load",
    "collect_wait_s", "digest_s", "coord_s",
    "batches", "ready_batches", "rows_remaining", "workers",
)

_DEFAULTS = {"rows_remaining": -1, "pool": False}


def _stored_fields(obs, *, source=None, timestamp_ns=None) -> dict:
    fields = {}
    for name in DISPATCH_FIELDS:
        value = obs.get(name, _DEFAULTS.get(name, 0))
        if name == "pool":
            value = bool(value)
        elif name == "load":
            value = value or 0.0
        fields[name] = value
    fields["source"] = source if source is not None else obs.get("source")
    fields["timestamp_ns"] = (
        timestamp_ns if timestamp_ns is not None
        else obs.get("timestamp_ns"))
    return fields


def ingest_dispatch_observations(store, observations) -> int:
    """Append dispatch observations to the paged store. Returns count."""
    count = 0
    for obs in observations:
        store.append(TOPIC, _stored_fields(obs))
        count += 1
    return count


class DispatchPageSubscriber:
    """Sideband subscriber: audit.dispatch observations -> pages.

    Attach with attach_dispatch_subscriber(store, bus) or construct
    and call attach(bus). detach() stops ingestion immediately; the
    bus has no unsubscribe, so the registered callback becomes inert
    (counted as ignored) and is reclaimed when the bus closes.

    Error isolation: a failing store append is counted here and
    swallowed -- the callback never raises into the bus, so neither
    producers nor other subscribers nor any verdict path can be
    stalled or crashed by telemetry persistence failing.
    """

    def __init__(self, store):
        self._store = store
        self._bus = None
        self._lock = Lock()
        self._detached = False
        self.received = 0
        self.appended = 0
        self.errors = 0
        self.ignored_after_detach = 0
        self.last_error = None
        self.last_timestamp_ns = None

    def attach(self, bus):
        with self._lock:
            if self._bus is not None:
                raise ValueError("subscriber already attached")
            self._bus = bus
            self._detached = False
        bus.subscribe(TOPIC, self)
        return self

    def detach(self) -> None:
        """Stop ingestion. Idempotent; safe from any thread."""
        with self._lock:
            self._detached = True

    close = detach

    @property
    def detached(self) -> bool:
        with self._lock:
            return self._detached

    def __call__(self, observation) -> None:
        with self._lock:
            if self._detached:
                self.ignored_after_detach += 1
                return
            self.received += 1
        try:
            self._store.append(TOPIC, _stored_fields(
                observation.fields,
                source=observation.source,
                timestamp_ns=observation.timestamp_ns))
        except Exception as exc:  # telemetry must never break the bus
            with self._lock:
                self.errors += 1
                self.last_error = f"{type(exc).__name__}: {exc}"
            return
        with self._lock:
            self.appended += 1
            ts = observation.timestamp_ns
            if ts is not None and (self.last_timestamp_ns is None
                                   or ts > self.last_timestamp_ns):
                self.last_timestamp_ns = ts

    def counters(self) -> dict:
        with self._lock:
            return {
                "received": self.received,
                "appended": self.appended,
                "errors": self.errors,
                "ignored_after_detach": self.ignored_after_detach,
                "last_error": self.last_error,
                "last_timestamp_ns": self.last_timestamp_ns,
                "detached": self._detached,
            }

    def reading(self, *, now_ns=None) -> dict:
        """Reading over live-ingested pages, priced by bus counters.

        Published/dropped come from the bus itself (queue evictions
        plus rate-limit drops); staleness is measured from the last
        observation actually appended, so a silent bus reads UNKNOWN
        once it crosses the stale limit instead of looking healthy.
        Subscriber append errors also force UNKNOWN: a window with
        holes the bus never counted is not a complete window.
        """
        published = dropped = None
        if self._bus is not None:
            stats = self._bus.stats()
            published = stats["published"]
            dropped = stats["dropped"] + stats["rate_dropped"]
        stale_s = None
        with self._lock:
            last = self.last_timestamp_ns
            errors = self.errors
        if last is not None:
            now = time.time_ns() if now_ns is None else now_ns
            stale_s = max(0.0, (now - last) / 1e9)
        reading = dispatch_reading(
            self._store, published=published, dropped=dropped or 0,
            stale_s=stale_s, now_ns=now_ns)
        if errors:
            reading["unknown"].append(
                f"{errors} subscriber append error(s); "
                "window has uncounted holes")
            reading["status"] = "UNKNOWN"
        reading["subscriber"] = self.counters()
        return reading


def attach_dispatch_subscriber(store, bus) -> DispatchPageSubscriber:
    """Attach a paged store to a bus's audit.dispatch topic."""
    return DispatchPageSubscriber(store).attach(bus)


def dispatch_reading(store, *, published=None, dropped=0,
                     stale_s=None, now_ns=None, bus=None) -> dict:
    """Read the dispatch pages back (scan) and aggregate a reading.

    Any page that reads UNKNOWN makes the whole reading UNKNOWN: a
    partial window priced as if complete would be a smoothed-over gap.

    Counters: pass published/dropped directly, or pass bus= and they
    are read from the bus (dropped includes rate-limit drops).
    Staleness: pass stale_s directly, or it is derived from the
    newest stored timestamp_ns against now_ns (default: now). Stored
    observations without timestamps leave staleness unpriced (0.0),
    preserving the pre-live-wiring behavior for dict ingestion.
    """
    # One consistent window without holding a store lock across
    # the reading (cylinder model): page ids + open-chamber
    # snapshot are captured atomically, then pages read from
    # immutable chamber snapshots while appends keep rotating.
    # A seal mid-reading publishes a new generation; this window
    # finishes on the old one -- no double-count, no drop, and
    # appends never wait on a reading.
    return _dispatch_reading_locked(
        store, published=published, dropped=dropped,
        stale_s=stale_s, now_ns=now_ns, bus=bus)


def _dispatch_reading_locked(store, *, published, dropped,
                             stale_s, now_ns, bus) -> dict:
    if bus is not None and published is None:
        stats = bus.stats()
        published = stats["published"]
        dropped = stats["dropped"] + stats["rate_dropped"]
    unknown: list[str] = []
    samples = []
    if hasattr(store, "reading_window"):
        page_ids, _open_id, open_records = store.reading_window()
    else:   # foreign store shape: prior scan + open behavior
        page_ids, open_records = None, ()
    for page in store.scan_pages(page_ids):
        if page.status != "OK":
            unknown.append(f"page {page.page_id} UNKNOWN: {page.detail}")
            continue
        samples.extend(r["fields"] for r in page.records
                       if r["topic"] == TOPIC)
    # The chamber under the hammer holds the newest observations.
    samples.extend(r["fields"] for r in open_records
                   if r["topic"] == TOPIC)

    if stale_s is None:
        stamps = [s["timestamp_ns"] for s in samples
                  if isinstance(s.get("timestamp_ns"), int)]
        if stamps:
            now = time.time_ns() if now_ns is None else now_ns
            stale_s = max(0.0, (now - max(stamps)) / 1e9)
        else:
            stale_s = 0.0

    if not samples:
        unknown.append("no dispatch samples in window")
    if published is not None and published + dropped > 0:
        drop_rate = dropped / (published + dropped)
        if drop_rate > DROP_UNKNOWN_RATE:
            unknown.append(
                f"sideband drop rate {drop_rate:.1%} exceeds "
                f"{DROP_UNKNOWN_RATE:.0%}; reading untrusted")
    if stale_s > STALE_LIMIT_S:
        unknown.append(f"observation stale {stale_s:.0f}s; "
                       "absence of signal is not health")

    pooled = [s for s in samples if s.get("pool") and s.get("workers")]
    utils = [s["utilization"] for s in pooled
             if isinstance(s.get("utilization"), (int, float))]
    return {
        "status": "UNKNOWN" if unknown else "RECORDED",
        "samples": len(samples),
        "pooled_samples": len(pooled),
        "mean_utilization": (sum(utils) / len(utils)) if utils else None,
        "narrow_dispatches": sum(
            1 for s in pooled if s["batches"] < s["workers"]),
        "unknown": unknown,
        "store": store.sensor_reading(),
    }
