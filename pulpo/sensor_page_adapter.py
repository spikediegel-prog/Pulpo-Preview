"""Dispatch-sensor observations in, sensor reading out, via the pages.

The observation shape is the real dispatch_observations() shape from
pulpo/audit_parallel.py, as consumed by pulpo/dispatch_sensors.py
(batches / workers / ready_batches / rows_remaining / utilization /
load, plus the sideband published/dropped/stale discipline). The
drop/stale calibrations are imported from dispatch_sensors so the two
sensor surfaces cannot drift apart.

Doctrine, unchanged: sensors price decisions, the gate makes them, the
chain proves them. A reading here is Recorded, never Verified, and
drop/stale/empty read UNKNOWN -- absence of signal is not health.
"""

from __future__ import annotations

from .dispatch_sensors import DROP_UNKNOWN_RATE

STALE_LIMIT_S = 30.0    # dispatch_sensors.read_dispatch default
TOPIC = "audit.dispatch"


def ingest_dispatch_observations(store, observations) -> int:
    """Append dispatch observations to the paged store. Returns count."""
    count = 0
    for obs in observations:
        store.append(TOPIC, {
            "batches": obs.get("batches", 0),
            "workers": obs.get("workers", 0),
            "ready_batches": obs.get("ready_batches", 0),
            "rows_remaining": obs.get("rows_remaining", -1),
            "utilization": obs.get("utilization"),
            "load": obs.get("load") or 0.0,
            "pool": bool(obs.get("pool")),
            "rows": obs.get("rows", 0),
        })
        count += 1
    return count


def dispatch_reading(store, *, published=None, dropped=0,
                     stale_s=0.0) -> dict:
    """Read the dispatch pages back (scan) and aggregate a reading.

    Any page that reads UNKNOWN makes the whole reading UNKNOWN: a
    partial window priced as if complete would be a smoothed-over gap.
    """
    unknown: list[str] = []
    samples = []
    for page in store.scan_pages():
        if page.status != "OK":
            unknown.append(f"page {page.page_id} UNKNOWN: {page.detail}")
            continue
        samples.extend(r["fields"] for r in page.records
                       if r["topic"] == TOPIC)
    # The pinned open page holds the newest, unsealed observations.
    open_page = store.read_page(store._open_page, predict=False)
    if open_page.records:
        samples.extend(r["fields"] for r in open_page.records
                       if r["topic"] == TOPIC)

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
