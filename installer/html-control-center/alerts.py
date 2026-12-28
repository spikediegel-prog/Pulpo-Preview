"""Control Center alerts: flood awareness + approver health.

Sensors that only report events cannot tell a candle from a house
fire. This module prices the *rate* and watches the watcher:

- flood: proposals arriving faster than the lane can honestly serve
- queue age: waiting proposals going stale (approver not answering)
- approver broken: nothing decided while the queue grows, or
  decisions so fast and one-sided they read as rubber-stamping

In production the approver is the customer's enterprise pool
(operator/admin groups from their IdP), never the vendor. Alerts
name the pool, not a person.

Alerts are observation only. They never grant, deny, or alter a
permit; policy decides what a raised alert does to price or lane.
Absence of data is UNKNOWN, never a quiet PASS.
"""
from __future__ import annotations

from datetime import datetime, timezone

# Thresholds are defaults for the demo/appliance surface; policy may
# tighten them. They price attention, they do not decide authority.
FLOOD_PER_MINUTE = 20
QUEUE_STALE_MINUTES = 30
APPROVER_SILENT_MINUTES = 60
RUBBER_STAMP_MIN_DECISIONS = 10
RUBBER_STAMP_MAX_MEDIAN_SECONDS = 5


def _parse(ts):
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def evaluate(proposals, *, now=None):
    """Return {'verdict', 'alerts': [...], 'boundary'}.

    proposals: list of dicts with recorded_at and status, optionally
    decided_at / decision. Unknown shapes are skipped, not guessed.
    """
    now = now or datetime.now(timezone.utc)
    if proposals is None:
        return {"verdict": "UNKNOWN", "alerts": [],
                "boundary": "no proposal data readable"}
    alerts = []
    waiting, decided = [], []
    for p in proposals:
        if not isinstance(p, dict):
            continue
        status = str(p.get("status", ""))
        if status.startswith("pending"):
            waiting.append(p)
        elif status in ("approved", "refused", "dropped"):
            decided.append(p)

    recent = [p for p in proposals if isinstance(p, dict)
              and (t := _parse(p.get("recorded_at")))
              and 0 <= (now - t).total_seconds() <= 60]
    if len(recent) >= FLOOD_PER_MINUTE:
        alerts.append({
            "kind": "flood", "severity": "attention",
            "plain": f"{len(recent)} proposals arrived in the last "
                     "minute. The rate itself may be the attack; "
                     "approvers drown before gates break."})

    stale = [p for p in waiting
             if (t := _parse(p.get("recorded_at")))
             and (now - t).total_seconds() > QUEUE_STALE_MINUTES * 60]
    if stale:
        alerts.append({
            "kind": "queue_stale", "severity": "attention",
            "plain": f"{len(stale)} proposal(s) waiting over "
                     f"{QUEUE_STALE_MINUTES} minutes. Stale acts "
                     "drop by rule; they are never rescued."})

    last_decision = max(
        (t for p in decided if (t := _parse(p.get("decided_at")))),
        default=None)
    if waiting and (last_decision is None or
                    (now - last_decision).total_seconds()
                    > APPROVER_SILENT_MINUTES * 60):
        alerts.append({
            "kind": "approver_silent", "severity": "attention",
            "plain": "Proposals are waiting and no approver decision "
                     f"is recorded in the last "
                     f"{APPROVER_SILENT_MINUTES} minutes. The "
                     "approver pool (your operator/admin groups) may be "
                     "broken, absent, or overloaded. Escalate to "
                     "the admin group."})

    latencies = []
    for p in decided:
        start, end = _parse(p.get("recorded_at")), _parse(p.get("decided_at"))
        if start and end and end >= start:
            latencies.append((end - start).total_seconds())
    if len(latencies) >= RUBBER_STAMP_MIN_DECISIONS:
        latencies.sort()
        median = latencies[len(latencies) // 2]
        approvals = sum(1 for p in decided
                        if p.get("status") == "approved")
        if (median <= RUBBER_STAMP_MAX_MEDIAN_SECONDS
                and approvals == len(decided)):
            alerts.append({
                "kind": "approver_rubber_stamp", "severity": "attention",
                "plain": f"Last {len(decided)} decisions were all "
                         f"approvals, median {median:.0f}s. That reads "
                         "as rubber-stamping, not review."})

    verdict = "ATTENTION" if alerts else "PASS"
    return {"verdict": verdict, "alerts": alerts,
            "waiting": len(waiting), "decided": len(decided),
            "boundary": "alerts observe only; they never grant, deny, "
                        "or alter a permit"}
