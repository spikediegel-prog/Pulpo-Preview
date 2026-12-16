# Pinned hot set (zero page / scratchpad) + revocation counter

Library only (`pulpo/pinned_hot_set.py`), unwired: nothing in
kernel/service/CLI/Control Center construction imports it.
Origin: classic-computing idea mine #3 (C64 zero page, TI-99
scratchpad), Mike's direction 2026-12-16. Workspace blocks (#243)
define what to pin; this pins exactly the values switch-in
revalidates against (policy, generation, packs, audit head).

## Eligibility rule (the design)

A value may pin only if its stale use can at worst cause a stated
refusal or a slow canonical re-check — **never a grant**. Directive
status and permit spent-state fail this rule and are banned by name;
admission refuses stated. Slot table is enumerated (16 slots, 6
named, rest reserved), 4 KiB canonical cap, over-cap refuses never
truncates. No dynamic admission, no LRU, no learned pinning, ever:
learned admission is how a cache becomes an unenumerated trust
surface.

## Pin ≠ authority

A pinned policy hash only speeds comparison: hit + generation
current ⇒ skip canonical re-read. Mismatch, UNKNOWN, or generation
doubt ⇒ canonical slow path decides. A pin proves "same as
canonical at generation G", never "authorized". Permit consume
remains canonical and atomic and consults no pin. Jobs receive a
read-only view with no pin/shootdown/bump verb reachable —
poisoning impossible by construction, test-pinned.

## Shootdown

One act, three parts, in the revocation's critical section:
**barrier-flush → bump generation → shoot all lanes**. Incomplete
shootdown (barrier or bump failure) reads UNKNOWN and refuses new
evaluations until `reconcile()` completes it. Lanes ack lazily by
generation on next read; a silent lane slow-paths, never blocks the
revoker. In-flight verbs fail closed: decision-point generation
re-check, no grandfathering under old policy — for revocation and
policy advance both (packs only narrow, so completing under the old
epoch is completing under wider).

## Counter and the gap

Preview has no canonical revocation-generation counter. This module
provides it as a library component over a caller-owned durable
store (reference: in-memory and SQLite/FULL implementations).
Monotonic only: rollback or unreadable store reads UNKNOWN, never
decreases, never re-issues an old generation. Until the counter is
wired into canonical state and ratified — Austin's call: counter
ownership, slot table as canonical surface, evidence cadence —
every reading states `generation_source` and `gap_flag`. The
library does not claim canonical state.

## Reading

Hits beside stale refusals and slow-path count (hit rate alone is a
vanity metric), shootdowns, incomplete-shootdown refusals, counter
source/gap, cold state. Observation only; reading never grants.
Pins do not persist across restart: persisted pin = stale authority
with a file handle. Cold start every boot, stated.

## Stop rule

Beta net-win measurement carries the group-commit honesty rule: if
shootdown costs eat the win under revocation churn, the reading
says do-not-wire. Numbers in the change record.
