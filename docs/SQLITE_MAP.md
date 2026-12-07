# SQLite — subject map

**Checked:** 2026-12-06, on branch `docs/cleanup-index-2026-12-06`. **Finding:** the inventory listed 4 SQLite files; there are 6. All 6 are distinct records, not duplicates. None was superseded and none was moved. This page is the one entry point per subject; the files below remain the records.

## Summary

SQLite is Pulpo's canonical state backend (`SQLiteKernelState`): the audit chain, permits, approvals/nonces, directives, and the audit head all live in one database. These 6 files record, in Oct 17-18, 2026, three things: an integrity repair, a connection-cleanup repair, and a proposed recovery guard, plus a separate QoS/admission pilot.

**Current position.** The integrity repair and connection cleanup are local candidates with executed test evidence, not published or admitted deployments. The guarded recovery is **Proposed**, not implemented. Whole-file rollback and fork prevention remain unproved by design; restoring a complete older database is accepted, and that is a documented limitation, not protection.

## The files

| File | Date / status | What it covers |
|---|---|---|
| `SQLITE_AUDIT_INTEGRITY_REPAIR.md` | 2026-10-17, local candidate, not published or admitted | First repair: atomic migration under one `BEGIN IMMEDIATE`, subordinate `audit_head` metadata, tip checks on append. Focused 73 tests pass; broader run 587 tests, 3 failures, 18 errors, 5 skips (pre-existing Windows issues). |
| `SQLITE_ADVERSARIAL_RESULTS_20261017.md` | 2026-10-17, follow-up evidence | Follow-up to the repair above: trigger-substitution and type-coercion guards, 11-method adversarial matrix (9 resilience + 2 boundary confirmations). Focused 84 tests pass; full run 598 tests, 3 failures, 18 errors, 5 skips. |
| `SQLITE_CLEANUP_PROOF_2026-10-18.md` | 2026-10-18, local candidate, not published, admitted, deployed, or independently approved | Connection cleanup: evidence/proposal stores close owned connections after the transaction context exits. Tracker found 38 open connections after 118 executions on the base, zero after repair. Plus an authority-adapter follow-up. |
| `SQLITE_CONNECTION_CLEANUP.md` | Undated, Recorded/Verified in the runs it names | Connection cleanup as observed under Python 3.14 finalizer warnings: same two stores wrapped in `contextlib.closing`, 52 targeted tests pass, refreshed WSL run 543 core tests pass with zero resource warnings. |
| `GUARDED_SQLITE_RECOVERY.md` | Proposed | A recovery-opening guard: restore only against an independently trusted current checkpoint pin; stale snapshots stay stopped. No pin file, background writer, or new canonical mutation is introduced. |
| `SQL_QOS_PILOT.md` | Pilot, default-off | A separate feature, not a repair: bounded SQL admission (HTTP 429 at capacity) and evidence-connection reuse for `DomainCustodyService`. Pilot results 480/480 valid offers with both options vs 419/480 legacy, but current-main replication is requested and enterprise scale remains Unknown. |

## Overlaps and conflicts

- `SQLITE_AUDIT_INTEGRITY_REPAIR.md` and `SQLITE_ADVERSARIAL_RESULTS_20261017.md` are a repair and its follow-up. The repair file says so itself and points to the follow-up for the latest totals. The test counts are consistent: 587-test run, then 598-test run after 11 new methods, same 3 failures / 18 errors.
- `SQLITE_CLEANUP_PROOF_2026-10-18.md` and `SQLITE_CONNECTION_CLEANUP.md` are the closest to genuine overlap: same two stores, same fix shape (close owned connections after the transaction context). They are kept as separate records because their evidence differs (38 open connections after 118 executions vs 52 targeted tests plus a 543-test WSL run) and their triggers differ (qualification tracker vs Python 3.14 finalizer warnings).
- **UNKNOWN:** whether `SQLITE_CONNECTION_CLEANUP.md` is a later round of the same repair as `SQLITE_CLEANUP_PROOF_2026-10-18.md` or a separate repair of the same area. It carries no date and no base commit, so that cannot be established from the files. Do not merge the two records until that is pinned down.
- No factual disagreement was found between the 6 files on SQLite behavior or limits.

## Links

Inbound links to these files are thin: only `SQLITE_AUDIT_INTEGRITY_REPAIR.md` links to `SQLITE_ADVERSARIAL_RESULTS_20261017.md`, and `docs/EVIDENCE_IO_STREAMING.md` references the SQLite set. No code, test, or script references these filenames.
