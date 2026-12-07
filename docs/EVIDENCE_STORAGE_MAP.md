# Evidence storage — subject map

**Checked:** 2026-12-06, on branch `docs/cleanup-index-2026-12-06`. **Finding:** the 2 files are complementary, not duplicates. One is the policy, the other is its change record. Neither was superseded and neither was moved. This page is the one entry point per subject; the files below remain the records.

## Summary

Customer evidence storage is the customer's responsibility: external storage, integrity verification of external copies, backup/restore, retention, and legal holds belong to the end user. Pulpo is responsible for its documented evidence generation, bounded local observation history, integrity checks, and supported export behavior. It is not an indefinite archive or NAS.

**Current position.** The canonical audit currently has **no automatic size/time retention, archival acknowledgment, or safe pruning API**. It grows until operator capacity management intervenes. Appliance sizing in the policy doc is **Proposed** (256 GB SSD, 32 GiB operational evidence budget, 64 GiB configurable local ceiling), not an implemented quota. SIEM/syslog forwarding and S3-compatible object storage are not implemented.

## The files

| File | Date / status | What it covers |
|---|---|---|
| `CUSTOMER_EVIDENCE_STORAGE.md` | Recorded implementation boundaries; Proposed appliance sizing and future integrations | The policy: responsibilities, storage choices (local filesystem, mounted NAS, SAN, SIEM, S3, hybrid) with their boundaries, the existing evidence architecture and export contract (at most 24 recent sanitized events per export), export failure and capacity, planned appliance capacity. |
| `CUSTOMER_EVIDENCE_STORAGE_REVIEW.md` | Change record for the policy above | The required change record for the storage-plan change: invariant, authority delta (none), canonical mutations (none), success/adversarial evidence (`test_storage_policy`), limits, claims, legacy sources, temporal transfer (none claimed), and the eight analytical passes. |

## Related files (not in this set)

- `docs/EVIDENCE_ARCHIVAL_DESIGN_20261029.md` — archival design; it defers to `CUSTOMER_EVIDENCE_STORAGE.md` for the handoff boundary.
- `docs/EVIDENCE_IO_STREAMING.md` and `docs/RETENTION_PROOF.md` — evidence I/O and retention, adjacent subjects.
- `docs/E1_STORAGE_PRESSURE_20261029.md` and `docs/E1_LINUX_20261028.md` — E1 scope records that reference the storage policy.

## Overlaps and conflicts

- None. The policy states the boundaries; the review records the change that introduced the storage-plan acknowledgment and the evidence behind it. Merging them would conflate the policy with its change record.
- No factual disagreement was found between the 2 files.

## Links

Inbound links: the repo-root `PREVIEW.md` links to `CUSTOMER_EVIDENCE_STORAGE.md`; `docs/E1_LINUX_20261028.md`, `docs/E1_STORAGE_PRESSURE_20261029.md`, and `docs/EVIDENCE_ARCHIVAL_DESIGN_20261029.md` reference it. Nothing outside the index references `CUSTOMER_EVIDENCE_STORAGE_REVIEW.md`.
