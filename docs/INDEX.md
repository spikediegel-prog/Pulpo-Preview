# Docs index — Pulpo Preview

**Repo:** spikediegel-prog/Pulpo-Preview (testing ground). **Inventoried:** 2026-12-06, on branch `docs/cleanup-index-2026-12-06`, from main `0433436` (PR #178 merged). **Counts below are from a live `find` of `docs/` on that head, not from memory.**

## Summary

**What happened.** `docs/` was inventoried in full: 578 files, 61 MB, across 50 subfolders. Most of it is evidence, not prose: 203 Markdown files, 115 PNGs, 111 JSON files, and 104 `.log` files.

**The problem.** There was no map. 162 Markdown files sit loose in `docs/` root, the 37 change records had no index, and 129 of the 203 Markdown files are named nowhere in the repo root `README.md`, `AGENTS.md`, `PREVIEW.md`, or any root-level docs page. The only way to find a record was to already know its filename.

**What this file does.** It says what lives where, with counts, and how to find a change record, a replay, a proof, and Control Center evidence. Nothing here was moved or deleted. The cleanup proposal at the bottom is a proposal only.

**The outcome.** This index plus `docs/CHANGE_RECORDS_INDEX.md` are the two new files on this branch. Everything else on the branch is unchanged.

**Update 2026-12-06 — cleanup proposal 1 done.** The 104 `.log` files under `docs/` were moved out of git into an evidence archive at `~/workspace/goals/pulpo-ai-governance-layer/files/pulpo-preview-log-archive-2026-12-06/` (host path, outside the repo), preserving their relative `docs/` paths, with an MD5 manifest (`md5sums.txt`, all 104 verified OK) and a README in the archive root. Reference check before the move: 0 of the 104 referenced by any code, test, script, or workflow; 89 referenced only by docs/evidence manifests (`README.md`, `source-hashes.json`, `*-summary.json`) — those manifests were NOT rewritten, and their recorded SHA-256 hashes verify against the archive copies; 15 referenced nowhere at all. New `docs/` logs are ignored by git (`docs/**/*.log` in the root `.gitignore`). The 16 tracked `.log` files under `perf-results/` were out of scope for proposal 1 and remain tracked. Counts below are the pre-move inventory (578 files including the 104 logs); after the move `docs/` in git holds 474 files.

**Update 2026-12-06 — cleanup proposal 2 done, with a correction.** The four subject sets were read in full (16 files). They are near-duplicates by subject only, not by content: the Authority files are 6 distinct records (implemented contract, owner decision, service contract, reference proof, acceptance gate, one case study), the SQLite set is 6 files not 4, the evidence-storage pair is a policy plus its change record, and the troubleshooting pair is a living record plus a WSL feature doc. Merging them into one page per subject and marking the originals superseded would have falsified live evidence records, so that was NOT done. Instead one subject-map page was created per subject — `docs/AUTHORITY_MAP.md`, `docs/SQLITE_MAP.md`, `docs/EVIDENCE_STORAGE_MAP.md`, `docs/TROUBLESHOOTING_MAP.md` — each naming every file, what it covers, overlaps, and conflicts/UNKNOWNs. No files were moved, renamed, or superseded; no links were broken. Two UNKNOWNs were recorded: whether `SQLITE_CONNECTION_CLEANUP.md` is a later round of the same repair as `SQLITE_CLEANUP_PROOF_2026-10-18.md` (it carries no date or base commit), and whether canonical `main` branch protection has since been enabled (the graduation condition in `PROOF_ZERO_AUTHORITY_WITHOUT_CAPABILITY.md`). One stale-address flag was recorded in `docs/TROUBLESHOOTING_MAP.md`: the Dev VM Tailscale address in `TROUBLESHOOTING.md` is recorded dead as of 2026-12-01.

**Update 2026-12-07 — cleanup proposal 4 done, with a correction.** The 13 snapshot files were read in full and dated in place with header lines only; no files were moved, no content rewritten, nothing deleted. `CURRENT_STATE.md` is dated 2026-09-20 (status date in the file) — a historical snapshot, superseded as a statement of current state, at canonical head `8e1aab5d` (PR #229). `NEXT_PHASE.md` states no date — Phase II contract, status Proposed, era 2026-09-20/21 by content (Inferred). The seven E1 files carry record dates 2026-10-28/29 and the two E3 files 2026-10-29; all are historical records of bounded tests at named commits, not live status statements. `E2_OPERATIONAL_EXPORT.md` states no date — UNKNOWN. No-move decision: `CURRENT_STATE.md` is heavily linked (including anchor links in `LESSONS_LEARNED_REGISTER.md`) and `NEXT_PHASE.md` is linked from `GOVERNANCE.md`; moving either would break live links, and moving the E1/E2/E3 set adds link risk for no evidence benefit since the filenames already carry their dates. Correction: `ACTIVITY_TIMELINE.md` is not a snapshot at all — it is the Control Center Activity feature doc (bounded session observation/investigation, 500-event buffer), so it got no date line. Flag: `E3_SCOPE_CLOSURE.md`'s signing statement expires at Unix `1793932165` (2026-11-06 UTC), past relative to later release work — needs fresh verification per the file itself.

## Counts

| Folder | Files | What it holds |
|---|---|---|
| `docs/` (root, loose) | 162 | Design docs, proofs, assessments, and all 37 change records |
| `docs/control-center-evidence/` | 280 | Control Center screenshots, logs, and JSON per page/area (23 subfolders) |
| `docs/security/` | 67 | Security evidence packs from Oct 17-18, plus 6 security docs |
| `docs/evidence/` | 60 | Evidence packs: crypto, dependency scanning, evidence I/O, backports, Shaethon, audit scans |
| `docs/learning/` | 5 | Book research index, one lesson, and a worked example |
| `docs/governance/` | 1 | `authority-boundary-v1.json` |
| `docs/incident-response/` | 1 | `SYNTHETIC_INCIDENT_RESPONSE_PROOF.md` |
| `docs/monitor-custody/` | 1 | `SYNTHETIC_MONITOR_CUSTODY_PROOF.md` |
| `docs/pulpo-node/` | 1 | `PHASE2_DRY_RUN_GPIO_CONTRACT.md` |
| **Total** | **578** | **61 MB** |

File types in `docs/`: 203 `.md`, 115 `.png`, 111 `.json`, 104 `.log`, 17 `.txt`, 16 `.gitattributes`, 5 `.py`, 4 `.jpg`, 2 `.zip`, 1 `.patch`.

## What lives where

**Start here.** `docs/ARCHITECTURE.md` is the architecture doc. `docs/GOVERNANCE.md`, `docs/AUTHORITY.md`, `docs/MCP_BOUNDARY.md`, and `docs/CURRENT_STATE.md` are the core design docs. `docs/TESTING.md` is the testing doc. The repo root `README.md` links to only 3 docs paths (`docs/GPU_ACCELERATION.md`, `docs/UNIQUE_AUDIT_SCAN_STREAMING.md`, `docs/learning/README.md`); `AGENTS.md` links to 1.

**Change records.** All 37 live loose in `docs/` root, named `CHANGE_RECORD_YYYY-MM-DD_<SUBJECT>.md`. Use `docs/CHANGE_RECORDS_INDEX.md` to find one by date, subject, or canonical PR number. They cover Nov 19-27, 2026: 31 incident replays, the Phase 3 service boundary, the developer trio, the policy envelope port, envelope schema v2, the Ed25519 audit signer, and a verification-only signer addendum.

**Incident replays and proofs.** The replay scenario code lives in `tests/`; the change record for each replay lives in `docs/` root; the synthetic incident-response proof lives in `docs/incident-response/SYNTHETIC_INCIDENT_RESPONSE_PROOF.md`. The Pulpo Patch Ledger (the canonical record of what Austin introduced into Pulpo1.0, past to now) lives at `docs/pulpo-security-history-2026-12-06.md` in this repo and in the goal files on the host; the living ledger is `goals/pulpo-ai-governance-layer/files/pulpo-patch-ledger.md` on the host, not in this repo.

**Control Center evidence.** `docs/control-center-evidence/` holds one subfolder per Control Center area (activity, appearance, connections, decision-explorer, evidence-clarity, evidence-monitor, governance, installation-observation, isolated-test, machine-context, native-resources, needs-attention, sidebar-logo, source-health, system-tuning, udm-setup) plus seven WSL subfolders (wsl-configuration, wsl-guide, wsl-readiness, wsl-recovery-package, wsl-session, wsl-troubleshooting, wsl-usability). Each subfolder holds screenshots (`.png`), run logs (`.log`), and JSON summaries for that area. There are 280 files here, almost half of `docs/`.

**Security evidence.** `docs/security/` holds dated evidence packs from Oct 17-18, 2026 (`2026-10-17/`, 26 files; `2026-10-18/`, 7 files), two hardening evidence packs (`custody-secret-hardening-evidence/`, 10 files; `github-metadata-hardening-evidence/`, 12 files), and 6 security docs at its root, including `PATCH_HISTORY_20261018.md` — an earlier, October patch-history note that predates the December Pulpo Patch Ledger and is not the same thing.

**Other evidence.** `docs/evidence/` holds 9 dated/topic evidence packs, the largest being `evidence-io/` (19 files) and `dependency-scanning/` (9 files). `docs/evidence/shaethon-2026-11-03/` (4 files) is the Tether evidence pack, not a Pulpo fix or replay.

**Single-file folders.** `docs/governance/`, `docs/incident-response/`, `docs/monitor-custody/`, and `docs/pulpo-node/` each hold exactly one file. They are folders by subject, not by volume.

**Learning.** `docs/learning/` holds a book research index, one lesson (`LESSON_01_RELIABLE_DATA.md`), and a worked example with a test (`examples/lab01.py`, `examples/test_lab01.py`).

## How to find things

- **A change record:** open `docs/CHANGE_RECORDS_INDEX.md`, find the row by date or subject, follow the file path. All 37 records are listed there.
- **A replay:** find its change record in the index above, which names the canonical Pulpo1.0 PR number. The scenario code is in `tests/`; the change record is the receipt.
- **A proof:** proofs are named `*_PROOF.md` or `PROOF_*.md` in `docs/` root, plus the two synthetic proofs in `docs/incident-response/` and `docs/monitor-custody/`. The adversarial-transformation SOP is `docs/ADVERSARIAL_TRANSFORMATION_SOP.md`.
- **Control Center evidence for one page:** go to `docs/control-center-evidence/<area>/` for that area (e.g. `connections/`, `evidence-clarity/`, `wsl-guide/`).
- **The patch history:** the current record is the Pulpo Patch Ledger (`docs/pulpo-security-history-2026-12-06.md` in this repo; living ledger on the host). The October note `docs/security/PATCH_HISTORY_20261018.md` is older and narrower; do not treat it as the ledger.
- **A subject with several docs (authority, SQLite, evidence storage, troubleshooting):** open its subject map — `docs/AUTHORITY_MAP.md`, `docs/SQLITE_MAP.md`, `docs/EVIDENCE_STORAGE_MAP.md`, or `docs/TROUBLESHOOTING_MAP.md` — which names every file in the set, what each covers, and any conflicts or UNKNOWNs.
- **WSL material:** there are two sets. The current guides live in `docs/WSL_*.md` (11 files in root). The test evidence lives in the seven `docs/control-center-evidence/wsl-*/` subfolders (37 files). 75 files under `docs/` have `wsl` in the name in total.

## Known mess (evidence per item, nothing deleted)

1. **No entry point.** The repo root `README.md` names 3 docs paths and `AGENTS.md` names 1. 129 of 203 Markdown files are named nowhere in `README.md`, `AGENTS.md`, `PREVIEW.md`, or any root-level docs page (checked by filename search, 2026-12-06). That count includes all 37 change records, which is why the change-record index exists now.
2. **104 `.log` files tracked under `docs/` — MOVED OUT OF GIT 2026-12-06 (proposal 1 done).** They now live in the evidence archive (see the update note at the top). Previously: mostly Control Center evidence (7 in `docs/control-center-evidence/` root, 3 each in most of its subfolders) and security evidence (`docs/security/2026-10-17/pr-validation/` has 7, `docs/evidence/evidence-io/` has 11). Logs are run output committed as files.
3. **Repeated basenames in evidence folders.** 27 `README.md` files, 23 `source-hashes.json`, 20 `ubuntu-core.log`, 20 `ubuntu-core-summary.json`, 17 `ubuntu-focused.log`, 16 `.gitattributes`, 10 `windows-focused.log`, 8 `summary.json`. These are per-folder copies, not duplicates of one file, but a search for `summary.json` returns 8 hits and only the folder tells you which one it is.
4. **Near-duplicate subjects in `docs/` root — CHECKED 2026-12-06 (proposal 2 done, with a correction).** The sets were read in full: Authority (6 files), SQLite (6 files, not 4 as first counted), evidence storage (2 files), troubleshooting (2 files). They overlap by subject, not by content; each file is a distinct record. Subject maps now exist at `docs/AUTHORITY_MAP.md`, `docs/SQLITE_MAP.md`, `docs/EVIDENCE_STORAGE_MAP.md`, and `docs/TROUBLESHOOTING_MAP.md`. No files were moved or superseded. Custody: `CUSTODY_EXACT_HANDLES.md`, `CUSTODY_SERVICE_HANDLE_INTEGRATION_20261017.md` — not checked in this pass. State: `CURRENT_STATE.md` is dated 2026-09-20 (status date in the file, superseded as a statement of current state) and `NEXT_PHASE.md` states no date (Phase II contract, status Proposed, era 2026-09-20/21 by content, Inferred) — both dated in place 2026-12-07, proposal 4.
5. **WSL is split in two places.** 11 `WSL_*.md` guides in `docs/` root and 7 `wsl-*/` evidence subfolders under `docs/control-center-evidence/`, plus `WSL_GUI.md` in the evidence root. Same subject, three locations.
6. **Four single-file folders.** `docs/governance/`, `docs/incident-response/`, `docs/monitor-custody/`, and `docs/pulpo-node/` each hold one file. Harmless, but they look like folders that were meant to grow and did not.
7. **Two patch histories.** `docs/security/PATCH_HISTORY_20261018.md` (October, external authority boundaries) and the December Pulpo Patch Ledger (`docs/pulpo-security-history-2026-12-06.md`). The October note is not wrong, it is just older and narrower, and its name invites confusion with the ledger.
8. **Large images.** The largest files in `docs/` are PNG screenshots, the biggest 819,991 bytes (`docs/control-center-evidence/connections/pulpo-connections-ubuntu.png`). Total `docs/` size is 61 MB. No single file is oversized for git, but the folder is image-heavy.

## Cleanup proposal (proposal only — nothing here has been done)

Ranked by value over risk. Every item below needs Mike's go before it happens; deletions and moves that break links are called out.

1. **Move the 104 `.log` files out of git into an evidence archive. — DONE 2026-12-06, see the update note at the top.** Rank 1: biggest single reduction in repo noise, and logs are run output, not source. Exact scope was all 104 `.log` files under `docs/`. References were checked first: 0 referenced by code/tests/scripts/workflows.
2. **Consolidate the near-duplicate subject docs in `docs/` root. — DONE 2026-12-06, with a correction, see the update note at the top.** The sets were read in full and are distinct records, not duplicates, so no files were merged or superseded. One subject-map page per subject now exists (`AUTHORITY_MAP.md`, `SQLITE_MAP.md`, `EVIDENCE_STORAGE_MAP.md`, `TROUBLESHOOTING_MAP.md`). The SQLite count was corrected from 4 to 6 files.
3. **Unify the WSL material.** Rank 3: keep the 11 `WSL_*.md` guides in `docs/` root, move the 7 `wsl-*/` evidence subfolders under one `docs/control-center-evidence/wsl/` parent, or move the evidence next to the guides. Risk: the evidence folders are referenced by Control Center test runs; check paths first. Needs Mike's go: yes.
4. **Retire or date the point-in-time snapshots. — DONE 2026-12-07, with a correction, see the update note at the top.** The 13 files were read in full and dated in place with header lines only; no files were moved. `ACTIVITY_TIMELINE.md` is not a snapshot — it is the Control Center Activity feature doc — so it got no date line. `E2_OPERATIONAL_EXPORT.md` states no date (UNKNOWN).
5. **Fold the four single-file folders into `docs/` root or into their parent subject.** Rank 5: `docs/governance/authority-boundary-v1.json`, `docs/incident-response/SYNTHETIC_INCIDENT_RESPONSE_PROOF.md`, `docs/monitor-custody/SYNTHETIC_MONITOR_CUSTODY_PROOF.md`, `docs/pulpo-node/PHASE2_DRY_RUN_GPIO_CONTRACT.md`. Risk: the incident-response proof is referenced by the Pulpo Patch Ledger history; check that reference first. Needs Mike's go: yes.
6. **Cross-reference, do not rename, the October patch history.** Rank 6: add one line at the top of `docs/security/PATCH_HISTORY_20261018.md` pointing to the December ledger, and one line in the ledger pointing back. No move, no deletion. Needs Mike's go: no, this is a one-line addition, but flag it with him anyway since it touches the ledger's neighbourhood.
7. **Link this index from the repo root.** Rank 7: add one line to `README.md` and `AGENTS.md` pointing at `docs/INDEX.md` and `docs/CHANGE_RECORDS_INDEX.md`. That fixes the "no entry point" finding at its root. Needs Mike's go: no for the link itself; it is additive and breaks nothing.
