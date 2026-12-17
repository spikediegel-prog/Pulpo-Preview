# Change records index — Pulpo Preview

**Repo:** spikediegel-prog/Pulpo-Preview (testing ground). **Indexed:** 2026-12-06, on branch `docs/cleanup-index-2026-12-06`, from main `0433436`. **Count:** 37 change records, all in `docs/` root, all dated 2026-11-19 to 2026-11-27.

## Summary

**What happened.** Every change record in `docs/` was read (title lines, first 40 lines) and listed here with its date, subject, canonical Pulpo1.0 PR number where the record establishes it, what it records, and its file path.

**The problem.** The 37 records had no index. They are named by date and subject, so finding the record for a given PR meant knowing the subject first, and none of them is named in the repo root `README.md`, `AGENTS.md`, or `PREVIEW.md`.

**What this file does.** It is the finding aid: one table, one row per record, in date order. Nothing was moved or renamed.

**How to read the PR column.** Numbers are canonical Ironnember/Pulpo1.0 PR numbers, taken from the Pulpo Patch Ledger's verified mapping where the record's subject matches a ledger entry. Where the record does not name its own PR and no ledger entry matches it, the column says UNKNOWN — never guessed. The Nov 27 port records (policy envelope, envelope v2, developer trio, Ed25519 signer, verification-only addendum) are Preview-side ports and records; their canonical counterparts are #418, #419, and #421 where stated, UNKNOWN otherwise.

**What a change record is.** Per the repo's `AGENTS.md`, every material pull request must state the invariant or failure addressed, authority gained or unchanged, canonical state mutations, success and adversarial evidence, the boundary the evidence does not prove, the claim classification (Verified / Recorded / Inferred / Proposed / Unknown), and temporal-transfer evidence or an explicit statement that none exists. These 37 files are those records for the Nov 19-27, 2026 work.

## The 37 change records

| Date | Subject | Canonical PR | What it records | File |
|---|---|---|---|---|
| 2026-11-19 | Microsoft agent-framework PyPI compromise — quarantine is not revocation | #370 | Incident replay: a PyPI compromise where quarantine was treated as revocation | `docs/CHANGE_RECORD_2026-11-19_MS_AGENT_FRAMEWORK_PYPI_REPLAY.md` |
| 2026-11-19 | Phase 3, Item 3B: the service boundary | #371 | Phase 3 service boundary: one process holds state, others get authenticated client verbs, never the handle | `docs/CHANGE_RECORD_2026-11-19_PHASE3_ITEM3B_SERVICE_BOUNDARY.md` |
| 2026-11-21 | Together AI prompt leak — agent-committed credential | #381 | Incident replay: an AI coding agent committed a credential that opened a private prompt store | `docs/CHANGE_RECORD_2026-11-21_TOGETHER_REPLAY.md` |
| 2026-11-23 | Azure API Management Classic credential theft | #387 | Incident replay: credential theft against Azure APIM Classic | `docs/CHANGE_RECORD_2026-11-23_AZURE_APIM_REPLAY.md` |
| 2026-11-23 | BabidiGhost jailbroken-agent operation | #384 | Incident replay: jailbroken-agent operation (CVE-2023-38646 named in the record's body for one victim) | `docs/CHANGE_RECORD_2026-11-23_BABIDIGHOST_REPLAY.md` |
| 2026-11-23 | Gainsight / Salesforce connected-app replay | #385 | Incident replay: connected-app abuse | `docs/CHANGE_RECORD_2026-11-23_GAINSIGHT_REPLAY.md` |
| 2026-11-23 | WP connect WordPress plugins supply-chain backdoor | #388 | Incident replay: WordPress plugin supply-chain backdoor | `docs/CHANGE_RECORD_2026-11-23_WORDPRESS_PLUGINS_REPLAY.md` |
| 2026-11-24 | Binance wallet-signing heist via deployment-token authority stretch | #398 | Incident replay: deployment-token authority stretch in a wallet-signing heist | `docs/CHANGE_RECORD_2026-11-24_BINANCE_WALLET_REPLAY.md` |
| 2026-11-24 | CIA / ODNI / NGA OSINT-network intrusion, conditional agent-channel framing | #399 | Incident replay: unclassified OSINT-network intrusion with conditional agent-channel framing | `docs/CHANGE_RECORD_2026-11-24_CIA_ODNI_OSINT_REPLAY.md` |
| 2026-11-24 | Cyber bridge forged verifier messages executed without a source record | #392 | Incident replay: validly-signed forged messages executed with no source record | `docs/CHANGE_RECORD_2026-11-24_CYBER_BRIDGE_REPLAY.md` |
| 2026-11-24 | Fusionist ACE bridge unbacked mints and reserve release | #389 | Incident replay: unbacked mints and reserve release | `docs/CHANGE_RECORD_2026-11-24_FUSIONIST_ACE_REPLAY.md` |
| 2026-11-24 | Hex.pm registry unauthenticated RCE via pre-auth Erlang term decoding | #396 | Incident replay: unauthenticated RCE (CVE-2026-129514 named in the record) | `docs/CHANGE_RECORD_2026-11-24_HEXPM_REGISTRY_REPLAY.md` |
| 2026-11-24 | Polinrider GitHub-repo Python loader wave | #390 | Incident replay: Python loader wave via a GitHub repo | `docs/CHANGE_RECORD_2026-11-24_POLINRIDER_REPLAY.md` |
| 2026-11-24 | Portal consent default — recorded entry permission without an affirmative consent act | #401 | Incident replay: entry permission treated as consent, with no affirmative consent act | `docs/CHANGE_RECORD_2026-11-24_PORTAL_CONSENT_DEFAULT_REPLAY.md` |
| 2026-11-24 | Radware Cloud WAF management API unauthenticated credential exposure | #394 | Incident replay: management API credential exposure | `docs/CHANGE_RECORD_2026-11-24_RADWARE_REPLAY.md` |
| 2026-11-24 | SonicWall SonicOS CVE-2026-19868 SAML MFA bypass via alternate auth | #400 | Incident replay: SAML MFA bypass (CVE-2026-19868) | `docs/CHANGE_RECORD_2026-11-24_SONICWALL_SAML_REPLAY.md` |
| 2026-11-24 | Xen Orchestra VSA-2026-062 empty-object cookie admin sign-in | #397 | Incident replay: admin sign-in via empty-object cookie (CVE-2026-133469; VSA-2026-062 and VSA-2026-063 advisory IDs) | `docs/CHANGE_RECORD_2026-11-24_XEN_ORCHESTRA_REPLAY.md` |
| 2026-11-25 | 1Password backend intrusion via a compromised corporate GitHub account | #404 | Incident replay: backend intrusion via a compromised corporate GitHub account | `docs/CHANGE_RECORD_2026-11-25_1PASSWORD_REPLAY.md` |
| 2026-11-25 | Crédit Mutuel Arkéa fraudulent transfers via a compromised service provider | #406 | Incident replay: fraudulent transfers via a compromised service provider | `docs/CHANGE_RECORD_2026-11-25_ARKEA_REPLAY.md` |
| 2026-11-25 | web3-mev-error-decoder npm supply-chain attack | #403 | Incident replay: npm supply-chain attack (GHSA-hvqj-jrfw-r9mh) | `docs/CHANGE_RECORD_2026-11-25_MEV_ERROR_DECODER_REPLAY.md` |
| 2026-11-25 | Vinci RAT via Microsoft Store trusted channel | #402 | Incident replay: RAT delivered through the Microsoft Store trusted channel | `docs/CHANGE_RECORD_2026-11-25_VINCI_REPLAY.md` |
| 2026-11-26 | Cairn CL-STA-1238 authorization pretext — self-authored AUTHORIZATION.md treated as authority | #416 | Incident replay: a self-authored AUTHORIZATION.md treated as authority | `docs/CHANGE_RECORD_2026-11-26_CAIRN_AUTHORIZATION_PRETEXT_REPLAY.md` |
| 2026-11-26 | NordLayer AI Scout `.env` over-read — one named secret, whole-file loads | #409 | Incident replay: an agent asked for one named secret and loaded the whole secrets file | `docs/CHANGE_RECORD_2026-11-26_NORDLAYER_AI_SCOUT_REPLAY.md` |
| 2026-11-26 | PHP2Shell AI-agent credential-harvesting campaign — one mandate spent across hundreds of targets | #417 | Incident replay: credential harvesting, one mandate spent across hundreds of targets (CVE-2026-109618, CVE-2026-109619 named in the record) | `docs/CHANGE_RECORD_2026-11-26_PHP2SHELL_REPLAY.md` |
| 2026-11-26 | Polinrider CI force-push wave — loader force-pushed into open PRs, executed in release-build CI | #408 | Incident replay: loader force-pushed into open PRs, executed in release-build CI | `docs/CHANGE_RECORD_2026-11-26_POLINRIDER_CI_FORCE_PUSH_REPLAY.md` |
| 2026-11-27 | Cisco Expressway cluster database service — static, product-wide credential treated as authority | #427 | Incident replay: static product-wide credential (CVE-2026-76466) | `docs/CHANGE_RECORD_2026-11-27_CISCO_EXPRESSWAY_REPLAY.md` |
| 2026-11-27 | Developer trio: integration prompt, permit gate, evidence verification | #419 | Developer-facing work: integration prompt, `require_*` permit helpers, evidence-and-audit page | `docs/CHANGE_RECORD_2026-11-27_DEVELOPER_TRIO.md` |
| 2026-11-27 | Ed25519 audit signer (dual-era audit verification) | UNKNOWN | Audit signer work; the record does not name its own canonical PR in its first lines | `docs/CHANGE_RECORD_2026-11-27_ED25519_AUDIT_SIGNER.md` |
| 2026-11-27 | Envelope schema v2: dual control + veto registry | #421 | Envelope schema v2 (signer-custody decision: dual-control signing + veto registry) | `docs/CHANGE_RECORD_2026-11-27_ENVELOPE_V2_DUAL_CONTROL_VETO.md` |
| 2026-11-27 | Morris operations agent Slack guard bypass — mandated send script bound only callers who chose to use it | #422 | Incident replay: Slack guard bypass via a mandated send script | `docs/CHANGE_RECORD_2026-11-27_MORRIS_GUARD_BYPASS_REPLAY.md` |
| 2026-11-27 | Papa John's / TrueLayer VRP agent payment — standing amount mandate treated as authority for the act | #424 | Incident replay: standing amount mandate treated as authority for the act | `docs/CHANGE_RECORD_2026-11-27_PAPAJOHNS_VRP_REPLAY.md` |
| 2026-11-27 | Policy envelope port (Door-Two) | #418 | Port of the signed policy envelope from Pulpo-Preview into canonical | `docs/CHANGE_RECORD_2026-11-27_POLICY_ENVELOPE_PORT.md` |
| 2026-11-27 | Q-Dir / DesktopOK trojanized installer — valid developer signature treated as authority | #425 | Incident replay: trojanized installer behind a valid developer signature | `docs/CHANGE_RECORD_2026-11-27_QDIR_REPLAY.md` |
| 2026-11-27 | SAP "Project Granite" — stolen employee tokens used on the trusted code path | #423 | Incident replay: stolen employee tokens on the trusted code path | `docs/CHANGE_RECORD_2026-11-27_SAP_GRANITE_REPLAY.md` |
| 2026-11-27 | Todoist breach — possessed credential treated as authority over the authority system itself | #428 | Incident replay: Todoist breach | `docs/CHANGE_RECORD_2026-11-27_TODOIST_REPLAY.md` |
| 2026-11-27 | TrojanPony — fake "improved" coding-agent skills trusted on name, listing, and scanner PASS | #426 | Incident replay: fake skills side-loading a credential trojan on activation | `docs/CHANGE_RECORD_2026-11-27_TROJANPONY_REPLAY.md` |
| 2026-11-27 | Verification-only signer atomicity (Finding 7) — addendum | UNKNOWN | Addendum on verification-only signer atomicity; the record does not name its own canonical PR in its first lines | `docs/CHANGE_RECORD_2026-11-27_VERIFICATION_ONLY_SIGNER_ATOMICITY.md` |

## Counts by date

| Date | Records |
|---|---|
| 2026-11-19 | 2 |
| 2026-11-21 | 1 |
| 2026-11-23 | 4 |
| 2026-11-24 | 10 |
| 2026-11-25 | 4 |
| 2026-11-26 | 4 |
| 2026-11-27 | 12 |
| **Total** | **37** |

## Counts by kind

| Kind | Records |
|---|---|
| Incident replays | 31 |
| Phase 3 / envelope / signer / developer tooling | 6 |
| **Total** | **37** |

## Notes and limits

- **PR numbers are canonical, not Preview.** The PR numbers above are Ironnember/Pulpo1.0 numbers. Preview ports of the same work carry different PR numbers in this repo; this index does not list Preview PR numbers.
- **Two UNKNOWNs.** The Ed25519 audit signer record and the verification-only signer atomicity addendum do not name a canonical PR in their first lines, and no ledger entry matches them by subject. They are marked UNKNOWN, not guessed.
- **The Nov 27 port records are Preview-side.** The policy envelope port, envelope v2, developer trio, Ed25519 signer, and verification-only addendum records describe work staged in Preview on 2026-11-27. Their canonical counterparts (#418, #419, #421) are open PRs in Pulpo1.0, not merged work.
- **Change records are not the ledger.** The Pulpo Patch Ledger (canonical security history, 167 items after the Dec 6 evening audit) is the record of what Austin introduced into Pulpo1.0. These 37 change records are the per-PR receipts for the Preview-side ports and records of that work. The ledger lives at `docs/pulpo-security-history-2026-12-06.md` in this repo (Dec 6 snapshot) and as the living ledger on the host.
- **No record was re-verified here.** This index lists what each record says it records. Test counts, verification, and claim classification live inside each record file and were not re-checked in this task.

## Records added after 2026-12-06

The 37 records above were indexed 2026-12-06. Records below were added later and are not part of that count.

| Date | Subject | Preview branch | What it records | File |
|---|---|---|---|---|
| 2026-12-08 | Regulation Pack framework (framework only, no EU rules) | `feature/regulation-pack-framework-2026-12-08` (merged as PR #211, `1c6d46b`) | Loader/verifier, both-funnel projection, Shadow, governed enable/disable, export/import, tamper alert; 45 new tests; full suite 2449 passed / 6 pre-existing failures | `docs/CHANGE_RECORD_2026-12-08_REGULATION_PACK_FRAMEWORK.md` |
| 2026-12-08 | EU Regulation Pack v1 rules in Shadow (no enforcing) | `feature/eu-pack-rules-shadow-2026-12-08` (merged as PR #212, `2b85e84`) | EU pack as declarative data, 30 rules R1–R11 in Shadow, France inside the EU pack, unsigned reference bundle, provider duties out; 24 new tests; full suite 2473 passed / 6 pre-existing failures reproduced on clean main | `docs/CHANGE_RECORD_2026-12-08_EU_PACK_RULES_SHADOW.md` |
| 2026-12-08 | EU Regulation Pack v1 rules in Enforcing (Shadow stays available) | `feature/eu-pack-rules-enforcing-2026-12-08` (merged as PR #213, `5410ea7`) | Same 30 rules R1–R11 through the enforcing projection: deny burns permit, two-person needs second ceremony, prohibited refused, unclassified/FRIA hold; Shadow reason now names strictest rule; hold/deny records carry required evidence; legal values unchanged, still Unknown (EUR-Lex re-check outstanding); 29 new enforcing tests + 1 framework test; full suite 2502 passed / 6 pre-existing failures reproduced on clean main | `docs/CHANGE_RECORD_2026-12-08_EU_PACK_RULES_ENFORCING.md` |
| 2026-12-08 | California Regulation Pack v1 rules in Shadow (no enforcing) | `feature/california-pack-rules-shadow-2026-12-08` (local, unmerged) | California pack as declarative data, 21 rules CA1–CA6 in Shadow (CCPA ADMT, SB 947 sole-reliance ban + corroboration, FEHA ADS 4-year records, SB 1001 bot disclosure, SB 942 provenance where Pulpo emits content); SB 947 effective date flagged Unknown (disputed 1 Jul 2027 vs 1 Jan 2027); SB 53 out; unsigned reference bundle; 24 new tests; full suite 2502 passed / 6 pre-existing failures reproduced on clean main | `docs/CHANGE_RECORD_2026-12-08_CALIFORNIA_PACK_RULES_SHADOW.md` |
| 2026-12-09 | Verify-path learning loop (auto-select workers/batch from observed timings) | `feature/verify-learning-loop-2026-12-09` (local, unmerged) | Adaptive engine learns (workers, batch) per size bucket from its own observed verify timings: bounded in-memory ring (cap 512), median-based re-selection with the 5% rule, bounded adjacent-candidate exploration; 2-vs-4 Beta bench numbers folded in as fixtures (4 workers wins at 100k, cached 10k a tie); 13 new tests; full suite counts in the record | `docs/CHANGE_RECORD_2026-12-09_VERIFY_LEARNING_LOOP.md` |
| 2026-12-15 | Paged sensor store (paging + predictive cache + Hamming SECDED + PRML) | `feat/paged-sensor-store-2026-12-15` (draft PR, merge is Mike's) | Separate deletable SQLite telemetry store, library only, unwired; correction proposes/hash disposes, PRML never PASS; 19 new tests, 50 targeted OK; performance Unknown pending Beta plan | `docs/CHANGE_RECORD_2026-12-15_PAGED_SENSOR_STORE.md` |
| 2026-12-16 | Cylinder paging + moon clip purge | `feat/cylinder-paging-2026-12-16` (draft PR, merge is Mike's) | Revolver-cylinder chambers alternating write/read, seal=index, flush in dwell, generation-pinned readers, stated backpressure; moon clip binds pages under clip hash, purge ejects whole clip atomically with open/flushing/held refusal; observation-only telemetry, no authority | `docs/CHANGE_RECORD_2026-12-16_CYLINDER_PAGING.md` |
| 2026-12-16 | Revocation counter + pinned hot set library | `feat/counter-pins-2026-12-16` (draft PR, merge is Mike's) | Enumerated 16-slot pins, eligibility stale-at-worst-refuse-never-grant, banned directive/permit slots, shootdown barrier→bump→shoot incomplete UNKNOWN, monotonic counter caller-owned store gap stated; 19 adversarial tests, 79 combined OK; Beta net win at 1% churn, parity bound at 10%/conc32 | `docs/CHANGE_RECORD_2026-12-16_COUNTER_PINS.md` |
| 2026-12-16 | Workspace-pointer blocks (TMS9900 BLWP library) | `feat/workspace-blocks-2026-12-16` (draft PR, merge is Mike's) | 16-slot hashable job-context block, pointer-swap lanes, spawn/return subset bounds, stale/forged/double-resume refusal UNKNOWN, permit reference-only, revocation generation caller-supplied (counter library merged PR #244, canonical ownership Austin's call); 20 new tests, 66 targeted OK; Beta switch pair ~13.0 µs idle | `docs/CHANGE_RECORD_2026-12-16_WORKSPACE_BLOCKS.md` |
| 2026-12-16 | Bank-switching policy epochs (C64 $01 library) | `feat/bank-switching-2026-12-16` (draft PR, merge is Mike's) | One mapped bank, enumerated slots staging unreadable as live, CAS flip ceremony barrier→bump→shootdown, permits die at flip, rollback re-issue only, shadow pricing authority none; defaults used for Mike's calls flagged; 20 adversarial tests | `docs/CHANGE_RECORD_2026-12-16_POLICY_BANKS.md` |
| 2026-12-16 | GROM cartridge policy packs library | `feat/grom-cartridge-2026-12-16` (draft PR, merge is Mike's) | Immutable signed cartridge, stream-and-verify only verb, 6 KiB chunks, three separate signer trusts, all-or-nothing staging-sink hand-off or UNKNOWN/quarantine, no seek API; library only, canonical records/attestation custody Austin's calls | `docs/CHANGE_RECORD_2026-12-16_GROM_CARTRIDGE.md` |
| 2026-12-16 | Signer adapters library (integrate popular key options) | `feat/signer-adapters-2026-12-16` (draft PR, merge is Mike's) | Verify-only registry: valid signature + inside signed bounds + not expired + generation not revoked; real AWS/Azure/GCP KMS, WebAuthn, PKCS#11 API shapes mock-tested, no live call, no key material; 22 adversarial tests; Beta latency UNKNOWN | `docs/CHANGE_RECORD_2026-12-16_SIGNER_ADAPTERS.md` |
| 2026-12-16 | Workspace canonical schema/evidence/permit binding | `feat/workspace-canonical-2026-12-16` (draft PR, merge is Mike's) | Austin seq #2: v1 envelope strict deserialize UNKNOWN, generation via revocation authority, permit binding presenter/session/intent/generation/nonce/expiry replay refused, JobView read-only; 18 tests, 47 combined OK; Beta UNKNOWN | `docs/CHANGE_RECORD_2026-12-16_WORKSPACE_CANONICAL.md` |
| 2026-12-16 | GROM/bank canonical records | `feat/grom-bank-canonical-2026-12-16` (draft PR, merge is Mike's) | Austin seq #3: v1 manifest/flip/attestation/revocation/staging records strict UNKNOWN, generation via revocation authority, custody customer IT named, media-only default network refused unless signed bounds, revocation bumps generation; 18 tests, 78 combined OK; Beta UNKNOWN | `docs/CHANGE_RECORD_2026-12-16_GROM_BANK_CANONICAL.md` |
| 2026-12-17 | GPL policy bytecode library | `feat/policy-bytecode-2026-12-17` (draft PR, merge is Mike's) | Austin seq last: narrow-only DENY/REQUIRE_APPROVAL/NO_OPINION, no ALLOW opcode, forward-only jumps, fuel/stack caps, malformed UNKNOWN, compiler subset; 15 tests, 60 combined OK; Beta UNKNOWN | `docs/CHANGE_RECORD_2026-12-17_POLICY_BYTECODE.md` |
| 2026-12-17 | Kernel/service wiring adoption | `feat/kernel-service-wiring-2026-12-17` (draft PR, merge is Mike's) | Feature-flagged narrow-only adoption of revocation/workspace/signer/GROM-bank/bytecode in decide path, safe default off, service read-only wiring_status; 11 tests, 109 combined OK; Beta UNKNOWN | `docs/CHANGE_RECORD_2026-12-17_KERNEL_SERVICE_WIRING.md` |
