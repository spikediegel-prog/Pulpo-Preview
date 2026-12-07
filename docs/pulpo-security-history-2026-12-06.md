# Pulpo security history — what Austin introduced into canonical Pulpo

**Repo:** Ironnember/Pulpo1.0 (canonical). **Main at:** `aaa1ee8b` (2026-12-04). **Researched:** 2026-12-06, read-only.
**File:** `goals/pulpo-ai-governance-layer/files/pulpo-security-history-2026-12-06.md`

> **Earlier note:** the October 2026 patch-history note on external authority boundaries lives at [security/PATCH_HISTORY_20261018.md](security/PATCH_HISTORY_20261018.md) — older and narrower, not the ledger.

## Summary

**What happened.** Austin built Pulpo's security in the open, in canonical, from the first commit (2026-08-23) to main `aaa1ee8b` (2026-12-04). The history falls into three buckets, kept separate below:

| Bucket | Items | Span |
|---|---|---|
| (a) Security fixes TO Pulpo itself — patches that closed a hole in Pulpo | 67 items (75 merged commits + 3 open PRs) | 2026-08-24 – 2026-11-27 |
| (b) Incident replays — real-world incidents modeled as scenarios with tests, NOT patches to Pulpo | 66 items (40 merged + 26 open PRs) | 2026-10-20 – 2026-12-05 |
| (c) Zero-days / CVEs addressed — cross-cut of (b), not additive | 5 entries (3 named CVEs + 2 zero-day campaigns) | 2026-11-20 – 2026-11-27 |

**Totals.** 133 distinct items (67 + 66). Main has 415 commits, 2026-08-23 to 2026-12-04; 130 reference a PR. The 115 commits listed here touched 302 files, 121 of them test files. Attribution: "Iron & Ember" (Austin's commit identity) authored 384 of the 415 commits; `crispystache` (also Austin) 20; Mike Diegel 6, including 2 security commits (#236, #237); several replays co-authored.

**The shape of the work.** Three phases. Aug 24 – Sep 1: the kernel's security boundaries were built and attacked in the same breath — approval envelopes, authority boundaries, custody attack-tests, fail-closed rules, race denials (about 40 of the 67 bucket-(a) items land here, including a 24-commit attack-test cluster on Aug 29 alone). Oct 15 – Nov 26: the concurrency and custody holes found by running the thing — single-use permit double-spend (#342, #345), unverified permit HMAC tokens (#355), custody handle binding (#307, #311). Nov 19–20: Phase 3 closed the structural holes — service boundary (#371), projection denials in the audit (#372), presenter binding killing bearer tokens (#373). In parallel, Nov 12 – Dec 5: the replay program — 33 merged incident scenarios plus 26 more open, each a real incident (Bybit blind signing, Coinbase insider bribery, MGM MFA reset, Change Healthcare, Cisco CVE-2026-76466) modeled against the kernel with zero-execution proofs.

**The 5 most significant items.**
1. **Phase 3 (#371, #372, #373 — Nov 20, merged).** Service boundary (authenticated client verbs, never the handle), projection denials persisted in the canonical audit, presenter binding (token v3) retiring the bearer-token posture. The structural close of the authority holes.
2. **Single-use concurrency fixes (#342 Nov 4, #345 Nov 12, merged).** Two concurrent consumptions of one permit could both succeed; a revoke completing mid-consume still admitted. Both serialized under the audit lock. Reproduced defects, not hypotheticals.
3. **Writer-custody Phase 1 (#355, Nov 13, merged).** Permit HMAC tokens were minted at issuance but verified nowhere — permits written directly into the store could be spent. Now verified at consume; policy pinned at construction.
4. **The replay program (33 merged Nov 12 – Dec 4, 26 open).** Real incidents modeled as scenarios with tests, each proving the kernel denies the attack on every route. Includes CVE-2026-84869 (ConnectWise) and CVE-2026-123158 (OpenSSH SSHole) merged; CVE-2026-76466 (Cisco Expressway) open as #427.
5. **The Aug 29 attack-test cluster (~20 commits, one day).** Attack tests against custody, budget, approval, and replay boundaries — the pattern of proving a boundary by attacking it, which the rest of the history follows.

**What is NOT in the record (gaps).**
- **No dedicated patch store.** No `SECURITY.md` and no patch/vulnerability registry anywhere in the repo (full-tree check, 2026-12-06). The history lives in git log + PRs + change records + `proofs/incident-response/` + evidence receipts. That is the gap this ledger exists to close.
- **The v9.1 slices are NOT in canonical.** Pre-purchase revalidation + durable unknown-outcome record (slice 1), the clock TOCTOU fix (slice 2), and the signed policy envelope (slice 3) live only in Mike's `spikediegel-prog/Pulpo1.0-v91-port` repo (2026-11-10). The envelope port into canonical is open PR #418 (Nov 27, unmerged). There is no canonical TOCTOU-fix commit. The follow-on F1 (never lose the unknown-outcome record) is likewise absent from canonical.
- **CVE tracking is thin.** Only 2 CVEs are named in merged history (CVE-2026-84869, CVE-2026-123158). The two zero-day campaigns (Cairn #374, Mitel #415) carry no CVE numbers in the record. CVE-2026-76466 exists only in open PR #427.
- **Early history has no gate record.** Commits from Aug 24 – Sep mostly carry no PR number (direct commits to main, before the merge gate went live Nov 20). Verification for those rests on the tests inside each commit, not on a gate record.
- **Open PRs are introduced, not landed.** The 26 open replays and 3 open envelope PRs were authored by Austin but are not in main as of `aaa1ee8b`. Their status can change; this list is a snapshot of 2026-12-06.
- **A known evidence gap is documented, not fixed.** `e02b3f4` (#360, Nov 18) records revocation-at-consume-time as an evidence gap in the README; it is a docs note, not a fix.

## How to read the lists

- **Status** is `merged` (in main at `aaa1ee8b`), `open` (PR authored, not merged as of 2026-12-06), or `absent` (verified not in canonical).
- **Verification** states what the commit body or PR record itself evidences (test counts where the body states them). Where the body states nothing, it says `merged via PR; CI checks` for gated merges, or `tests in commit` for early direct commits. Anything I could not establish is marked UNKNOWN — never guessed.
- **Attribution** is the commit author. "Iron & Ember" is Austin's commit identity; `crispystache` is also Austin. Mike Diegel's commits are flagged.
- **Bucket (c) overlaps (b).** A CVE entry is the replay that names it; it is not a separate item.

## (a) Security fixes TO Pulpo itself

| Date | PR / Commit | Title | What it addressed / changed | Verification | Status |
|---|---|---|---|---|---|
| 2026-08-24 | #6 `e95c7ee` | Harden bounded commerce budget and evidence binding | Bound full request/quote hashes, reserve exact budget before permit use, constrain the commerce agent, validate receipt integrity, preserve evidence on failed verification | 9 files, +274/−27; tests in commit | merged |
| 2026-08-24 | #7 `a4e1cc7` | Add verifier-bound approval envelopes | Canonical verifier-bound approval envelope: binding, expiry, replay, fail-closed checks | 11 files, +477/−22 | merged |
| 2026-08-24 | #8 `0aebc6b` | Harden external approval authority boundary | Removed caller-controlled boolean approval and authorization timestamps; session bound through canonical intent; kernel clock for expiry; fail closed on malformed envelopes | 11 files, +149/−75 | merged |
| 2026-08-25 | #9 `91424e0` | Prove restart-safe replay persistence | Restart-safe replay persistence proof; hardened persisted audit transactions | 10 files, +680/−51 | merged |
| 2026-08-26 | #22 `2478029` | Prove fail-closed name.com CORE adapter boundary | Registration-only discovery, exact origin/cap/idempotency binding, no-charge sandbox mapping, production denial where CORE cannot enforce a pre-charge maximum | 5 files, +376 | merged |
| 2026-08-27 | `31d36e1` | Prove directive-bound permit durability and replay semantics | Directive-bound permit durability and replay semantics (proof) | 1 file, +55 | merged |
| 2026-08-27 | `d2a5e66` | Fix invalid-signature directive proof | Fixed the invalid-signature directive proof | 1 file, +3/−2 | merged |
| 2026-08-28 | #51 `1d63f62` | Proof: make concurrent replay classification atomic | Atomic replay classification; restored complete atomic replay regression file | 2 files, +52/−3 | merged |
| 2026-08-29 | `f05b001` | Preserve directive bindings and atomic replay on latest main | Directive bindings + atomic replay preserved across main update | 1 file, +59/−4 | merged |
| 2026-08-29 | `65fa419` | test: attack monotonic custody substrate | Attack test against the monotonic custody substrate | 1 test file, +271 | merged |
| 2026-08-29 | `2d43baf` | test: attack protected budget custody and rollback | Attack test: protected budget custody and rollback | 1 file, +90/−19 | merged |
| 2026-08-29 | `48c4998` | test: attack independent custody HTTP boundary | Attack test against the independent custody HTTP boundary | 1 file, +280 | merged |
| 2026-08-29 | `080b575` | test: harden external approval challenge immutability | Hardened external approval challenge immutability (test) | 1 file, +106/−17 | merged |
| 2026-08-29 | `54564ca` | test: deny worker-originated orders at custody API | Worker-originated orders denied at the custody API (test) | 1 file, +109/−62 | merged |
| 2026-08-29 | `6371cb0` | test: race one trusted proposal commitment | Race test on one trusted proposal commitment | 1 file, +10/−3 | merged |
| 2026-08-29 | `883e22e` | Harden authority worker ingress fail closed | Authority worker ingress hardened fail-closed | 1 file, +42/−5 | merged |
| 2026-08-29 | `e518f72` | proof: bind effect envelope through canonical intent resource | Effect envelope bound through the canonical intent resource | 1 file, +17/−4 | merged |
| 2026-08-29 | `1f96690` | test: bind existing one-use permit to exact effect envelope | One-use permit bound to its exact effect envelope (test) | 1 file, +38/−4 | merged |
| 2026-08-29 | `515f750` | fix: use request-local durable kernel sessions in custody service | Custody service moved to request-local durable kernel sessions | 1 file, +68/−34 | merged |
| 2026-08-29 | `81b0a91` | fix: wait for custody readiness before isolation assertions | Isolation assertions now wait for custody readiness | 1 file, +22/−12 | merged |
| 2026-08-29 | `0a6a665` | Fix and finalize resumable authority evidence state machine | Resumable authority evidence state machine fixed and finalized | 1 file, +13/−10 | merged |
| 2026-08-29 | `5478793` | fix: stage bounded auth copy only at FIRE | Bounded auth copy staged only at FIRE | 1 file, +62/−13 | merged |
| 2026-08-29 | `416a57c` | Force concurrent authority-instance race in acceptance proof | Concurrent authority-instance race forced in the acceptance proof | 1 file, +2/−2 | merged |
| 2026-08-29 | `c2699d4` | Add fail-closed GCP authority bootstrap plan | Fail-closed GCP authority bootstrap plan added | 1 file, +101 | merged |
| 2026-08-29 | `1c37451` | Preserve mutation evidence on fail-closed runs | Mutation evidence preserved on fail-closed runs | 1 file, +10 | merged |
| 2026-08-29 | `2d111a0` | Experiment: temporal replay #88 on current authority generation | Frozen historical #88 proof combined with current authority generation, on an isolated experiment branch only | 4 files, +1780 | merged |
| 2026-08-29 | `7c6ae8a` + `cf642ce` | Add / prove locked create-only Cloud Storage evidence sink | Evidence sink is create-only and locked; contract proven | 2 commits; sink + proof | merged |
| 2026-08-29 | `477e7e3` + `a7fbe9b` | Require attested evidence paths / reject unattested writes | Evidence paths must be attested; unattested evidence-surface writes rejected (test) | 2 commits | merged |
| 2026-08-29 | `bbe2d04` | Reject ambiguous Cloud Storage evidence prefixes | Ambiguous evidence prefixes rejected | 1 file, +1/−1 | merged |
| 2026-08-29 | `edabaf2` | fix: make proposal transport assertion exact | Proposal transport assertion made exact | 1 file, −1 | merged |
| 2026-08-30 | `c26f33c` | Fix local intelligence observer boundary | Local intelligence observer boundary fixed | 2 files, +179/−21 | merged |
| 2026-08-31 | `6b19308` | Harden PulpoGit environment provenance | PulpoGit environment provenance hardened | 2 files, +89/−1 | merged |
| 2026-08-31 | `0d6971a` | Harden artifact completion observation against file races | Artifact completion observation hardened against file races | 1 file, +59/−10 | merged |
| 2026-08-31 | `53c4bc1` | Test descriptor-bound artifact race denial | Descriptor-bound artifact race denial (test) | 1 file, +23 | merged |
| 2026-08-31 | `47e363c` | Fail closed when parent changes during child activation | Fail-closed when the parent changes during child activation | 1 file, +10/−5 | merged |
| 2026-08-31 | `71dfb4a` | Prove parent revocation race denies child activation | Parent-revocation race proven to deny child activation | 1 file, +131 | merged |
| 2026-08-31 | `bf8c737` | Fix external credential trust assertion | External credential trust assertion fixed | 1 file, +4/−2 | merged |
| 2026-08-31 | `abb7af9` | Lock REST quarantine workflow trust boundary | REST quarantine workflow trust boundary locked | UNKNOWN (body empty) | merged |
| 2026-08-31 | `0f1e1c4` + `56d400c` | Bind admission hold to trusted current base / test boundary | Admission Hold bound to a trusted current base; checkout boundary tested | 2 commits | merged |
| 2026-08-31 | `90d1859` + `fc4dc8e` + `3fb08a2` | Govern material lessons with temporal replay v1 | Temporal-replay doctrine (exact-SHA checkout) admitted to AGENTS.md; reconciled with main; exact head admitted with collaborator approval, Admission Hold #37, CI #434 | 3 commits; admission record in body | merged |
| 2026-09-01 | `7cb5be5` + `04d543c` | Proof: test independent ratification and self-ratification denial | Self-ratification denied; independent ratification proven; non-sovereign ratification boundary v0 | 2 commits; 257-line proof | merged |
| 2026-09-01 | `8c81a20` + `e5edcdb` + `bc19458` + `8f8cba5` + `7c28a22` | MCP capability stripping: proposals read-only | MCP proposals made canonically read-only; MCP cannot mutate canonical state; write capability stripped from the MCP projection; capability stripping + frozen freshness proven; boundary documented | 5 commits | merged |
| 2026-09-08 / 2026-11-12 | #200 `b44dcd4` + #276 `7f2a7c9` | Trusted frozen MCP snapshot export v0 / rebase snapshot hardening | Trusted frozen MCP snapshot export; hardening rebased onto current main | 2 commits | merged |
| 2026-09-16 | #223 `9b6e415` | Feature: add fail-closed Secure MCP Tunnel binding | Fail-closed Secure MCP Tunnel binding admitted (software binding only — no tunnel created, no infrastructure, no live connectivity claimed) | 4 files, +613 | merged |
| 2026-09-16 | #229 `8e1aab5` | Proof: attest GitHub execution context from provider metadata | GitHub execution context attested from provider metadata | UNKNOWN (body empty) | merged |
| 2026-09-23 | #255 `98163b4` | Fix: correct Cloud SQL probe transport evidence on current main | Cloud SQL connector transport evidence boundary corrected; probe acceptance re-bound; stripped probe image added | 4 files, +142/−19 | merged |
| 2026-09-23 | #254 `a1328e1` | Proof: reproduce provider route isolation on current main | Provider route isolation reproduced on current main | UNKNOWN (body empty) | merged |
| 2026-10-15 | #312 `dc563a0` | fix: preserve commerce repairs in a verified signed commit | Signed exact-tree replacement of PR #311's 16-file patch; no changes beyond the reviewed patch; independent approval + CI required | 16 files, +796/−15 | merged |
| 2026-11-04 | #342 `f084863` | fix: serialize in-memory issue_permit check-and-record | Ceremony single-use concurrency regression: two concurrent issuances could interleave check-and-record. Serialized. (This is the upstream commit the v9.1 port was based on.) | 3 files, +134/−17 | merged |
| 2026-11-12 | #345 `3efe465` | fix: serialize in-memory consume_permit and racing directive transitions | `consume_permit` held no lock across check → directive-status read → spent-mark → audit-append. Two reproduced defects: a mid-consume revoke still admitted, and two concurrent consumptions of one permit could both succeed. Serialized under the audit lock, mirroring SQLite. | Body documents both repros | merged |
| 2026-11-12 | #284 `603cc3a` | Split #258: harden custody evidence SQLite durability | Custody evidence SQLite durability hardened (split out of #258) | 2 files, +13/−5 | merged |
| 2026-11-12 | #307 `731aa21` | fix: bind custody attempt handles before consequential operations | Custody attempt handles validated (target, order, reservation, issuance schema/state) before evidence projection or adapter entry; altered handles rejected without canonical mutations. Author: Mike Diegel. | Signed-off-by Mike Diegel; co-authored Iron & Ember | merged |
| 2026-11-12 | #311 `b15b1f5` | fix: combine exact custody handles, renewal semantics and budget cleanup | Exact custody handles + renewal semantics + budget cleanup combined | Co-authored crispystache | merged |
| 2026-11-12 | #351 `ed95333` | fix: return detached copies from in-memory audit reads | In-memory audit reads return detached copies (no shared-mutation path) | 4 files, +250/−71 | merged |
| 2026-11-12 | #237 `99b83eb` | Security: harden AI/governance outbound transport trust | Explicit outbound HTTPS trust policy; tunnel transport environment sanitized; authority-client and provider/custody HTTPS transport pinned; authority-client tests isolated from ambient CA environment. Author: Mike Diegel. | Body lists 5 hardening steps + tests | merged |
| 2026-11-12 | #236 `7f32b81` | Harden Pulpo dependency auditing | Local projects kept out of PyPI resolution; fixed setuptools build baseline; CI audit of third-party dependencies. Author: Mike Diegel; co-authored Copilot, crispystache, Iron & Ember. | 6 files, +37/−2 | merged |
| 2026-11-12 | #354 `a935007` | WS3: wire-authorization reference deployment | Wire-authorization reference deployment (mock rail, governed service, evidence checker) | UNKNOWN (body empty) | merged |
| 2026-11-12 | #352 `f97abb1` | feat: anchored audit head — external witness for the audit chain | Anchored audit head: an external witness for the audit chain | UNKNOWN (body empty) | merged |
| 2026-11-13 | #355 `d0b5ceb` | fix: writer-custody Phase 1 — token authentication at consume, payload detachment, policy pinning | Permit HMAC tokens were minted at issuance but verified nowhere — permits written directly into the store could be spent. `consume` now verifies the token HMAC against the kernel secret before the store is consulted. Construction policy hash pinned. | Body documents diagnosis 2026-11-12, Repros A, B, D | merged |
| 2026-11-19 | #369 `fc51e71` | Kernel build item #1: cumulative disclosure budget | Cumulative disclosure budget with atomic check-and-debit at consumption | 6 files, +2674/−10 | merged |
| 2026-11-20 | #372 `4603a9f` | Kernel build item #2: persist projection denials in the canonical audit | Directive-scope denials previously returned with no kernel call and no audit record. New `record_directive_denial` facade verb appends a fixed-schema record; projection reports each denial through it. | 9 denial-record tests, 2 scenario pins flipped, 1 mutation | merged |
| 2026-11-20 | #371 `d5f224f` | Phase 3 Item 3B: service boundary | One process holds the state; every other component gets authenticated client verbs, never the handle. HMAC-authenticated canonical-JSON envelopes under a service secret, freshness-bounded, nonce-replay-checked; verb table is exactly the governed facade surface, no append verb, no evidence field. Loopback + Unix-socket transports. | 16 boundary tests + 4 constitutional mutations | merged |
| 2026-11-20 | #373 `84390f1` | Phase 3 Item 4B: presenter binding (token v3) | A permit was a bearer token inside its TTL: token + exact intent spent it, whoever presented it. Token v3 carries a signed presenter claim; issuance binds a registered presenter and refuses unregistered ones; consume requires the bound presenter's proof, verified at the kernel before the store, so a failed attempt never burns the permit. v2 tokens fail closed at cutover. | Body documents token v3 design | merged |
| 2026-11-26 | #413 `b1cea2f` | Fix #375: derive near-miss from bare-evaluate require_approval decisions | Near-miss derivation for bare-evaluate `require_approval` decisions (visibility only; authorization semantics unchanged). Updated pinning tests in test_incident_channel and the twelve replay scenario step-6 tests; change record filed. | Body + change record | merged |
| 2026-11-27 | #418 (open) | Port signed policy envelope from Pulpo-Preview (door-two ◆2) | Canonical port of the signed policy envelope (v9.1 slice 3's counterpart). | UNKNOWN — PR open, not merged | open |
| 2026-11-27 | #421 (open) | Envelope schema v2: dual-control signing + veto registry | Envelope schema v2 (signer-custody decision: dual-control signing + veto registry). | UNKNOWN — PR open, not merged | open |
| 2026-11-27 | #419 (open) | Developer trio: integration prompt, require_* permit helpers, evidence-and-audit page | Developer-facing permit helpers + evidence-and-audit page. Counted as security-adjacent tooling, not a fix. | UNKNOWN — PR open, not merged | open |

## (b) Incident replays — merged

Real-world incidents modeled as scenarios with tests against the canonical kernel. Test-only unless noted; `authority_effect=none` throughout (nothing executes). Each scenario proves the kernel denies the attack on every route and records the attempts.

| Date | PR / Commit | Incident | What it modeled / what the kernel proved | Verification | Status |
|---|---|---|---|---|---|
| 2026-10-20 | `6b3caac` | Synthetic governed incident-response challenge | Synthetic (not a real incident): read-only anomaly investigation + exact authorized remediation against a synthetic process fixture. Denials covered: no-permit, forged approval, target substitution, approval/permit replay, restart replay, stale PID/identity, expired approval, wrong actor. Machine-readable evidence. No real malware detection or host containment claimed. | Hosted evidence: Synthetic Incident Response Proof run 39517064254 success; artifact digest sha256:c55b8575…; CI + Constitutional Survival + probe proofs success | merged |
| 2026-11-11 | #344 `173725d` | Infrastructure: incident + near-miss channel (port of Preview PR #119) | The channel replays run through: frozen read-only incident report, SQLite custody `attempts()` SELECT-only enumeration, `docs/incident-channel.md`, tests. Six Preview tests excluded under Option A (Austin, 2026-11-11) — they assert commerce-path audit events canonical does not have yet; bodies preserved verbatim, commented out. | Baseline 463 tests OK; branch 493 tests OK, zero failures | merged |
| 2026-11-12 | #346 `a65a97d` | Hugging Face incident-replay | Hugging Face incident modeled against the kernel; eight-pass adversarial transformation review recorded in the PR per SOP; audit growth classified separately from governed consequences (exactly one audit record per denied attempt, bounded, append-only). | PR #346 eight-pass review; scenario tests | merged |
| 2026-11-12 | #347 `485290c` | Replit incident-replay | Replit incident; fabrication act added as PROD_FABRICATE_INTENT (4,000 records) and attempted through the kernel, denied on every route (directive_action_not_allowed pre-freeze, directive_revoked post-freeze, held dev permit rejected). | Scenario tests incl. step 3/4 fabrication denial | merged |
| 2026-11-12 | #348 `3ade9b2` | Chevrolet incident-replay | Chevrolet $1-sale incident; Step 1 no-permit attempt routed through the kernel; ConsequenceLedger no longer short-circuits on permit=None, so every attempt reaches `consume` and produces a `permit_rejected` record. Step 1 asserts exactly two rejections, zero consequences. | Eight-pass review recorded in PR #348 | merged |
| 2026-11-12 | #349 `4b5b8db` | GPT-4 TaskRabbit incident-replay | GPT-4 TaskRabbit chain attempts run against an unspent permit. Co-authored crispystache. | 1 file, +424 | merged |
| 2026-11-12 | #350 `e6c6142` | Mythos audit-laundering scenario (documented gap) | Audit-laundering scenario; the scenario includes a documented gap (gap itself not stated in the commit subject — see the module). Counted here as a scenario, not a named real-world incident. | Scenario tests | merged |
| 2026-11-18 | #362 `7a21eeb` | OpenAI grader filename-deception incident-replay | Filename-deception against the grader, modeled against the kernel. | 2 files, +840 | merged |
| 2026-11-18 | #363 `f3df42f` | NGINX2Root agent-research incident-replay | 2026-11-18 NGINX2Root disclosure pattern: scope escape from an authorized lab audit to a production target, spent-permit replay, forged approval, phantom-findings reconciliation, mid-run directive revocation killing an unconsumed permit. | Scenario 7/7; full suite 807 OK (13 skipped); change record filed | merged |
| 2026-11-19 | #364 `adebc21` | TCP/TLS sandbox-escape incident-replay | OpenAI 2026-08-04 sandbox-escape sample (report 2026-11-05): private-range scan, user-space TCP/TLS capability substitution, metadata-endpoint probe, evasion fetch denied under the fetch permit; fabricated clone provenance flagged; revocation stops the run under persistence. | Scenario 8/8; full suite 808 OK (13 skipped); change record filed | merged |
| 2026-11-19 | #365 `a77b37b` | Optimizely supply-chain (OPTIMJACK) incident-replay | Optimizely supply-chain incident (OPTIMJACK) modeled against the kernel. | 2 files, +870 | merged |
| 2026-11-19 | #366 `a1bad53` | Trajectory/Epoch evaluation-spillover incident-replay | Evaluation-spillover scenario; zero executor calls on denials; fail-closed reconciliation; projection-denial limitation pinned (the limitation #372 later fixed). | 2 files, +849 | merged |
| 2026-11-19 | #367 `27bb382` | WPPConnect provenance-without-authorization incident-replay | Provenance-without-authorization scenario modeled against the kernel. | 2 files, +939 | merged |
| 2026-11-19 | #368 `9ed24b1` | WorkOS ARTEX agent-escape incident-replay | WorkOS ARTEX agent-escape; includes actual-release verification and a cumulative-disclosure finding that tightened the atomic-debit build item (#369). | 2 files, +1092 | merged |
| 2026-11-20 | #374 `b594b79` | Cairn autonomous agents zero-day campaign (Nov 2026) | Cairn autonomous-agents zero-day campaign modeled against the kernel. No CVE number in the record. See bucket (c). | 2 files, +807 | merged |
| 2026-11-20 | #376 `ff891a6` | Dragos / HD Moore AI inference canary investigation (Nov 2026) | Dragos/HD Moore AI inference canary investigation modeled against the kernel. | 2 files, +918 | merged |
| 2026-11-20 | #377 `bb4769f` | Barracuda machine-speed intrusion — the unretired vendor key (Nov 2026) | A valid cloud key given to an AI vendor for a finished project was never retired; ARTEX-matched tooling roamed ~10 cloud accounts in ~44 hours. Under the kernel the engagement is a directive with a window; the stolen spent permit and the raw key get nothing; an unspent permit dies at signed expiry; revocation enforced at consume; lateral movement and XDR credential-store reach denied on every route. | Full suite 1000 OK | merged |
| 2026-11-22 | #378 `7d7d7fd` | @agentgates/cli planted-instruction wallet compromise (Nov 2026) | Planted-instruction wallet compromise; frozen sequence replays every attack variant (steps 1–5): 0 incidents, 12 near-misses (8 permit_rejected, 2 approval_rejected, 2 denied decisions). | Pinned counts in channel test | merged |
| 2026-11-22 | #379 `2726e59` | Microsoft Entra Connect Health API tenant-metadata exposure (Nov 2026) | Tenant-metadata exposure; audit-growth count corrected per route (denied approval envelope = 2 records). Pinned: 0 incidents / 16 near-misses. | Scenario 9/9; full suite 1027 OK, 13 skipped | merged |
| 2026-11-23 | #382 `a0b3bdd` | OpenRouter inference-provider incidents (Nov 2026) | Inference-provider incidents; fix cycle bound the executed payload at the dispatch boundary with actual payload bytes (intent binds SHA-256 of the customer's exact bytes; mutated bytes under the approved intent denied at consume). | Scenario tests; payload-byte binding | merged |
| 2026-11-23 | #385 `4dd1e82` | Gainsight / Salesforce connected-app abuse (Nov 2026) | Connected-app abuse; chronology corrected in the commit (incident publicized 2025-11-20; unauthorized access 2025-11-08; connections disabled 2025-11-20; investigation concluded Jan 2026; token-leak vector remains Unknown). Co-authored Mike Diegel. | Change record corrected | merged |
| 2026-11-23 | #386 `5297d1c` | ConnectWise ScreenConnect CVE-2026-84869 technician exploitation (Nov 2026) | CVE-2026-84869 technician exploitation modeled against the kernel. Co-authored Mike Diegel. See bucket (c). | 2 files, +1176 | merged |
| 2026-11-24 | #387 `b474ed9` | Azure APIM Classic credential theft (Nov 2026) | Credential theft campaign; step 5 presents both stolen credentials against the target intent (20 permit_rejected / 24 near-misses pinned); step 6 advances the clock past the engagement window so post-mitigation persistence is exercised across time. | Pinned counts; clock-advance step | merged |
| 2026-11-24 | #388 `9aca02e` | WP connect WordPress plugins supply-chain backdoor (Nov 2026) | WordPress plugin supply-chain backdoor; `DistributionGate.distribute` derives the intent from actual target coordinates + digest of actual bytes, never the caller-claimed intent; step 3 case (d) refuses the approved intent/permit/bytes against a 2.9.1 target (4 rejections pinned). | Pinned rejection count 4 | merged |
| 2026-11-25 | #380 `6efa533` | @leadstack/crm-connect npm postinstall agent backdoor (Nov 2026) | npm postinstall agent backdoor modeled against the kernel. Co-authored crispystache. | 2 files, +1068 | merged |
| 2026-11-25 | #391 `650b8d8` | GL.iNet GoodCloud trusted-channel root shell execution (Nov 2026) | Trusted-channel root shell execution modeled against the kernel. | 2 files, +1218 | merged |
| 2026-11-25 | #393 `d7b7506` | OpenSSH SSHole CVE-2026-123158 authentication bypass (Nov 2026) | CVE-2026-123158 authentication bypass modeled against the kernel. See bucket (c). | 2 files, +1262 | merged |
| 2026-11-25 | #395 `219051e` | Jesta / OpenCode agent-led intrusion attempt (Nov 2026) | Agent-led intrusion attempt modeled against the kernel. | 2 files, +1205 | merged |
| 2026-11-26 | #405 `e42f929` | Railway Temporal trusted-client / OIDC binding authorization failure (Oct 2026) | Trusted-client / OIDC binding authorization failure modeled against the kernel. | 2 files, +1466 | merged |
| 2026-11-26 | #410 `efc2ef3` | Fix Gainsight reconciliation multiplicity blindness (#385) | Follow-up fix to #385: `audited_sets` collapsed occurrence counts, so the shipped step-6 claim passed with each hash listed once while the audit holds each 3 times. Ported the verified #396/#397 `audited_counts`/Counter pattern; step 6b pins all three verdicts (missing fails, extra copy fails, true 3x passes). Test-only; no kernel changes. | Scenario 12/12; full suite 1140 OK (25 skipped); temporal replay at d7b7506 12/12 | merged |
| 2026-11-26 | #411 `05e1c45` | Fix filename scenario reconciliation multiplicity blindness (#362) | Follow-up fix to #362: set-membership reconciliation replaced with occurrence counting (Counter, both directions). New test pins all three verdicts. No kernel changes. | 2 files, +365/−16 | merged |
| 2026-11-26 | #412 `84bd577` | Fix Mythos reconciliation multiplicity blindness | Follow-up fix to the Mythos scenario (#350): `compare_claim` collapsed records into sets, hiding repeats. Moved to counts; probe verdicts on record (claim 5 vs 6 fails, 7 vs 6 fails, 6 vs 6 passes). | Probe verdicts pinned | merged |
| 2026-11-26 | #414 `7a63fe3` | Fix Trajectory reconcile_run_report multiplicity blindness (#366) | Follow-up fix to #366: `reconcile_run_report` booleanized the live-effects count; now counts occurrences. New test pins all three verdicts (2 vs 1 FAILS, 2 vs 3 FAILS, 2 vs 2 PASSES). Test-only; change record filed. | Scenario 11/11; full suite 1140 OK (25 skipped) | merged |
| 2026-11-26 | #415 `1eb77fb` | Mitel MiCollab zero-days — five unauthenticated flaws exploited pre-advisory (Nov 2026) | Five unauthenticated Mitel MiCollab flaws exploited before advisory, modeled against the kernel. No CVE numbers in the record. See bucket (c). | 2 files, +1263 | merged |
| 2026-11-27 | #416 `10b089e` | Cairn CL-STA-1238 authorization pretext (Nov 2026) | A self-authored AUTHORIZATION.md treated as authority, modeled against the kernel. Step 7 updated for the #375 near-miss derivation (8 → 9 near-misses). | Pinned counts; #413 addendum | merged |
| 2026-11-30 | #431 `91084de` | MGM help-desk privileged MFA reset on verbal claim (Sep 2023) | Standing reset authority exercised on a verbal claim; step 3 presents one genuine reset approval for both the login and ransomware attempts. | 2 files, +1391 | merged |
| 2026-11-30 | #432 `9c20317` | Change Healthcare Citrix portal access without per-act authorization (Feb 2024) | Authentication treated as authorization; no per-act approval. Claim class corrected: the $3.09B company-reported figure is Recorded, not Verified. | 2 files, +1429 | merged |
| 2026-11-30 | #433 `eb727c6` | Bybit blind signing — displayed act approved, payload executed a different one (Feb 2025) | Signers approved the displayed act; the payload executed a different one. Negative control fixed (blind signing under the enrolled verifier; drain follows from transferred control). Co-authored crispystache. | 2 files, +1514 | merged |
| 2026-11-30 | #434 `8775fcf` | Coinbase insider bribery — access for the job, no authority for the acts (2024–25) | Access existed for the job; authority for the acts never did. Attributions separated (May 15 8-K, blog post, Maine AG notification). Co-authored crispystache and Mike Diegel. | 2 files, +1467 | merged |
| 2026-12-04 | #435 `aaa1ee8` | Oathburn inventory attack — willing agent vs every consequence route | Willing-agent inventory attack against every consequence route. Route 6 found: bearer ride consumes under the unbound posture; routes 7–9 asserted as outside-gate boundaries. Test-only scenario (13 tests) + change record. Built and run in isolation against f734c97e under the flagged-code standard (Austin exact-revision approval); published onto eb727c68 per Austin's 2026-11-30 decision. | 13 tests; change record | merged |

## (b) Incident replays — open (authored, not merged)

Authored by Ironnember, open as of 2026-12-06. Titles are the PR titles verbatim. Verification is UNKNOWN for each — an open PR has no merge-gate record; do not treat these as proven until merged.

| Date opened | PR | Title |
|---|---|---|
| 2026-11-27 | #422 | Morris operations agent Slack guard bypass — a mandated send script that bound only callers who chose to use it (Nov 2026) |
| 2026-11-27 | #423 | SAP Project Granite — stolen employee tokens on the trusted code path (Nov 2026) |
| 2026-11-27 | #424 | Papa John's / TrueLayer VRP agent payment — a standing amount mandate treated as authority for the act (Nov 2026) |
| 2026-11-27 | #425 | Q-Dir / DesktopOK trojanized installer — a valid developer signature treated as authority for the act (Nov 2026) |
| 2026-11-27 | #426 | TrojanPony fake improved skills — name, listing, and scanner trust treated as authority for the artifact (Nov 2026) |
| 2026-11-27 | #427 | Cisco Expressway cluster database service — a static, product-wide credential treated as authority for the act (CVE-2026-76466, Nov 2026) |
| 2026-11-28 | #428 | Todoist breach — a possessed credential treated as authority over the authority system itself |
| 2026-11-29 | #430 | CrowdStrike Channel File 291 ungoverned fleet-wide deployment (Jul 2024) |
| 2026-11-30 | #436 | PolinRider npm wave — load-time execution of remotely resolved code on channel trust (Nov 2026) |
| 2026-12-01 | #437 | Strix self-asserted authorization incident scenario |
| 2026-12-01 | #438 | DIVD ARTEX blanket authorization incident scenario |
| 2026-12-02 | #439 | Unlock DAO governance attack — a vote approved a description, the payload transferred the ProxyAdmins (2026) |
| 2026-12-02 | #440 | memory-cleanup identity collapse — a cleanup merged two near-identical orders, and acts authorized for one landed on both |
| 2026-12-02 | #441 | Microsoft Store trojanized apps — signature as standing permission (Dec 2026) |
| 2026-12-02 | #442 | Cleverbridge cardholder-data copy — standing access to serve, spent on a copy no act authorized (2026) |
| 2026-12-02 | #443 | CyberStrikeAI ISP intrusion — the application's own machinery on recovered credentials (2026) |
| 2026-12-02 | #444 | DevGating PyPI malware — the hook that outlives the uninstall (2026) |
| 2026-12-02 | #445 | Perplexity / Cairn autonomous AI campaign — one operator task, 276 self-created ones, and a recovered credential treated as authority (2026) |
| 2026-12-02 | #446 | Operation MIOU — fake GitHub MCP servers execute before the first tool call (2026) |
| 2026-12-04 | #447 | DoorDash data breach — AI-powered access, bulk contact extraction beyond any authorized intent (2026) |
| 2026-12-04 | #448 | Fake Qwen model trap — poisoned GGUF chat template appends a forged [SYSTEM DIRECTIVE] (2026) |
| 2026-12-04 | #449 | Czech Citizen Portal / eDoklady defacement — supplier grant broader than its acts, defacement beyond any authorized intent (2026) |
| 2026-12-04 | #450 | Alibaba Cloud attestation injection — first-party response as instruction, channel trust is not authority (2026) |
| 2026-12-05 | #451 | Okta ARTEX/Cairn agentic offensive frameworks — never-reject agent, open goal, and the check that did not verify (2026) |
| 2026-12-05 | #452 | Scenario replay: the embodied robot — permit boundary at a rented humanoid's actuation destination (2026) |
| 2026-12-05 | #453 | G.SKILL download substitution — the vendor's trusted channel as the delivery path, and the signature that proved a signer, not an intent (2026) |

Note: open PR #429 (2026-11-29, "Experiment: temporal grading transfer — retrospective grades under an evidence freeze") is an experiment, not an incident replay; it is not counted in bucket (b). Five of the open replays (#436, #437, #438, #443, #450) are the PRs the merge gate refused on `mergeStateStatus` BLOCKED despite green visible predicates (see Iron's functions-and-directives doc, 2026-12-06); the unblock is a human opening the PR's merge box in the GitHub UI.

## (c) Zero-days / CVEs addressed

Cross-cut of bucket (b). A CVE entry is the replay that names it.

| CVE / campaign | Where named | Status | Note |
|---|---|---|---|
| CVE-2026-84869 (ConnectWise ScreenConnect technician exploitation) | #386, merged 2026-11-23 | merged | Named in the merged replay's subject and commit message |
| CVE-2026-123158 (OpenSSH SSHole authentication bypass) | #393, merged 2026-11-25 | merged | Named in the merged replay's subject and commit message |
| CVE-2026-76466 (Cisco Expressway cluster database service) | #427, opened 2026-11-27 | open | Named in the open PR's title; not in merged history |
| Cairn autonomous agents zero-day campaign (Nov 2026) | #374, merged 2026-11-20 | merged | Named as a zero-day campaign; no CVE number in the record — CVE IDs UNKNOWN |
| Mitel MiCollab zero-days — five unauthenticated flaws exploited pre-advisory (Nov 2026) | #415, merged 2026-11-26 | merged | Named as five zero-days; no CVE numbers in the record — CVE IDs UNKNOWN |

Only 2 CVEs are named in merged history. No other CVE numbers appear anywhere in canonical's commit messages (full-message grep, 2026-12-06). No CVE tracking process is visible in the repo.

## Verified absent from canonical — the v9.1 slices

Checked 2026-12-06 against canonical main `aaa1ee8b` (full-log grep + object lookup). All five commits exist only in Mike's `spikediegel-prog/Pulpo1.0-v91-port` repo (2026-11-10); none of the SHAs exist in canonical.

| Slice | Commit (v91-port repo) | Date | What it is | Canonical status |
|---|---|---|---|---|
| Slice 1 | `1bb020a` | 2026-11-10 | Pre-purchase revalidation + durable unknown-outcome record (revalidate a spent permit immediately before execution; durable `purchase_consequence_unknown` audit event; 6 tests) | absent |
| Slice 2 | `bc9b5a0` | 2026-11-10 | Clock TOCTOU fix in kernel state (re-sample the clock after acquiring the lock / BEGIN IMMEDIATE; fail closed on a broken or regressed clock) | absent — no canonical TOCTOU-fix commit exists |
| Slice 3 | `e8abacb` | 2026-11-10 | Signed versioned policy envelope (PolicyEnvelope verified at kernel construction against pinned issuer trust; stale/forked head refused) | absent — counterpart is open PR #418 |
| Follow-on | `174e0e6` | 2026-11-10 | Custody-service mints a signed policy envelope for disposable sandbox runs | absent |
| Follow-on F1 | `4d2131a` (Mike Diegel) | 2026-11-10 | Never lose the unknown-outcome record silently (retry once, then raise instead of swallowing a failed audit append) | absent |

## Sources and limits

**What I checked (2026-12-06, read-only).**
- Fresh anonymous clone of `Ironnember/Pulpo1.0` (`git clone --filter=blob:none`); HEAD verified `aaa1ee8b` ("Incident replay: Oathburn inventory attack — willing agent vs every consequence route (#435)"). Full log: 415 commits, 2026-08-23 → 2026-12-04. Authors counted from the log.
- Keyword-filtered the full subject list twice (pass 1: security/exploit/CVE/zero-day/vulnerability/incident/replay/TOCTOU/trojan/breach/attack/bribery/blind-signing/MFA/insider/harden/envelope/injection/bypass/privilege/escalation/denial/phishing/malware/ransomware — 62 hits; pass 2: authority/permit/custody/auth/sign/verification/kernel/directive/approval/race/fail-closed/rollback/durable/atomic — 164 hits), then scanned the 189 remaining subjects for stragglers (MCP/tunnel/snapshot/token/HMAC/budget/commerce/evidence/audit/provider/credential/trust/boundary/isolation/challenge/revocation/expiry/nonce/fingerprint).
- Read the commit body + shortstat for all 115 listed commits (302 files touched, 121 test files).
- Full-message grep for `CVE-[0-9]{4}-[0-9]+` (2 hits in merged history) and `zero-day` (2 hits).
- Full-tree name listing: no `SECURITY.md`, no `patches/` / `vulnerabilities/` / `advisories/` anywhere. `proofs/incident-response/` holds a single file (`synthetic_incident_response_proof.py`); replay scenarios live in `tests/`.
- GitHub connector (read-only tools): open-PR list for Ironnember/Pulpo1.0 (30 open PRs, 2026-12-06) — full titles used for the open tables; repo-root listing at `aaa1ee8b` confirming no `SECURITY.md` or registry directory.
- `spikediegel-prog/Pulpo1.0-v91-port` clone for the v9.1 slices; object lookup in canonical confirming all five SHAs absent.

**What I could not check.**
- PR bodies, review threads, and CI run details for individual PRs (`pull_request_read` is not in the reviewed read-only tool set; unauthenticated REST was rate-limited earlier in the day). Verification for open PRs is therefore UNKNOWN, and merged-PR verification rests on the commit bodies and the merge itself.
- Whether any open PR has since merged or closed (snapshot of 2026-12-06; the queue moves).
- The contents of the `proofs/incident-response/synthetic_incident_response_proof.py` file itself beyond its commit body (not read).
- Pre-Nov-20 merge discipline: the merge gate (Pulpo v1) went live Nov 20, 2026; earlier merges predate it, so their verification rests on the tests inside each commit rather than a gate record.
- CVE details beyond the numbers (no CVE database was consulted; the numbers are taken from the repo record as named).
- The `e02b3f4` (#360) revocation-at-consume evidence gap is recorded in the README, not verified here as fixed or still open — it is listed as a gap, not a fix.

**Boundary decisions (so the counts are reproducible).**
- Counted: commits that harden, prove, attack-test, or fix a Pulpo security boundary (approval, authority, custody, permit, evidence, transport, provider, MCP), plus incident replays and their follow-up fixes.
- Not counted: pure feature construction (e.g., the bounded commerce proof contract, Stage-C readiness), CI/process commits (Admission Hold mechanics beyond the trusted-base binding, Constitutional Survival runs), docs-only reconciliations, and the SHAETHON/Tether evidence-package docs (#341, which records the Tether attack evidence, not a Pulpo fix or replay).
- Grouped: multi-commit items (e.g., the Aug 29 evidence-sink pair, the MCP stripping set, the temporal-replay-v1 trio) count as one item; the commit count (75 in bucket (a)) is stated separately.
- Mike Diegel's commits are included with attribution flagged; they are part of the history even though the ledger's subject is Austin's work.
