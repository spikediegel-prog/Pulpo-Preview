# Note for Iron — next repo dive
Left 2026-12-19 by Mike/JARVIS. Read before grading.

## What Preview is for
Preview exists to test Austin's waiting PRs and fix them before
canonical. The ahead-count is that work, not drift. Measure harvest
by PRs proven in Preview and promoted, not commits moved.

## Cleanup already done (do not re-propose)
- 2026-12-07 Preview branch cleanup: 24 local + 18 merged remote
  branches deleted, then 10 more safe ones. Zero open PRs affected.
- Canonical's 326 branches and stale Ironnember repos were NOT
  touched — that is the B+E week 1 list, Austin/Mike yes per item.

## Receipts after your 2026-12-19 dive (pinned d9b365a8)
- Lane 1 Windows Hello: enrollment, biometric assertion,
  wrong-subject refusal PASSed live on Beta 2026-12-19.
- Lane 0: QR enrollment, step-up-gated second-operator enroll,
  same-code replay refusal PASSed live. Unenrolled-authorizing
  close-out unreported — do not claim Lane 0 fully closed.
- #276–#279 coachability queue merged after your pin; main 193b978.
- build47 crowned sole Beta 2026-12-18, reboot persistence proven,
  GNOME RDP owns 3389, xrdp not installed.
- Architeuthis: zero-page wired into decide (14.5µs mean, 100k
  hits/0 misses), v0.1.6. Lessons harvest, codename internal.

## Boundaries that still hold
- No live CA/OCSP/HSM/IdP/AD ceremony yet. Lanes off by default.
- Fujishita approvals withheld; freeze during Stage 0 closure.
- Preview description false ("not an installer") — week 1 fix.
- Harvest WebAuthn bottom-up (#248–#279 stack); installer carries
  bundle-gate fixes (#266–#269) or inherits build45 failure.

Claim, receipt, boundary.
