# PSAT repo update — PREPARED ONLY, NOT PUSHED

**Branch:** `psat/p3-transport`, local only. **Date:** 2026-12-04.
**Status: prepared only. NOT pushed. No GitHub write, no PR, no
merge, no contact with anyone.**

## What was prepared

An update to the private PSAT repo (`spikediegel-prog/PSAT`,
branch `main`, currently PoC v1.1 only at
`cff1e1ca8896ca5eda41cf4f4aa03001a81237d5`, 47 paths) bringing
it up to the Preview port. The file set, manifest, and proposed
commit message are staged at:

`~/workspace/psat-repo-update-2026-12-04/`

- `MANIFEST.md` — the full record: what the PSAT repo holds
  today, per-file classification, the required transformation,
  open decisions, source commits, and what was NOT done.
- `PROPOSED-COMMIT-MESSAGE.txt` — the commit message to use
  if/when Mike approves the push.
- `psat/` (19 files), `tests/` (9 files),
  `tests/psat_live/` (13 files), `docs/` (17 files),
  `artifacts/hello-agent-v1.json`, `pulpo-p3-reference/`
  (5 files, reference only) — byte-identical copies of the
  Preview branch files, md5-verified against the branch at
  `d1fc33c` (see manifest §5).

## What would be pushed (summary)

- The 19 ported `psat/` modules: 13 carried over from v1.1
  (no wire change — wire format, check order, refusal names
  exactly as in v1.1) plus 6 new ones (`clock.py`, `custody.py`,
  `mtls.py`, `p3_transport.py`, `relay.py`, `router.py`).
- The 9 ported test files (125 PSAT + 14 P3 = 139 passed),
  replacing-and-extending the PoC's single 24-test tamper
  battery (kept until coverage is confirmed one-to-one).
- The 3 live-run harnesses + plans + cert template.
- The 17 PSAT record docs as the evidence record.

## What must happen before any push (not done here)

1. **Import rewrite** (`pulpo.psat.` → `psat.`) — deliberately
   NOT done in staging: it is an unverified edit and must be
   done and re-run (expect 139 passed) in PSAT-repo layout
   before pushing.
2. **Open decisions for Mike** (manifest §4): P3 vendoring
   (recommend: vendor `pulpo/p3/` as `psat/p3/`), kernel
   dependency (the fork between "standalone transport" and
   "Preview's transport"), harness layout, keeping the PoC
   tamper battery, versioning (suggest v1.2, not v2.0 — no
   wire change).
3. **Mike's go-ahead.** The push itself is a separate step,
   not authorized by this preparation.

## Source commits

Preview branch `psat/p3-transport`, base `origin/main` `ae54e6d`
(PR #177 merged): the 17 commits `4ade526` … `d1fc33c` listed
in `docs/psat-cold-reproduction-2026-12-04.md` §1, plus the
item 10 commit (this note, the cold-reproduction note, and
`tests/psat_live/`).
