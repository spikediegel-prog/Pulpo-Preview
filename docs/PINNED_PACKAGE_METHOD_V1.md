# Pinned package method v1 — change record

Ported from the Enigma examination package method (2027-01-01), which was
built to an independent examiner's grading pattern: identity bound by
digest, internal manifest integrity, completeness reconciled against
actuals, residuals named, close-versus-test enforced.

## What

`scripts/pinned_package.py` — additive release packaging tool:

- Deterministic `tar.gz` (sorted members, fixed mtime/uid/gid/mode,
  gzip mtime 0): two builds of the same tree are byte-identical.
- Internal `MANIFEST.sha256` lists every file except itself; external
  manifest carries the archive SHA-256 and exact counts
  (listed + 1 = files in package).
- `identity.json` tuple: name, version, corpus identity, environment,
  counts, verdict, signer fields **empty** — a human signs the exact
  digest; unsigned means not released.
- `RESIDUALS.md` template inside every package: PASS_WITH_BOUNDARIES
  (tested, not closed) until residuals close by independent
  reproduction, not builder tests alone.
- Completeness reconciliation: an expected file set that disagrees with
  the actual tree (missing or unnamed files) refuses the build.
- Clean-extract verification runs on every build and standalone via
  `verify`: manifest checked against a fresh extract, tamper and
  unnamed files detected.
- Symlinks and empty sources refused; `__pycache__`/`.git` excluded.

## Required change record

1. **Invariant/failure addressed:** a release whose internal packing
   list disagrees with its contents (stale manifest) grades as failed
   packaging regardless of code quality; identity must bind by digest,
   never self-declared metadata.
2. **Authority:** unchanged. The tool packages and verifies only; it
   issues no permits, holds no signing credential, and cuts no release.
3. **Canonical state mutations:** none. No kernel, router, executor,
   ledger, or state backend is introduced or exposed.
4. **Evidence:** `tests/test_pinned_package.py`, 11 tests — determinism,
   exact counts, signer-empty identity, external manifest, residuals
   template, reconciliation refusals (missing/unnamed), tamper
   detection, empty/symlink refusal. Adversarial: altered file with
   untouched manifest fails verification; unnamed extra file fails.
5. **Boundary not proved:** no real Pulpo release cut with this tool
   yet; signing ceremony, release hosting, and examiner reproduction
   are outside it. Corpus numbers in any future package remain recorded
   claims unless corpora ship.
6. **Claim classification:** Verified (manifest/digest mechanics, tests
   at this commit); Proposed (adoption as the release process).
7. **Legacy source:** Enigma `build_package.py`/`finalize_package.py`
   method, reimplemented generically; no Enigma control path copied.
8. **Temporal transfer:** no relevant historical Pulpo checkpoint for
   release packaging exists; recorded explicitly, no temporal proof
   manufactured.
