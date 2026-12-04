# Independent review — PSAT first real path (Preview branch)

Reviewer: independent reviewer (not the builder). Date: 2026-12-03.
Branch: `psat/first-real-direct-path`, commit `d3126a4`, base
`632333862ab521bf705216ee68aebc269a361761` (PR #175 merge).
Local review only: nothing pushed, no PR, no VM, no one contacted.
This file is an untracked review document in the branch working
tree; it is NOT part of commit `d3126a4` and does not modify the
branch.

## Verdict: APPROVE WITH CHANGES (minor, listed in §4)

The branch does what its note claims, the kernel integration is
real, and the tests reproduce. The changes asked for are: rebase
onto live main and re-pin, a kernel/policy identity check, and
either enforcing the pin or recording it as documentary. None of
them is a safety blocker; the two-store crash window and the
other gaps below are fail-closed and already recorded by the
builder.

## 1. What I checked

- Full diff `6323338..d3126a4`: 16 files, +2,405 lines, **0
  deletions, 0 modified files** (verified with
  `--diff-filter=M`, empty). The builder's "zero modifications"
  claim holds.
- `docs/psat-first-real-path.md`, `pulpo/psat/policy.py` and
  `pulpo/psat/node.py` in full, `pulpo/psat/fixture.py`,
  `tests/test_psat_direct_path.py`.
- `pulpo/kernel.py`: `GovernanceKernel.evaluate` (line 712),
  `consume` (line 1785), `verify_audit` — read, not modified.
- Wire primitives diffed against the PoC (`beta-poc-v1/psat/`):
  `canonical`, `crc32c`, `keys`, `flags`, `envelope`, `buffer`,
  `store`, `drift`, `artifact_store` are verbatim except a
  3-line port header and import-path changes. `node.py` /
  `policy.py` are the adapted modules, as claimed.
- Secret scan: no private key material, no committed secret.
  Kernel secret is `secrets.token_bytes(32)` fresh per test world
  (`fixture.py:71`); nonces are `secrets.token_hex(16)`.
- Simulated handler: the string `psat-poc-simulated-kernel-v1`
  appears nowhere in `pulpo/psat/`, the new test, or the note
  except as a statement that it does not exist there. Confirmed
  absent.

## 2. Tests re-run by me (PSAT venv, Python 3.12.3, pytest 9.2.0)

| Suite | Result |
|---|---|
| `tests/test_psat_direct_path.py` (new) | **19/19 passed** |
| `tests/test_kernel.py` + `tests/test_service_boundary.py` | **28/28 passed** |
| Total | **47/47 passed in 0.88 s** |

Counts match the builder's exactly. No existing test was edited
(verified by the diff: only additions).

## 3. Findings

### F1 — Kernel integration is real, not a wrapper (confirmed)

- Issuance: `policy.py:issue_permit` calls
  `self.kernel.evaluate(kernel_intent)` and refuses (ValueError,
  nothing issued) unless `decision.outcome == "allow"` and a
  permit token exists. A PSAT permit never exists without a live
  kernel permit behind it.
- Execution: `node.py:execute` re-runs `_authorize_local_permit`
  (registry + recompute + stored-kernel-intent match), then calls
  `self.kernel.consume(kernel_token, kernel_intent)`; a `False`
  refuses `kernel_permit` and nothing executes. `consume` itself
  (kernel.py:1785) verifies the token's authenticated claims,
  expiry, and intent binding, then spends once in kernel state.
  The second `consume` in the happy-path test returns `False`,
  and the kernel audit chain verifies.
- `DestinationNode` raises `TypeError` without a kernel or
  without a policy (`node.py`, `__init__`).

### F2 — Transcription is not trusted (confirmed)

`_authorize_local_permit` recomputes from the pinned table
(`recompute_intent`, keyed by sealed handler/version, artifact
name, sealed code hash), requires
`hash_obj(recomputed) == core["intent_hash"]` (sealed), then
requires `recomputed == envelope["_intent"]`. The F4 fix holds
on the wire path (`envelope.get(...) is None` → `body_parse`,
`node.py`).

### F3 — No double-spend found

Replay after execute refuses `replay` (PSAT store); a fresh wrap
reusing the spent permit_id refuses too; the kernel token's
second `consume` returns `False`. The kernel is the atomic guard
for concurrent executes: both would pass the PSAT pre-check, but
only the first `consume` succeeds. No tamper/expired/wrong-
destination path in the suite executes.

### F4 — Two-store crash window: CONFIRMED, fail-closed, low severity

Probed directly (script in /tmp, not in the repo): deliver, then
`execute` with `replay.spend` forced to raise between
`kernel.consume` and `replay.spend`. Result: the exception
propagates as a raw `RuntimeError` (not a named `Refusal`);
the kernel token is burned (re-`consume` → `False`); the PSAT
replay store is unspent; a retry of `execute` refuses
`kernel_permit`. So a crash in that window burns the permit and
executes nothing — fail-closed, no double execution, no
unauthorised execution. The builder recorded this gap; my probe
confirms both the window and its direction. Two small notes:
(a) the raw exception is unhandled — a real `ReplayStore.spend`
failure (e.g. SQLite error) would surface as an uncaught
exception rather than a named refusal; (b) the window is
unavoidable without a shared transaction between kernel state
and the PSAT store, which do not share one.

### F5 — Pin is recorded, not enforced (minor)

`KERNEL_COMMIT = "6323338..."` (`policy.py:66`) and
`HANDLER_VERSION = "1"` are constants, and `DestinationPolicy`
accepts `handler_id`, `handler_version`, and `kernel_commit`
as overridable constructor parameters. Probed: constructing a
policy with `handler_id="evil.Handler"`, `handler_version="99"`,
`kernel_commit="deadbeef"` is accepted silently. Nothing in the
code verifies the live `GovernanceKernel` code matches the
pinned commit, or that `HANDLER_VERSION` corresponds to any
attribute of the kernel (there is no such attribute; "1" aligns
with `Policy.version = 1` in the fixture, but that is not
checked). The pin works as a table key and a recorded fact, not
as a runtime check. For this first path that is acceptable if
stated, but it should not be described as enforced.

### F6 — DestinationNode does not check kernel/policy identity (minor)

Probed: constructing a `DestinationNode` with a kernel object
different from `policy.kernel` is accepted silently. Tokens are
minted on `policy.kernel` and consumed on `node.kernel`; with
different secrets the consume fails closed, so this is not an
authority hole, but it is a silent misconfiguration the
constructor could catch with one identity check.

### F7 — ABORT blocks the PSAT path; the kernel token alone remains spendable (low, noted)

Probed: ABORT after deliver, before execute → `execute`
refuses `permit_revoked`. The kernel token itself, if obtained
directly via the public `policy.kernel_permit()` accessor and
consumed against the kernel alone, still spends (`True`).
That accessor is only reachable by code holding the policy
object, and the PSAT path never reaches it post-ABORT — but the
token is not revoked in kernel state by `apply_abort`, only in
the PSAT registry/replay store. Worth a line in the note; not a
blocker for a test-node build.

### F8 — Second evidence log (judgment call, documented)

`pulpo/psat/node.py` adds an `EvidenceLog` (hash-chained PSAT
execution/refusal records) alongside the kernel audit chain.
The note states the kernel chain remains the one canonical
evidence source and the PSAT log is downstream-only. That is
the right classification under AGENTS.md ("do not add a second
… audit source"), but it depends on the classification being
honoured by anything that later reads PSAT evidence: if a
consumer ever treats a PSAT execution record as authority, the
two logs disagree about which is canonical. Keep the
downstream-only label attached to the PSAT log wherever it is
read, not just in the note.

### F9 — Base is stale; live main moved, including the pinned file (merge risk, not a code defect)

Live origin main (checked via GitHub API, read-only) is
`83fc1fbb`, 3 commits ahead of the base: `c04bbce` (Wire opt-in
GPU audit verification into GovernanceKernel), `3aaa5e0`
(GPU benchmark schema v4), `83fc1fbb` (PR #176 merge). The
branch's pinned file, `pulpo/kernel.py`, changed after the
base. The branch will need a rebase onto `83fc1fbb`, a re-pin
of `KERNEL_COMMIT`, and a re-run of the 47 tests; the GPU
wiring touches `evaluate`/`consume`'s neighbourhood, so the
re-run is not a formality. This is the one item that must
happen before a PR is merged, and it is a process step, not a
defect in the code as written.

### F10 — AGENTS.md compliance (checked)

The note carries the required change record (invariant,
authority, canonical mutations, success/adversarial evidence,
boundary, claim classification, legacy source, temporal
transfer — "no relevant historical checkpoint exists", stated
explicitly) and the 8-pass adversarial review with a
stop/continue decision. No second router/executor/ledger was
added beyond the F8 log discussed above; no human signing
credential is touched; no private authority material is in the
repo.

## 4. Changes asked for (minor)

1. **Rebase onto live main `83fc1fbb`, re-pin `KERNEL_COMMIT`
   to the new base, re-run all 47 tests.** (F9 — required
   before merge, not before push.)
2. **Add a kernel/policy identity check in `DestinationNode`
   `__init__`** — refuse if `policy.kernel is not kernel`.
   One check, prevents silent misconfiguration. (F6)
3. **Either enforce the pin or label it documentary**: remove
   or validate the `handler_id` / `handler_version` /
   `kernel_commit` overrides in `DestinationPolicy`, or state
   in `policy.py` and the note that the pin is a recorded
   constant/table key, not a runtime verification. (F5)
4. **Optional:** catch a failure of `ReplayStore.spend` in
   `execute()` after a successful `kernel.consume` and turn it
   into a named refusal/record, rather than letting a raw
   exception propagate — the permit is already burned at that
   point, so the handling is about evidence, not authority.
   (F4 note (a))

## 5. Not found / not in scope

- No replay, tamper, expiry, or transcription path that
  executes. No permit spendable twice. No secret committed.
- No mTLS transport in this branch (in-memory channel only) —
  already recorded by the builder; a live two-VM run is still
  the smallest next proof.
- No cold reproduction and no third-party check of this port —
  the v1.1 independent checks (25/25, 53/53) were of the PoC
  harness, not this port. This review is a code review, not a
  third independent check.

## 6. Claim classification

- Test counts (19/19 new, 28/28 existing, 47/47 total):
  **Verified** (re-run by me, same counts as the builder).
- "Kernel integration is real" (F1), "transcription not
  trusted" (F2), "no double-spend" (F3): **Verified** by code
  reading plus the passing suite and my probes.
- Crash window direction (F4), pin not enforced (F5),
  identity check missing (F6), ABORT/token note (F7):
  **Verified** by direct probe.
- "Safe to deploy / merge": **Unknown** until items 1–3 in §4
  are done and the rebase re-run passes; no Beta install has
  happened.
