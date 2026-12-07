# PSAT clocks (G1) — monotonic freshness, and NTS not done

**Status: Partial — the step-back is closed by a monotonic
freshness discipline; authenticated time (NTS) is not done in
this step, for the reasons below.** Code: `pulpo/psat/clock.py`
(`ClockDiscipline`), `pulpo/psat/store.py` (`clock_state`
table), `pulpo/psat/node.py` (destination reads effective now),
`pulpo/psat/fixture.py` (discipline wired to destination +
kernel); tests: `tests/test_psat_clock.py` (8 tests). PSAT suite
78/78 after this item.

## The hole

Permit expiry was checked against the destination's raw wall
clock. Stepping that clock back re-validated an expired permit:
the PSAT gate (`policy.authorize` + the reference-expiry check)
and the kernel's own expiry check (`consume`, via the token's
signed expiry against `time.time_ns`) both read the stepped-back
time. Nonce/sequence freshness did not help: the attack
re-presents an unspent permit whose expiry has passed in true
time, with a fresh nonce — the nonce is fresh, the permit is
unspent, only the expiry check stands between it and execution,
and the step-back defeats that check.

## What closes it: the high-water mark

The destination reads **effective now = max(wall clock,
persisted high-water mark)** for every permit decision, and
the destination kernel reads the same disciplined clock:

- The mark is the highest wall time the destination has ever
  observed. It advances whenever the wall clock shows a later
  time and is persisted in the replay store (`clock_state`
  table, one row, monotonic by construction — the store itself
  refuses to move it backward). It never decreases, in memory
  or on disk.
- A step-back therefore cannot re-validate an expired permit:
  effective now stays at the mark. A step-forward only expires
  permits early (fail-closed). Every step-back is counted
  (`step_backs`, `last_step_back_ns`) as a drift signal.
- The mark is freshness state, not spend state: it is
  deliberately NOT covered by the spend-state anchor. A
  snapshot restore rolls it back with the DB — and that is
  safe, because the anchor check catches any restore that
  changes spend state and refuses everything, and permits are
  in-memory only, so a restart loses every live permit and no
  live permit can be re-validated via a rolled-back mark. A
  permit issued after the restart is stamped in the
  (possibly stepped-back) wall time and expires early against
  the mark, never late.
- A persist failure degrades the restart guarantee to the last
  persisted mark (counted in `persist_failures`); the
  in-process guarantee is unaffected, and a failed persist
  never fails a permit check by itself.

Tests prove it deterministically with an injected wall clock:
step-back after expiry cannot re-validate (PSAT gate AND the
kernel's direct `consume` both refuse); step-back before
expiry keeps a live permit valid and executing once;
step-forward expires early; the mark persists across a
reopen; mark advances do not disturb the anchor; the store
refuses to move the mark backward.

## What this is not

- **Not a second authority plane.** Time is a freshness
  signal, not authority. The discipline changes what "now"
  means for expiry checks; it does not grant, extend, or
  revive any permit, and the destination kernel's permit
  check still decides. The kernel's own expiry enforcement
  is unchanged — it just reads a disciplined clock.
- **Not authenticated time.** The mark proves the destination
  has *seen* a time, not that the time was true. See the
  bound below.
- **Issuance stamps are split, and that is safe.** The PSAT
  permit is stamped in raw wall time at issuance
  (`policy.issue_permit`); the kernel token minted behind it
  is stamped in disciplined time (the kernel reads the
  discipline). In normal operation the two agree to within
  milliseconds. Under any clock movement afterwards, each
  expiry can only die sooner against disciplined now, never
  later: disciplined now is always ≥ the wall clock, so a
  PSAT permit never lives past its wall-stamped expiry, and
  a kernel token never lives past its disciplined-stamped
  expiry. The effective validity is the min of the two, and
  the kernel is the backstop in the wrong-from-birth case.
  No policy change was needed; this paragraph is the record.

## Bounds

- **Wrong from birth (documented, pinned by test).** If the
  destination's wall clock was already wrong before the
  destination ever observed true time (fresh store, no mark
  yet), the mark starts at the wrong time and cannot detect
  it. The mechanism closes step-backs AFTER the destination
  has once observed true (or later) time. A test pins this
  boundary (`test_clock_wrong_from_birth_is_not_detected`)
  so nobody mistakes the mark for a time proof.
- **No live host-clock step was run.** Stepping a real host
  clock would break TLS certificate validity windows and
  Tailscale on the test machines. The mechanism is proven
  with an injected clock instead; a live step-back drill on
  a scratch host remains unrun.

## NTS — what was tried, what remains

**Tried in this step:**

- Python stdlib: no NTS client (NTP is not in the stdlib at
  all; `time` gives the local clock only).
- Installed packages on this VM: no `ntplib`, no NTS client
  library of any kind; no `chronyd` / `ntpd` /
  `systemd-timesyncd` binary visible, no chrony/ntp config.
- Reachability: NTS-KE (TCP 4460) to time.cloudflare.com IS
  reachable from this VM — the network path to a public NTS
  service exists.

**Why NTS was not built here:** an NTS client is RFC 8915 —
NTS key exchange over TLS with the NTS extension, then
NTS-secured NTP (AEAD, cookies, authenticator extension
fields). There is no vetted implementation available to this
build, so doing it would mean writing an unaudited
cryptographic protocol implementation from scratch, with no
local NTS test server to prove it against and no operator
decision on which time source the destination should trust
(Cloudflare's public service? the operator's own NTS server?
a pool?). A from-scratch NTS client that is wrong in a subtle
way is worse than no NTS client: it would *look* like
authenticated time while trusting whatever the network said.
Not sound in this step; not attempted.

**What remains for NTS:** (1) a vetted NTS client library or
an operator-configured system NTP daemon with NTS (chrony
with NTS, or systemd-timesyncd with NTS) on the destination
host — an operator infrastructure decision, not a PSAT code
change; (2) a decision on the trusted time source(s) and
what happens when they are unreachable (fail-closed on
expiry decisions is the only safe answer, and it needs
Mike's call on the availability cost); (3) a proof run
against a real NTS server showing an expired permit refused
under a stepped-back clock with NTS active. Until then, the
high-water mark is the mechanism, and "wrong from birth"
stays an open bound.

## Change record (repo AGENTS.md)

1. **Invariant / failure addressed:** G1 — the wall-clock
   step-back re-validating an expired permit, at both the
   PSAT gate and the kernel's own expiry check.
2. **Authority:** unchanged. The discipline changes the
   "now" input to expiry checks; it grants nothing, extends
   nothing, and cannot revive a permit. The kernel still
   decides.
3. **Canonical state mutations:** one new table,
   `clock_state`, in the PSAT replay store (freshness state,
   not spend state, not anchor-covered). No kernel state,
   permit registry, or ledger change.
4. **Evidence:** 8 new tests in `tests/test_psat_clock.py`
   (step-back after/before expiry, step-forward, restart
   persistence, anchor undisturbed, store monotonicity,
   memory-only discipline, wrong-from-birth bound); PSAT
   suite 78/78.
5. **Boundary the evidence does not prove:** wrong-from-birth
   (see above); no live host-clock step; NTS (see above);
   behavior under a durable kernel state backend is reasoned,
   not run — the fixture kernel is in-memory.
6. **Claim classification:** Verified (step-back closed for
   clocks that have once observed true time, in-process and
   across restart); Recorded (wrong-from-birth bound; NTS
   remaining).
7. **Legacy behavior source:** none.
8. **Temporal transfer:** no relevant historical checkpoint
   exists for clock discipline in this repo; no temporal
   replay was run.
