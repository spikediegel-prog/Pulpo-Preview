# Workspace-pointer blocks

TI-99/TMS9900 mechanism, Pulpo seat: the sixteen registers lived in a
RAM block located by the Workspace Pointer; `BLWP` swapped WP+PC and
saved the old context into the new workspace's R13–R15; `RTWP` reversed
it. Context switch was a pointer swap — no shared register file to
save, restore, or smear. Mike directed mining this mechanism
(2026-12-16); design record in the goal files
(`workspace-pointer-blocks-design-2026-12-16.md`).

## What this is

`pulpo/workspace_blocks.py`, library surface only, unwired from
kernel/service/CLI/Control Center. A governed job's context is a
fixed-size, hashable block: 16 named slots (R0–R15), canonical JSON,
SHA-256 over the whole block, ≤2 KiB cap (over-cap allocation refuses,
never truncates). One current-workspace pointer per lane; switching
jobs swaps the pointer. Spawn allocates a child block (R13 = parent
block hash, subset bounds/packs only, depth cap 8); return seals child
status, restores the exact parent, and revalidates it before its next
verb.

## Boundaries

- **Workspace ≠ authority.** The block carries references and hashes.
  R9 holds a permit *reference*; spending remains the canonical atomic
  consume. Cache the road, never authority.
- **The job never writes its own block.** It receives a read-only
  `JobView` with no write verbs. Sealed slots are immutable;
  gate-written slots change only through gate verbs, each write a new
  hash-chained block version.
- **Stale fails closed.** Policy hash/version or revocation-generation
  mismatch on switch-in/return refuses and reads UNKNOWN, never
  silently refreshed. Recovery is re-evaluate under current policy.
- **Forged and double-resume refuse.** Hash mismatch reads UNKNOWN;
  one workspace, one lane; terminal jobs never resume.
- **Crash reads UNKNOWN** until reconciled against audit chain +
  permit spent-state; never replayed into a double-spend.
- No canonical state is mutated by this library; it holds no kernel,
  state, or service reference (AST-tested import boundary).

## Stated gap: revocation generation

The counter library merged in PR #244 (`pulpo/pinned_hot_set.py`) is
still library-level over caller-owned storage, not canonical state.
This library takes the generation from a caller-supplied source and
states the gap in every reading. Until a canonical counter is wired,
revocation without a policy change may not stale a saved block —
policy identity is the only shootdown signal visible here. Canonical
counter ownership and the block schema as a canonical surface are
Austin-visible calls before either hardens.

## Beta measurement (2026-12-16, idle class)

Switch in+out pair ~13.0 µs, spawn+return ~68.6 µs, near-cap verify
~10.8 µs, naive save/restore+hash baseline ~11.6 µs (repeats 5).
Pointer swap is O(1) in job size; cost is hash verification, which is
the forgery check and cannot be cached away. The win is semantic —
anti-smearing, stale refusal, exact parent restore — at noise cost
beside a durable verb. Production switch frequency: Unknown.
