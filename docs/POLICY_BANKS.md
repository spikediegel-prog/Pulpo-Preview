# Bank-Switching Policy Epochs (library)

C64 $01 banking / ROM overlay, classic-computing mine #4, Mike's
direction 2026-12-16. Library only (`pulpo/policy_banks.py`), unwired
from kernel/service/CLI/Control Center. Design record:
bank-switching-policy-epochs-design-2026-12-16 (goal files).

One address space — "the rules" — exactly one bank mapped. Bank =
immutable signed bundle (policy identity + pack manifest +
required-jurisdictions identity), identified by `bank_hash`. Three
counters never conflated: policy version (content lineage), bank
epoch (mapping counter, never reused), revocation generation
(shootdown). Slots enumerated LIVE/STAGING/PREVIOUS/QUARANTINE;
staging is shadow RAM, structurally unreadable as live (no read path
accepts a slot). Flip ceremony: prepare/verify → CAS flip intent →
barrier-flush → commit → generation bump + shootdown → readback.
Permits/approvals bound to old bank die at flip, no grandfathering.
Rollback re-maps previous content as new epoch with re-issued
envelope (version advances); chain never rewrites. Shadow pricing
`authority_effect: none`, sample capped.

Defaults used for Mike's §12 calls (defaults sheet 2026-12-16,
flagged in PR body): 4 slots, ≤8 retained manifests, ≤16 packs,
≤64 KiB manifest, 60-min staging TTL, 1000-intent shadow cap, 60 s
minimum between flips (rollback exempt, full ceremony), stop rules
unchanged (correctness absolute; flip p95 >250 ms c32 empty queue =
do-not-wire), library-first.

Gaps in every reading: manifest/flip records not canonical surface;
counter caller-owned (Austin's ownership call) so commit atomicity
is ordering discipline with UNKNOWN detection; pack-only epoch
advance unsupported (full ceremony); GROM cartridge not built.
