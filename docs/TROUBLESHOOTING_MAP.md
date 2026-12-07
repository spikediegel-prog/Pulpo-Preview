# Troubleshooting — subject map

**Checked:** 2026-12-06, on branch `docs/cleanup-index-2026-12-06`. **Finding:** the 2 files are different kinds of document, not duplicates. One is a living record, the other is a feature doc. Neither was superseded and neither was moved. This page is the one entry point per subject; the files below remain the records.

## Summary

Troubleshooting in Pulpo has two layers: the general living record of what broke, why, and how it was fixed; and the WSL troubleshooting center, a Control Center UI feature that presents nine bounded checks from existing owner exports.

## The files

| File | Date / status | What it covers |
|---|---|---|
| `TROUBLESHOOTING.md` | Living record, entries through 2026-11-28 (build #38) | What broke, why, and how it was fixed: Control Center network/netplan, gateway loss after apt upgrade, installer version-pin skew, icon cache, ISO build time, SSH/Tailscale/VM notes, GitHub and PR rules, test gate baseline (5 pre-existing environmental failures). Add dated entries as new issues are found. |
| `WSL_TROUBLESHOOTING.md` | Feature doc; decision: WSL validation and draft review only, no merge or production deployment | The WSL troubleshooting center: nine bounded checks (local UI runtime, service health, five owner-export sources, storage capacity, benchmark cleanup), preview/export of a frozen diagnostic report, required change record, eight-pass review. Service health stays Unknown without a live service-health contract. |

## Related

- `docs/control-center-evidence/wsl/wsl-troubleshooting/README.md` — the test evidence for the WSL troubleshooting center; it links back to `WSL_TROUBLESHOOTING.md`.
- The WSL guides (`docs/WSL_*.md`, 11 files) and the seven `wsl-*/` evidence subfolders are proposal 3 (unify the WSL material), out of scope here.

## Overlaps and conflicts

- `TROUBLESHOOTING.md` points to `WSL_TROUBLESHOOTING.md` for WSL-specific troubleshooting. That is a cross-reference, not duplication.
- **Stale address flag, not fixed here:** `TROUBLESHOOTING.md` lists the Dev VM Tailscale address as 100.127.211.25, which is recorded dead as of 2026-12-01 (the new Dev Tailscale setup had not been reported run). It also lists Beta Tailscale 100.78.139.41 in one place and 100.121.146.73 in a later entry; the later entry is the current one, the earlier is stale. Treat addresses in that file as historical and verify live before use. The file's content was not edited in this pass; the flag belongs to whoever next updates it.
- No other factual disagreement was found between the 2 files.
