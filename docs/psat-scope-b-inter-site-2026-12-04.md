# PSAT Scope B (inter-site) — BLOCKED: no genuine inter-site path exists

**Branch:** `psat/p3-transport`, local only. **Date checked:** 2026-12-04 ~12:55–13:00 MST.
**Verdict: BLOCKED. No Scope B run was performed. No Scope B claim is made.**

Scope B requires a separate, clearly labelled inter-site run (VPN/VLAN
path) with re-baselined latency/jitter and its own test run. That run
cannot happen yet: there is no inter-site path between the Dev VM and
Beta (or any second site) to run it over. This note records exactly
what was checked, so the blocker is a fact, not an assumption.

## 1. What the two machines actually share

Checked live on 2026-12-04 via SSH to both machines
(`~/workspace/ssh_vm.sh` for Dev, `~/workspace/ssh_beta_current.sh`
for Beta):

| | Dev (pulpdev) | Beta (spikediegel-virtualmachine) |
|---|---|---|
| LAN address | 172.19.150.54/20 (`eth0`) | 172.19.158.252/20 (`eth0`) |
| Subnet | 172.19.144.0/20 | 172.19.144.0/20 — the same /20 |
| Gateway | 172.19.144.1 | 172.19.144.1 — the same gateway |
| Tailscale | 100.107.104.92 | 100.73.132.13 |
| Other interfaces | `lo`, `tailscale0` only | `lo`, `tailscale0` only |

- Dev → Beta LAN path is **1 hop, 0.26 ms** (`tracepath`, two
  probes: 0.263 ms / 0.156 ms). Both VMs sit on the same host LAN
  behind the same gateway. The Scope A runs (mTLS 7/7, latency
  56/56, relay 4/4) already used this LAN path, directly addressed.
- **No VLAN anywhere:** no `vlan` interfaces on either machine
  (`ip link show type vlan` empty), netplan has only `eth0`,
  `nmcli` shows only `netplan-eth0`, `tailscale0`, `lo`.
- **No VPN configured on Dev:** `/etc/wireguard` does not exist,
  `/etc/ipsec.d` does not exist, `/etc/openvpn/client` and
  `/etc/openvpn/server` are empty package-skeleton directories
  (no `.conf` / `.ovpn` anywhere under `/etc/openvpn`), no VPN
  process is running. `openvpn.service` reports `active (exited)`
  — the stub service that exits when there are no configs, not a
  tunnel. Beta was not separately checked for VPN configs; it
  shares Dev's LAN and gateway, so a VPN on Beta alone would
  still not create an inter-site path to Dev.

## 2. Tailscale is NOT an inter-site path here — assessed honestly

Tailscale is already the management path (SSH), and it was
considered as a candidate Scope B data plane. It does not qualify:

- `tailscale status` on **both** ends shows the peer with `-`
  (no DERP relay): Dev ↔ Beta is a **direct WireGuard peer
  connection over the shared LAN**. The packets never leave the
  LAN and never cross a WAN.
- Running PSAT addressed to the Tailscale IPs (100.107.104.92 ↔
  100.73.132.13) would therefore measure **LAN traffic inside a
  WireGuard tunnel** — WireGuard encryption overhead on top of a
  0.26 ms LAN round trip. That is a different measurement from
  inter-site behaviour (separate WAN egress, real internet
  latency/jitter/loss, NAT traversal), and labelling it Scope B
  would be a mislabel.
- **No Tailscale run was performed and none is claimed.** The
  temptation to run one and call it inter-site is recorded here
  explicitly so a later reader does not do it by accident.

## 3. Other nodes are not a second site either

- `pulpo-os` (100.127.211.25) is **offline, last seen 3 days ago**,
  and is a VM on the same host — even if it were up it would be
  the same LAN, not a second site.
- `iron` (100.78.10.8) is on a different physical network and
  would be a genuine second site, but there is no PSAT receiver
  there, and reaching it would require contacting Iron — out of
  scope for this task (do not contact anyone). It is recorded as
  a possibility for Mike to decide, not as an available path.
- `muse-1` (100.115.162.29) is this sandbox's own node, relayed
  via `nyc` — not a PSAT endpoint.

## 4. What Scope B actually needs

1. A second physical site with its own WAN egress — e.g. Beta (or
   another node) moved to a different location/network, or a VPN
   tunnel from Dev/Beta to a remote site, or a PSAT receiver
   stood up on a remote machine (e.g. Iron's) with Mike's go-ahead.
2. The inter-site path verified as genuinely off-LAN first
   (multi-hop route, WAN latency an order of magnitude above the
   0.26 ms LAN RTT, no shared gateway/subnet).
3. A fresh run over that path: new CA/certs/keys, re-baselined
   latency/jitter (the LAN baseline is ~3.8 ms handshake,
   ~1.2 ms delivery, ~10.5 ms governed execute — see
   `docs/psat-latency-throughput-2026-12-04.md`), its own test
   run, its own log. Scope A numbers stay LAN-only until then.

## 5. Standing

- Scope A (LAN) remains as recorded: mTLS live PASS 7/7,
  latency/throughput PASS 56/56, relay live 4/4,
  deployment-isolation 4/4. None of those numbers is an
  inter-site result and none is presented as one.
- Scope B is **blocked on infrastructure, not on PSAT code**.
  Nothing in `pulpo/psat/` needs to change for Scope B; the
  transport is address-agnostic (hosts/ports are run arguments
  in the live harnesses). The blocker is purely that the second
  site does not exist yet.
