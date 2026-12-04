"""Live PSAT-over-P3 latency/throughput harness, mTLS edition.

Test-directory only; never installed. Modeled on live_mtls_run.py
(item 1), but the send plan is a measurement plan, not a
correctness battery:

* Beta (destination, node-b) serves ONE MTLSTCPReceiver on its LAN
  address (TLSv1.3, client cert required, fingerprint roster) and
  one destination world pinning FIVE artifacts: the real
  hello-agent (211 B) plus deterministic pattern artifacts of
  4 KiB / 64 KiB / 256 KiB / 512 KiB under distinct names. It
  issues one fresh permit per planned bundle and serves the
  attempts in plan order, timing each attempt server-side.
* Dev (origin, node-a) sends the plan with send_bundle_mtls:
  handshake probes first (30 open+verify+close, no frames), then
  one bundle per permit, paced 50 ms apart so the destination has
  finished executing the previous bundle before the next connects
  (otherwise the next bundle's frames queue in the handoff and the
  server-side window would include the previous execute).
  Per bundle it records the send-call time (handshake + writes +
  drain) and the container bytes / frame count.

Wire-size fact (verified loopback 2026-12-04 before this run):
the PSAT envelope carries hashes, not artifact bytes, so
body_bytes is 836 bytes and the container 2,690 bytes for EVERY
artifact size (211 B..512 KiB) — one P3 frame at default
max_payload. The size sweep therefore has two halves: the
artifact sweep (expect flat throughput: the wire is identical)
and the chunking sweep (max_payload 256 -> 11 frames vs default
-> 1 frame, same bundle), which is the only way the wire shape
varies.

Single-clock metrics only (no cross-clock claims in the harness):
* T_handshake (Dev clock): probe open_connection + roster verify.
* T_send (Dev clock): send_bundle_mtls call duration.
* T_server (Beta clock): deliver_over_p3 call duration (wait for
  frames + transfer + unpack + PSAT deliver).
* T_connect_to_deliver (Beta clock): server-side handshake
  completion (connection callback) -> deliver return.
* T_execute (Beta clock): execute() duration.
The driver measures the NTP wall-clock offset separately and may
combine Dev send-start (wall) with Beta deliver-return (wall)
into an approximate end-to-end with the offset stated.

Subcommands:
  origin-init --run-dir DIR
  dest-run --run-dir DIR --origin-pub FILE --plan FILE
           --tls-host IP --tls-port T --ca CA --cert CERT --key KEY
           --client-cert CERT [--attempt-timeout S]
           [--permit-ttl-ns N] [--probe-window-s S]
  origin-send --run-dir DIR --manifest FILE --plan FILE
              --tls-peer IP --tls-port T --ca CA --cert CERT --key KEY
              --server-cert CERT [--probes N] [--pace-s S]

All state lives under --run-dir. Nothing here touches the installed
Preview, the kernel, or any shipped file.
"""
import argparse
import asyncio
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from pulpo.kernel import GovernanceKernel, Policy
from pulpo.psat.artifact_store import ArtifactStore
from pulpo.psat.canonical import sha256_hex
from pulpo.psat.drift import DriftMonitor, GovernedClock
from pulpo.psat.envelope import intent_hash
from pulpo.psat.fixture import (
    ARTIFACT_NAME, INTENT, KERNEL_INTENT, SCOPE, STATE,
)
from pulpo.psat.keys import NodeKey
from pulpo.psat.mtls import (
    MTLSTCPReceiver, build_client_context, build_server_context,
    fingerprint_of_pem_file, send_bundle_mtls,
    verify_peer_fingerprint,
)
from pulpo.psat.node import DestinationNode, OriginNode, Refusal
from pulpo.psat.p3_transport import (
    P3TransportError, deliver_over_p3, pack_bundle,
)
from pulpo.p3.framing import encode_frame
from pulpo.p3.tcp import TCPSettings
from pulpo.psat.policy import (
    DEFAULT_PERMIT_TTL_NS, HANDLER_ID, HANDLER_VERSION,
    DestinationPolicy, pinned_handler_table,
)
from pulpo.psat.store import ReplayStore


def _log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def _write_private(path, data: dict):
    with open(path, "w") as f:
        json.dump(data, f)
    os.chmod(path, 0o600)


def _write_public(path, data: dict):
    with open(path, "w") as f:
        json.dump(data, f, indent=2)


def _key_to_hex(key: NodeKey) -> str:
    return key.private.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption()).hex()


def _key_from_hex(hexed: str) -> NodeKey:
    return NodeKey(Ed25519PrivateKey.from_private_bytes(bytes.fromhex(hexed)))


def pattern_bytes(n: int) -> bytes:
    """Deterministic pattern artifact; both ends compute it from n."""
    return bytes((i % 251) for i in range(n))


def _artifact_bytes() -> bytes:
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "pulpo", "psat", "artifacts",
                           ARTIFACT_NAME), "rb") as f:
        return f.read()


# ---------------------------------------------------------------- origin

def cmd_origin_init(args):
    os.makedirs(args.run_dir, exist_ok=True)
    key = NodeKey.generate()
    _write_private(os.path.join(args.run_dir, "origin_key.json"),
                   {"node_id": "node-a", "private_hex": _key_to_hex(key)})
    _write_public(os.path.join(args.run_dir, "origin_pub.json"),
                  {"node_id": "node-a", "public_hex": key.public_hex,
                   "fingerprint": key.fingerprint})
    _log(f"origin key generated: node-a fingerprint={key.fingerprint[:16]}...")
    _log(f"wrote {args.run_dir}/origin_key.json (0600) + origin_pub.json")


# ------------------------------------------------------------- destination

class TimedMTLSTCPReceiver(MTLSTCPReceiver):
    """MTLSTCPReceiver that stamps each post-handshake connection.

    Harness-only subclass: the stamp is taken in the connection
    callback, which asyncio calls after the TLS handshake, so
    connect_mono_ns is server-side handshake completion. The
    product code is untouched.
    """

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.connects = []  # list of (mono_ns, wall_ns)

    def _connected(self, reader, writer):
        self.connects.append((time.monotonic_ns(), time.time_ns()))
        super()._connected(reader, writer)


def build_dest_world(run_dir, origin_pub, plan, permit_ttl_ns):
    base = os.path.join(run_dir, "dest_state")
    artifacts_dir = os.path.join(base, "artifacts")
    os.makedirs(artifacts_dir, exist_ok=True)
    store = ArtifactStore(artifacts_dir)
    dest_key = NodeKey.generate()
    kernel_secret = None
    import secrets as _secrets
    kernel_secret = _secrets.token_bytes(32)
    _write_private(os.path.join(run_dir, "dest_key.json"),
                   {"node_id": "node-b", "private_hex": _key_to_hex(dest_key)})
    _write_private(os.path.join(run_dir, "kernel_secret.json"),
                   {"secret_hex": kernel_secret.hex()})
    roster = {
        "node-a": (origin_pub["public_hex"], origin_pub["fingerprint"]),
        "node-b": (dest_key.public_hex, dest_key.fingerprint),
    }
    replay = ReplayStore(os.path.join(base, "replay.db"))
    kernel = GovernanceKernel(
        Policy(frozenset({"record"}), 10,
               permit_ttl_ns=permit_ttl_ns),
        secret=kernel_secret)
    artifacts = []
    pinned = {}
    for cell in plan:
        size = cell["artifact_size"]
        name = cell["artifact_name"]
        if cell.get("real_artifact"):
            data = _artifact_bytes()
            assert len(data) == size, f"real artifact is {len(data)}, not {size}"
        else:
            data = pattern_bytes(size)
        store.put(name, data)
        artifacts.append({"name": name, "size": size,
                          "sha256": sha256_hex(data)})
        pinned.update(pinned_handler_table(
            name, sha256_hex(data), INTENT, KERNEL_INTENT))
    policy = DestinationPolicy(
        destination_node_id="node-b", kernel=kernel,
        pinned_intents=pinned)
    dest = DestinationNode("node-b", dest_key, roster, replay, store,
                           runtime_state=dict(STATE), drift=DriftMonitor(),
                           policy=policy, kernel=kernel)
    permits = {}
    for cell in plan:
        for i in range(cell["count"]):
            label = f"{cell['label']}-{i}"
            permits[label] = policy.issue_permit(
                intent_hash=intent_hash(INTENT), scope=dict(SCOPE),
                ttl_ns=permit_ttl_ns)
    manifest = {
        "destination_node_id": "node-b",
        "dest_public_hex": dest_key.public_hex,
        "dest_fingerprint": dest_key.fingerprint,
        "roster": {k: list(v) for k, v in roster.items()},
        "artifacts": artifacts,
        "intent": INTENT,
        "scope": dict(SCOPE),
        "state": dict(STATE),
        "handler_id": HANDLER_ID,
        "handler_version": HANDLER_VERSION,
        "permits": permits,
        "plan": plan,
    }
    _write_public(os.path.join(run_dir, "dest_manifest.json"), manifest)
    return dest, policy, kernel, manifest


async def cmd_dest_run(args):
    with open(args.origin_pub) as f:
        origin_pub = json.load(f)
    with open(args.plan) as f:
        plan = json.load(f)
    dest, policy, kernel, manifest = build_dest_world(
        args.run_dir, origin_pub, plan, args.permit_ttl_ns)
    total = sum(c["count"] for c in plan)
    _log(f"dest world built: node-b fingerprint="
         f"{manifest['dest_fingerprint'][:16]}... "
         f"artifacts={[(a['name'], a['size']) for a in manifest['artifacts']]} "
         f"permits={len(manifest['permits'])} attempts={total}")
    _log(f"manifest written: {args.run_dir}/dest_manifest.json")

    client_fp = fingerprint_of_pem_file(args.client_cert)
    server_ctx = build_server_context(ca_cert=args.ca, cert=args.cert,
                                      key=args.key)
    receiver = TimedMTLSTCPReceiver(
        TCPSettings(host=args.tls_host, port=args.tls_port,
                    max_frames=256, max_bytes=4_194_304,
                    max_payload=65536, frame_timeout=30.0),
        server_context=server_ctx,
        allowed_client_fingerprints={client_fp})
    await receiver.start()
    _log(f"mTLS P3 receiver listening on {args.tls_host}:{args.tls_port} "
         f"(TLSv1.3, client cert required, roster client fp "
         f"{client_fp[:16]}...)")
    _log(f"probe window: {args.probe_window_s}s (sender probes, no serving)")
    await asyncio.sleep(args.probe_window_s)

    log_path = os.path.join(args.run_dir, "dest_serve.jsonl")
    results = []

    async def serve_all():
        for attempt in range(1, total + 1):
            received_before = receiver.snapshot()["received"]
            t_call_mono = time.monotonic_ns()
            _log(f"attempt {attempt}/{total}: waiting for a bundle")
            try:
                out = await deliver_over_p3(receiver, dest,
                                            timeout=args.attempt_timeout)
                t_deliver_mono = time.monotonic_ns()
                t_deliver_wall = time.time_ns()
                env_id = out["envelope_id"]
                t_exec0 = time.perf_counter()
                executed = dest.execute(env_id)
                exec_ms = (time.perf_counter() - t_exec0) * 1000.0
                connects = receiver.connects
                c_mono = c_wall = None
                if connects:
                    c_mono, c_wall = connects[-1]
                rec = {"attempt": attempt, "outcome": "delivered+executed",
                       "envelope_id": env_id,
                       "receipt": out["receipt"]["kind"],
                       "executed": executed["result"]["executed"],
                       "artifact_bytes":
                           executed["result"].get("artifact_bytes"),
                       "tls_version": receiver.last_peer_tls_version,
                       "deliver_call_ms":
                           (t_deliver_mono - t_call_mono) / 1e6,
                       "connect_to_deliver_ms":
                           ((t_deliver_mono - c_mono) / 1e6
                            if c_mono is not None else None),
                       "execute_ms": exec_ms,
                       "frames": receiver.snapshot()["received"]
                       - received_before,
                       "connect_wall_ns": c_wall,
                       "deliver_return_wall_ns": t_deliver_wall}
                _log(f"attempt {attempt}: DELIVERED + EXECUTED "
                     f"artifact_bytes={rec['artifact_bytes']} "
                     f"deliver_call={rec['deliver_call_ms']:.2f}ms "
                     f"connect_to_deliver={rec['connect_to_deliver_ms']:.2f}ms "
                     f"execute={exec_ms:.2f}ms tls={rec['tls_version']}")
            except Refusal as e:
                t_now = time.monotonic_ns()
                rec = {"attempt": attempt, "outcome": f"refusal:{e.check}",
                       "reason": str(e),
                       "tls_version": receiver.last_peer_tls_version,
                       "deliver_call_ms": (t_now - t_call_mono) / 1e6,
                       "execute_ms": None, "frames": None,
                       "connect_wall_ns": None,
                       "deliver_return_wall_ns": time.time_ns()}
                _log(f"attempt {attempt}: REFUSAL check={e.check}")
            except P3TransportError as e:
                t_now = time.monotonic_ns()
                rec = {"attempt": attempt, "outcome": "transport_error",
                       "reason": str(e),
                       "snapshot": receiver.snapshot(),
                       "tls_version": receiver.last_peer_tls_version,
                       "deliver_call_ms": (t_now - t_call_mono) / 1e6,
                       "execute_ms": None, "frames": None,
                       "connect_wall_ns": None,
                       "deliver_return_wall_ns": time.time_ns()}
                _log(f"attempt {attempt}: TRANSPORT ERROR: {e}")
            results.append(rec)
            with open(log_path, "a") as f:
                f.write(json.dumps(rec) + "\n")

    try:
        await asyncio.wait_for(serve_all(), timeout=600)
    except asyncio.TimeoutError:
        _log("serve deadline reached")
    finally:
        await receiver.close()

    summary = {
        "receipts": len(dest.receipts),
        "kernel_audit_ok": kernel.verify_audit(),
        "evidence_ok": dest.evidence.verify(),
        "receiver_snapshot": receiver.snapshot(),
        "last_peer_tls_version": receiver.last_peer_tls_version,
        "roster_client_fp": client_fp,
        "connects": [{"mono_ns": m, "wall_ns": w}
                     for m, w in receiver.connects],
        "results": results,
    }
    _write_public(os.path.join(args.run_dir, "dest_summary.json"), summary)
    _log("SUMMARY: " + json.dumps(
        {k: v for k, v in summary.items() if k != "connects"},
        indent=2))
    _log("dest-run done")


# ------------------------------------------------------------------ sender

async def _mtls_handshake_probe(host, port, ctx, allowed_fps):
    """One mTLS handshake, no frames. Returns ms (client clock)."""
    t0 = time.perf_counter()
    _reader, writer = await asyncio.open_connection(host, port, ssl=ctx)
    try:
        verify_peer_fingerprint(writer.get_extra_info("ssl_object"),
                                allowed_fps, role="client")
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (ConnectionError, OSError):
            pass
    return (time.perf_counter() - t0) * 1000.0


async def cmd_origin_send(args):
    with open(os.path.join(args.run_dir, "origin_key.json")) as f:
        origin_key = _key_from_hex(json.load(f)["private_hex"])
    with open(args.manifest) as f:
        manifest = json.load(f)
    with open(args.plan) as f:
        plan = json.load(f)
    artifacts = {a["name"]: a for a in manifest["artifacts"]}
    real_bytes = _artifact_bytes()
    if ARTIFACT_NAME in artifacts:
        assert sha256_hex(real_bytes) == artifacts[ARTIFACT_NAME]["sha256"], \
            "artifact hash mismatch with destination manifest"
    for a in manifest["artifacts"]:
        if a["name"] == ARTIFACT_NAME:
            continue
        assert sha256_hex(pattern_bytes(a["size"])) == a["sha256"], \
            f"pattern artifact {a['name']} hash mismatch"
    roster = {k: tuple(v) for k, v in manifest["roster"].items()}
    origin = OriginNode("node-a", origin_key)

    def artifact_for(cell):
        if cell.get("real_artifact"):
            return real_bytes
        return pattern_bytes(cell["artifact_size"])

    def wrap_for(cell, label):
        p = manifest["permits"][label]
        return origin.wrap(
            artifact_bytes=artifact_for(cell),
            artifact_name=cell["artifact_name"],
            intent=manifest["intent"],
            state=manifest["state"],
            scope=dict(manifest["scope"]),
            destination_node_id="node-b",
            permit_id=p["permit_id"],
            permit_issued_at_ns=p["issued_at_ns"],
            permit_expires_at_ns=p["expires_at_ns"],
            handler_id=manifest["handler_id"],
            handler_version=manifest["handler_version"])

    ctx = build_client_context(ca_cert=args.ca, cert=args.cert,
                               key=args.key)
    server_fp = fingerprint_of_pem_file(args.server_cert)
    allowed = {server_fp}
    host, port = args.tls_peer, args.tls_port
    _log(f"mTLS sender: peer {host}:{port} roster server fp "
         f"{server_fp[:16]}...")

    probes = []
    for i in range(args.probes):
        try:
            ms = await _mtls_handshake_probe(host, port, ctx, allowed)
            probes.append(ms)
        except Exception as e:
            probes.append(None)
            _log(f"probe {i}: FAILED {type(e).__name__}: {e}")
    ok_probes = [p for p in probes if p is not None]
    _log(f"handshake probes: n={len(ok_probes)}/{len(probes)} "
         f"mean={sum(ok_probes) / len(ok_probes):.2f}ms "
         f"min={min(ok_probes):.2f} max={max(ok_probes):.2f}")
    await asyncio.sleep(0.2)

    send_log = []
    for cell in plan:
        for i in range(cell["count"]):
            label = f"{cell['label']}-{i}"
            bundle = wrap_for(cell, label)
            frames = pack_bundle(bundle, stream_id=1,
                                 max_payload=cell["max_payload"])
            container_bytes = sum(len(f.payload) for f in frames)
            t0 = time.perf_counter()
            t0_wall = time.time_ns()
            try:
                await send_bundle_mtls(
                    host, port, bundle, stream_id=1,
                    client_context=ctx,
                    allowed_server_fingerprints=allowed,
                    max_payload=cell["max_payload"])
                send_ms = (time.perf_counter() - t0) * 1000.0
                rec = {"cell": cell["label"], "i": i,
                       "artifact_size": cell["artifact_size"],
                       "max_payload": cell["max_payload"],
                       "container_bytes": container_bytes,
                       "frames": len(frames),
                       "send_ms": send_ms,
                       "send_wall_start_ns": t0_wall}
                _log(f"{label}: sent {container_bytes}B in {len(frames)} "
                     f"frames, send={send_ms:.2f}ms")
            except Exception as e:
                send_ms = (time.perf_counter() - t0) * 1000.0
                rec = {"cell": cell["label"], "i": i,
                       "artifact_size": cell["artifact_size"],
                       "max_payload": cell["max_payload"],
                       "container_bytes": container_bytes,
                       "frames": len(frames),
                       "send_ms": send_ms,
                       "send_wall_start_ns": t0_wall,
                       "send_error": f"{type(e).__name__}: {e}"}
                _log(f"{label}: SEND FAILED: {type(e).__name__}: {e}")
            send_log.append(rec)
            await asyncio.sleep(args.pace_s)
    _write_public(os.path.join(args.run_dir, "origin_send.json"),
                  {"probes_ms": probes, "sends": send_log})
    _log("origin-send done")


# --------------------------------------------------------------------- main

def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("origin-init")
    p.add_argument("--run-dir", required=True)

    p = sub.add_parser("dest-run")
    p.add_argument("--run-dir", required=True)
    p.add_argument("--origin-pub", required=True)
    p.add_argument("--plan", required=True)
    p.add_argument("--tls-host", required=True)
    p.add_argument("--tls-port", type=int, default=18444)
    p.add_argument("--ca", required=True)
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--client-cert", required=True)
    p.add_argument("--attempt-timeout", type=float, default=30.0)
    p.add_argument("--permit-ttl-ns", type=int, default=600_000_000_000)
    p.add_argument("--probe-window-s", type=float, default=15.0)

    p = sub.add_parser("origin-send")
    p.add_argument("--run-dir", required=True)
    p.add_argument("--manifest", required=True)
    p.add_argument("--plan", required=True)
    p.add_argument("--tls-peer", required=True)
    p.add_argument("--tls-port", type=int, default=18444)
    p.add_argument("--ca", required=True)
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--server-cert", required=True)
    p.add_argument("--probes", type=int, default=30)
    p.add_argument("--pace-s", type=float, default=0.05)

    args = parser.parse_args()
    if args.cmd == "origin-init":
        cmd_origin_init(args)
    elif args.cmd == "dest-run":
        asyncio.run(cmd_dest_run(args))
    elif args.cmd == "origin-send":
        asyncio.run(cmd_origin_send(args))


if __name__ == "__main__":
    main()
