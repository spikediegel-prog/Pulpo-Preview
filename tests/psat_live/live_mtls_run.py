"""Live PSAT-over-P3 run harness, mTLS edition (test-directory only).

Same two-machine split as the P3 run, but the mTLS layer is now
the in-repo transport (``pulpo.psat.mtls``), not a harness proxy:

* Beta (destination, node-b) serves an ``MTLSTCPReceiver``
  directly on its LAN address: TLSv1.3, client certificate
  required, peer fingerprint checked against a roster holding
  exactly one fingerprint — the Dev client certificate's.
* Dev (origin, node-a) sends with ``send_bundle_mtls`` straight
  to Beta's LAN address: same TLSv1.3, same roster idea in
  reverse (the Beta server certificate's fingerprint). The
  raw attempts (P3-digest tamper, drop-half) open the same
  mTLS session and write raw bytes through it.

No proxy, no loopback P3 port: P3 frames ride inside the TLS
session end to end. Both ends verify against one fresh run CA
(1-day certs, generated on Dev for this run). The CA private
key never leaves Dev; Beta holds only ca.crt + its own server
cert/key + the client certificate (public, for the roster).

The governed path, end to end: the origin builds the agent
and ``take_over`` frames it (``pulpo.psat.handoff``); the
frames travel over mTLS; the destination serves them through
``gated_deliver_over_p3`` with a ``RouterGate`` built from
the destination policy; only then does the destination
deliver and the kernel execute. No ungated delivery runs
here.

Subcommands:
  origin-init --run-dir DIR
      Generate the origin key; write origin_key.json (0600, private)
      and origin_pub.json (public).
  dest-run --run-dir DIR --origin-pub FILE
           --tls-host IP --tls-port T --ca CA --cert CERT --key KEY
           --client-cert CERT --attempts N
           [--attempt-timeout S] [--permit-ttl-ns N]
      Build the destination world, issue the run permits, write
      dest_manifest.json, then serve N deliver attempts and exit.
      --permit-ttl-ns sets the TTL of the run permits and the
      kernel policy (default 60 s, the shipped default); the
      expired-permit case always uses its own explicit 60 s TTL.
  origin-send --run-dir DIR --manifest FILE
              --tls-peer IP --tls-port T --ca CA --cert CERT --key KEY
              --server-cert CERT
      Run the 7-step send plan over mTLS: happy, replay,
      PSAT-tamper, expired, P3-digest-tamper, drop-half,
      retransmit-full.

All state lives under --run-dir. Nothing here touches the installed
Preview, the kernel, or any shipped file.
"""
import argparse
import asyncio
import json
import os
import secrets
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
from pulpo.psat.handoff import take_over
from pulpo.psat.node import DestinationNode, OriginNode, Refusal
from pulpo.psat.p3_transport import (
    P3TransportError, pack_bundle,
)
from pulpo.psat.router import (
    RouterGate, RouterRefusal, gated_deliver_over_p3,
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

def build_dest_world(run_dir, origin_pub, permit_ttl_ns):
    base = os.path.join(run_dir, "dest_state")
    artifacts_dir = os.path.join(base, "artifacts")
    os.makedirs(artifacts_dir, exist_ok=True)
    artifact_bytes = _artifact_bytes()
    store = ArtifactStore(artifacts_dir)
    store.put(ARTIFACT_NAME, artifact_bytes)
    dest_key = NodeKey.generate()
    kernel_secret = secrets.token_bytes(32)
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
    policy = DestinationPolicy(
        destination_node_id="node-b", kernel=kernel,
        pinned_intents=pinned_handler_table(
            ARTIFACT_NAME, sha256_hex(artifact_bytes), INTENT, KERNEL_INTENT))
    dest = DestinationNode("node-b", dest_key, roster, replay, store,
                           runtime_state=dict(STATE), drift=DriftMonitor(),
                           policy=policy, kernel=kernel)
    permits = {}
    for name in ("happy", "tamper", "drop", "spare"):
        permits[name] = policy.issue_permit(
            intent_hash=intent_hash(INTENT), scope=dict(SCOPE),
            ttl_ns=permit_ttl_ns)
    past = GovernedClock.wall_ns() - 61_000_000_000
    permits["expired"] = policy.issue_permit(
        intent_hash=intent_hash(INTENT), scope=dict(SCOPE),
        ttl_ns=60_000_000_000, issued_at_ns=past)
    manifest = {
        "destination_node_id": "node-b",
        "dest_public_hex": dest_key.public_hex,
        "dest_fingerprint": dest_key.fingerprint,
        "roster": {k: list(v) for k, v in roster.items()},
        "artifact_name": ARTIFACT_NAME,
        "artifact_sha256": sha256_hex(artifact_bytes),
        "artifact_bytes": len(artifact_bytes),
        "intent": INTENT,
        "scope": dict(SCOPE),
        "state": dict(STATE),
        "handler_id": HANDLER_ID,
        "handler_version": HANDLER_VERSION,
        "permits": permits,
    }
    _write_public(os.path.join(run_dir, "dest_manifest.json"), manifest)
    return dest, policy, kernel, manifest


async def cmd_dest_run(args):
    with open(args.origin_pub) as f:
        origin_pub = json.load(f)
    dest, policy, kernel, manifest = build_dest_world(
        args.run_dir, origin_pub, args.permit_ttl_ns)
    _log(f"dest world built: node-b fingerprint="
         f"{manifest['dest_fingerprint'][:16]}... "
         f"permits={sorted(manifest['permits'])}")
    _log(f"manifest written: {args.run_dir}/dest_manifest.json")

    # The governed path: every bundle passes the router gate
    # (built from the destination policy) before delivery.
    # An ungated deliver is a test-only path, never used here.
    gate = RouterGate(policy)
    _log(f"router gate built: pinned destination={gate.pinned_destination}")

    client_fp = fingerprint_of_pem_file(args.client_cert)
    server_ctx = build_server_context(ca_cert=args.ca, cert=args.cert,
                                      key=args.key)
    receiver = MTLSTCPReceiver(
        TCPSettings(host=args.tls_host, port=args.tls_port),
        server_context=server_ctx,
        allowed_client_fingerprints={client_fp})
    await receiver.start()
    _log(f"mTLS P3 receiver listening on {args.tls_host}:{args.tls_port} "
         f"(TLSv1.3, client cert required, roster client fp "
         f"{client_fp[:16]}...)")

    log_path = os.path.join(args.run_dir, "dest_serve.jsonl")
    results = []

    async def serve_all():
        for attempt in range(1, args.attempts + 1):
            _log(f"attempt {attempt}/{args.attempts}: waiting for a bundle")
            try:
                out = await gated_deliver_over_p3(
                    receiver, dest, gate, timeout=args.attempt_timeout)
                env_id = out["envelope_id"]
                executed = dest.execute(env_id)
                rec = {"attempt": attempt, "outcome": "delivered+executed",
                       "envelope_id": env_id,
                       "receipt": out["receipt"]["kind"],
                       "executed": executed["result"]["executed"],
                       "artifact_bytes":
                           executed["result"].get("artifact_bytes"),
                       "tls_version": receiver.last_peer_tls_version}
                _log(f"attempt {attempt}: DELIVERED + EXECUTED "
                     f"envelope={env_id[:12]}... "
                     f"artifact_bytes={rec['artifact_bytes']} "
                     f"tls={rec['tls_version']}")
            except RouterRefusal as e:
                rec = {"attempt": attempt,
                       "outcome": f"refusal:router_{e.check}",
                       "reason": str(e),
                       "tls_version": receiver.last_peer_tls_version}
                _log(f"attempt {attempt}: ROUTER DROP check={e.check}")
            except Refusal as e:
                rec = {"attempt": attempt, "outcome": f"refusal:{e.check}",
                       "reason": str(e),
                       "tls_version": receiver.last_peer_tls_version}
                _log(f"attempt {attempt}: REFUSAL check={e.check}")
            except P3TransportError as e:
                rec = {"attempt": attempt, "outcome": "transport_error",
                       "reason": str(e),
                       "snapshot": receiver.snapshot(),
                       "tls_version": receiver.last_peer_tls_version}
                _log(f"attempt {attempt}: TRANSPORT ERROR: {e}")
            results.append(rec)
            with open(log_path, "a") as f:
                f.write(json.dumps(rec) + "\n")

    try:
        await asyncio.wait_for(serve_all(), timeout=240)
    except asyncio.TimeoutError:
        _log("serve deadline reached")
    finally:
        await receiver.close()

    summary = {
        "receipts": len(dest.receipts),
        "replay_spent": {name: dest.replay.is_spent(p["permit_id"])
                         for name, p in manifest["permits"].items()},
        "kernel_audit_ok": kernel.verify_audit(),
        "evidence_ok": dest.evidence.verify(),
        "receiver_snapshot": receiver.snapshot(),
        "last_peer_tls_version": receiver.last_peer_tls_version,
        "roster_client_fp": client_fp,
        "router_gate_counts": gate.counts,
        "router_gate_evidence_ok": gate.evidence.verify(),
        "results": results,
    }
    _write_public(os.path.join(args.run_dir, "dest_summary.json"), summary)
    _log("SUMMARY: " + json.dumps(summary, indent=2))
    _log("dest-run done")


# ------------------------------------------------------------------ sender

async def _mtls_raw_send(host, port, data: bytes, ctx, allowed_fps):
    """One raw write inside an mTLS session (tamper / drop attempts).

    The session is verified the same way as a bundle send:
    server chain against the run CA, server fingerprint on the
    roster, TLSv1.3. Only the bytes differ — they are not a
    packed bundle.
    """
    _reader, writer = await asyncio.open_connection(host, port, ssl=ctx)
    try:
        verify_peer_fingerprint(writer.get_extra_info("ssl_object"),
                                allowed_fps, role="client")
        writer.write(data)
        await writer.drain()
    finally:
        writer.close()


async def cmd_origin_send(args):
    with open(os.path.join(args.run_dir, "origin_key.json")) as f:
        origin_key = _key_from_hex(json.load(f)["private_hex"])
    with open(args.manifest) as f:
        manifest = json.load(f)
    artifact_bytes = _artifact_bytes()
    assert sha256_hex(artifact_bytes) == manifest["artifact_sha256"], \
        "artifact hash mismatch with destination manifest"
    roster = {k: tuple(v) for k, v in manifest["roster"].items()}
    origin = OriginNode("node-a", origin_key)

    def wrap_for(name, **overrides):
        # The application layer builds the agent; PSAT takes over
        # with take_over, which puts it into a PSAT frame. The
        # raw origin.wrap is never called directly on this path:
        # an unframed agent cannot leave take_over.
        p = manifest["permits"][name]
        kw = {"artifact_bytes": artifact_bytes,
              "artifact_name": manifest["artifact_name"],
              "intent": manifest["intent"],
              "state": manifest["state"],
              "scope": dict(manifest["scope"]),
              "destination_node_id": "node-b",
              "permit_id": p["permit_id"],
              "permit_issued_at_ns": p["issued_at_ns"],
              "permit_expires_at_ns": p["expires_at_ns"],
              "handler_id": manifest["handler_id"],
              "handler_version": manifest["handler_version"]}
        kw.update(overrides)
        out = take_over(origin, **kw)
        _log(f"take_over {name}: handoff={out['receipt']['handoff_id'][:12]}... "
             f"envelope={out['receipt']['envelope_id'][:12]}...")
        return out["bundle"]

    ctx = build_client_context(ca_cert=args.ca, cert=args.cert,
                               key=args.key)
    server_fp = fingerprint_of_pem_file(args.server_cert)
    allowed = {server_fp}
    host, port = args.tls_peer, args.tls_port
    _log(f"mTLS sender: peer {host}:{port} roster server fp "
         f"{server_fp[:16]}...")
    send_log = []

    async def attempt(label, coro):
        # A failed send must not abort the plan: log and continue.
        try:
            await coro
            send_log.append(f"{label}: sent")
            _log(f"{label}: sent")
        except Exception as e:
            send_log.append(f"{label}: SEND FAILED: {type(e).__name__}: {e}")
            _log(f"{label}: SEND FAILED: {type(e).__name__}: {e}")

    async def raw_send(label, data: bytes):
        try:
            await _mtls_raw_send(host, port, data, ctx, allowed)
            send_log.append(f"{label}: sent")
            _log(f"{label}: sent")
        except Exception as e:
            send_log.append(f"{label}: SEND FAILED: {type(e).__name__}: {e}")
            _log(f"{label}: SEND FAILED: {type(e).__name__}: {e}")

    try:
        # 1. happy path
        happy = wrap_for("happy")
        await attempt("1 happy",
                      send_bundle_mtls(host, port, happy, stream_id=1,
                                       client_context=ctx,
                                       allowed_server_fingerprints=allowed))
        await asyncio.sleep(1.5)
        # 2. replay of the same bundle
        await attempt("2 replay",
                      send_bundle_mtls(host, port, happy, stream_id=1,
                                       client_context=ctx,
                                       allowed_server_fingerprints=allowed))
        await asyncio.sleep(1.5)
        # 3. PSAT tamper inside a valid P3 frame
        tampered = wrap_for("tamper")
        tampered["envelope"]["transit"]["hash"] = "0" * 64
        await attempt("3 tamper",
                      send_bundle_mtls(host, port, tampered, stream_id=1,
                                       client_context=ctx,
                                       allowed_server_fingerprints=allowed))
        await asyncio.sleep(1.5)
        # 4. expired permit
        expired = wrap_for("expired")
        await attempt("4 expired",
                      send_bundle_mtls(host, port, expired, stream_id=1,
                                       client_context=ctx,
                                       allowed_server_fingerprints=allowed))
        await asyncio.sleep(1.5)
        # 5. P3 digest tamper: one frame with a flipped digest byte
        spare = wrap_for("spare")
        frame = pack_bundle(spare, stream_id=1)[0]
        raw = bytearray(encode_frame(frame))
        raw[-1] ^= 0xFF
        await raw_send("5 p3-digest-tamper", bytes(raw))
        await asyncio.sleep(33.0)  # let the dest attempt time out (30 s)
        # 6. drop: first half of a bundle, then close
        dropped = wrap_for("drop")
        frames = pack_bundle(dropped, stream_id=5, max_payload=256)
        half = len(frames) // 2
        await raw_send(
            f"6 drop ({half}/{len(frames)} frames)",
            b"".join(encode_frame(f) for f in frames[:half]))
        await asyncio.sleep(33.0)  # let the dest attempt time out (30 s)
        # 7. retransmit the same bundle in full
        await attempt("7 retransmit",
                      send_bundle_mtls(host, port, dropped, stream_id=5,
                                       max_payload=256, client_context=ctx,
                                       allowed_server_fingerprints=allowed))
        await asyncio.sleep(2.0)
    finally:
        pass
    _write_public(os.path.join(args.run_dir, "origin_send.json"),
                  {"steps": send_log})
    _log("origin-send done: " + "; ".join(send_log))


# --------------------------------------------------------------------- main

def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("origin-init")
    p.add_argument("--run-dir", required=True)

    p = sub.add_parser("dest-run")
    p.add_argument("--run-dir", required=True)
    p.add_argument("--origin-pub", required=True)
    p.add_argument("--tls-host", required=True)
    p.add_argument("--tls-port", type=int, default=18443)
    p.add_argument("--ca", required=True)
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--client-cert", required=True,
                   help="Peer's (origin) certificate: its SHA-256 "
                        "fingerprint is the server roster.")
    p.add_argument("--attempts", type=int, default=7)
    p.add_argument("--attempt-timeout", type=float, default=15.0)
    p.add_argument("--permit-ttl-ns", type=int,
                   default=DEFAULT_PERMIT_TTL_NS,
                   help="TTL for the run permits AND the kernel policy "
                        "(ns). The expired-permit case keeps its own "
                        "explicit 60 s TTL. Raise for live runs so "
                        "orchestration latency cannot expire a permit "
                        "mid-plan; the shipped default stays 60 s.")

    p = sub.add_parser("origin-send")
    p.add_argument("--run-dir", required=True)
    p.add_argument("--manifest", required=True)
    p.add_argument("--tls-peer", required=True)
    p.add_argument("--tls-port", type=int, default=18443)
    p.add_argument("--ca", required=True)
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--server-cert", required=True,
                   help="Peer's (destination) certificate: its SHA-256 "
                        "fingerprint is the client roster.")

    args = parser.parse_args()
    if args.cmd == "origin-init":
        cmd_origin_init(args)
    elif args.cmd == "dest-run":
        asyncio.run(cmd_dest_run(args))
    elif args.cmd == "origin-send":
        asyncio.run(cmd_origin_send(args))


if __name__ == "__main__":
    main()
