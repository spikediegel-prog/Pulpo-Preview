"""Live PSAT relay run harness (test-directory only).

Origin (Dev/pulpdev) -> relay (Dev/pulpdev, separate process/port)
-> destination (Beta), all inside real mTLS sessions provided by
the in-repo transport (``pulpo.psat.mtls``), PSAT envelope
unchanged end to end.

Subcommands:
  certs --out-dir DIR
      Fresh run CA (RSA-2048, 1-day) + node certs for origin
      (node-a), relay (node-r1) and destination (node-b). The CA
      private key never leaves Dev.
  relay-run --run-dir DIR --origin-pub FILE --manifest FILE
            --relay-id ID --tls-host IP --tls-port T
            --ca CA --cert CERT --key KEY --client-cert CERT
            --next-host IP --next-port T --next-ca CA
            --next-cert CERT --next-key KEY --next-server-cert CERT
            --attempts N [--attempt-timeout S]
      Build the relay (fresh Ed25519 courier key), serve an
      MTLSTCPReceiver, and forward N bundles to the next hop
      over mTLS. Logs courier receipts / refusals to
      relay.jsonl and writes relay_summary.json.
  relay-send --run-dir DIR --manifest FILE
             --tls-peer IP --tls-port T --ca CA --cert CERT
             --key KEY --server-cert CERT
      4-step send plan to the relay: happy, replay of the same
      bundle, PSAT-tamper, expired permit. Distinct envelopes:
      happy, tamper, expired (3) — under the destination's
      4-envelope lifetime buffer cap.

The destination side reuses live_mtls_run.py's dest-run on Beta,
with --client-cert pointing at the RELAY's client certificate:
Beta's mTLS roster holds the relay fingerprint (the TLS peer),
while its PSAT roster still names the origin. The origin side
reuses live_mtls_run.py's origin-init for the origin key.

All state lives under --run-dir. Nothing here touches the
installed Preview, the kernel, or any shipped file.
"""
import argparse
import asyncio
import ipaddress
import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from cryptography.x509.oid import NameOID

from pulpo.psat.canonical import sha256_hex
from pulpo.psat.keys import NodeKey
from pulpo.psat.mtls import (
    MTLSTCPReceiver, build_client_context, build_server_context,
    fingerprint_of_pem_file, mtls_send_frames, send_bundle_mtls,
)
from pulpo.psat.node import OriginNode, Refusal
from pulpo.psat.p3_transport import P3TransportError
from pulpo.psat.relay import RelayNode, relay_once
from pulpo.p3.tcp import TCPSettings


def _log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def _write_private(path, data: dict):
    with open(path, "w") as f:
        json.dump(data, f)
    os.chmod(path, 0o600)


def _write_public(path, data: dict):
    with open(path, "w") as f:
        json.dump(data, f, indent=2)


def _write(path, data: bytes):
    with open(path, "wb") as f:
        f.write(data)


def _key_to_hex(key: NodeKey) -> str:
    return key.private.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption()).hex()


def _key_from_hex(hexed: str) -> NodeKey:
    return NodeKey(Ed25519PrivateKey.from_private_bytes(bytes.fromhex(hexed)))


# ------------------------------------------------------------------ certs

def _key_pem(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption())


def _cert_pem(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _make_ca(cn: str):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0),
                       critical=True)
        .add_extension(
            x509.KeyUsage(digital_signature=True, key_cert_sign=True,
                          crl_sign=True, content_commitment=False,
                          key_encipherment=False, data_encipherment=False,
                          key_agreement=False, encipher_only=False,
                          decipher_only=False),
            critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _make_node_cert(ca_key, ca_cert, cn: str):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None),
                       critical=True)
        .add_extension(
            x509.KeyUsage(digital_signature=True, key_encipherment=True,
                          content_commitment=False, data_encipherment=False,
                          key_agreement=False, key_cert_sign=False,
                          crl_sign=False, encipher_only=False,
                          decipher_only=False),
            critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
                                   x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False)
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


def cmd_certs(args):
    os.makedirs(args.out_dir, exist_ok=True)
    ca_key, ca_cert = _make_ca("psat-relay-run-ca")
    _write(os.path.join(args.out_dir, "ca.crt"), _cert_pem(ca_cert))
    _write(os.path.join(args.out_dir, "ca.key"), _key_pem(ca_key))
    os.chmod(os.path.join(args.out_dir, "ca.key"), 0o600)
    for name in ("node-a", "node-r1", "node-b"):
        key, cert = _make_node_cert(ca_key, ca_cert, name)
        _write(os.path.join(args.out_dir, f"{name}.crt"), _cert_pem(cert))
        _write(os.path.join(args.out_dir, f"{name}.key"), _key_pem(key))
        os.chmod(os.path.join(args.out_dir, f"{name}.key"), 0o600)
        fp = fingerprint_of_pem_file(os.path.join(args.out_dir, f"{name}.crt"))
        _log(f"{name}: fingerprint={fp[:16]}...")
    _log(f"run CA + 3 node certs written to {args.out_dir}")


# ------------------------------------------------------------------- relay

async def cmd_relay_run(args):
    with open(args.origin_pub) as f:
        origin_pub = json.load(f)
    with open(args.manifest) as f:
        manifest = json.load(f)
    roster = {
        "node-a": (origin_pub["public_hex"], origin_pub["fingerprint"]),
        "node-b": (manifest["dest_public_hex"], manifest["dest_fingerprint"]),
    }
    relay_key = NodeKey.generate()
    _write_private(os.path.join(args.run_dir, "relay_key.json"),
                   {"node_id": args.relay_id,
                    "private_hex": _key_to_hex(relay_key)})
    _write_public(os.path.join(args.run_dir, "relay_pub.json"),
                  {"node_id": args.relay_id,
                   "public_hex": relay_key.public_hex,
                   "fingerprint": relay_key.fingerprint})
    relay = RelayNode(args.relay_id, relay_key, roster)
    _log(f"relay {args.relay_id} built: fingerprint="
         f"{relay_key.fingerprint[:16]}...")

    client_fp = fingerprint_of_pem_file(args.client_cert)
    server_ctx = build_server_context(ca_cert=args.ca, cert=args.cert,
                                      key=args.key)
    receiver = MTLSTCPReceiver(
        TCPSettings(host=args.tls_host, port=args.tls_port),
        server_context=server_ctx,
        allowed_client_fingerprints={client_fp})
    await receiver.start()
    _log(f"relay mTLS receiver listening on {args.tls_host}:{args.tls_port} "
         f"(TLSv1.3, client cert required, roster client fp "
         f"{client_fp[:16]}...)")

    next_ctx = build_client_context(ca_cert=args.next_ca,
                                    cert=args.next_cert, key=args.next_key)
    next_fp = fingerprint_of_pem_file(args.next_server_cert)
    _log(f"relay next hop: {args.next_host}:{args.next_port} "
         f"roster server fp {next_fp[:16]}...")

    async def sender(frames):
        await mtls_send_frames(
            args.next_host, args.next_port, frames,
            client_context=next_ctx,
            allowed_server_fingerprints={next_fp})

    log_path = os.path.join(args.run_dir, "relay.jsonl")
    results = []

    async def serve_all():
        for attempt in range(1, args.attempts + 1):
            _log(f"attempt {attempt}/{args.attempts}: waiting for a bundle")
            try:
                receipt = await relay_once(
                    receiver, relay, sender=sender, stream_id=1,
                    timeout=args.attempt_timeout)
                rec = {"attempt": attempt, "outcome": "forwarded",
                       "envelope_id": receipt["envelope_id"],
                       "courier_receipt": receipt,
                       "tls_version": receiver.last_peer_tls_version}
                _log(f"attempt {attempt}: FORWARDED "
                     f"envelope={receipt['envelope_id'][:12]}... "
                     f"hop_index={receipt['hop_index']} "
                     f"tls={rec['tls_version']}")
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
        "relay_id": args.relay_id,
        "receipts": len(relay.receipts),
        "forward_counts": relay.forward_counts,
        "buffer_records_held": len(relay.buffer.records),
        "receiver_snapshot": receiver.snapshot(),
        "last_peer_tls_version": receiver.last_peer_tls_version,
        "results": results,
    }
    _write_public(os.path.join(args.run_dir, "relay_summary.json"), summary)
    _log("SUMMARY: " + json.dumps(summary, indent=2))
    _log("relay-run done")


# ------------------------------------------------------------------ sender

def _artifact_bytes() -> bytes:
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "pulpo", "psat", "artifacts",
                           "hello-agent-v1.json"), "rb") as f:
        return f.read()


async def cmd_relay_send(args):
    with open(os.path.join(args.run_dir, "origin_key.json")) as f:
        origin_key = _key_from_hex(json.load(f)["private_hex"])
    with open(args.manifest) as f:
        manifest = json.load(f)
    artifact_bytes = _artifact_bytes()
    assert sha256_hex(artifact_bytes) == manifest["artifact_sha256"], \
        "artifact hash mismatch with destination manifest"
    origin = OriginNode("node-a", origin_key)

    def wrap_for(name, **overrides):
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
        return origin.wrap(**kw)

    ctx = build_client_context(ca_cert=args.ca, cert=args.cert,
                               key=args.key)
    server_fp = fingerprint_of_pem_file(args.server_cert)
    allowed = {server_fp}
    host, port = args.tls_peer, args.tls_port
    _log(f"mTLS sender: relay peer {host}:{port} roster server fp "
         f"{server_fp[:16]}...")
    send_log = []

    async def attempt(label, coro):
        try:
            await coro
            send_log.append(f"{label}: sent")
            _log(f"{label}: sent")
        except Exception as e:
            send_log.append(f"{label}: SEND FAILED: {type(e).__name__}: {e}")
            _log(f"{label}: SEND FAILED: {type(e).__name__}: {e}")

    # 1. happy via relay
    happy = wrap_for("happy")
    await attempt("1 happy",
                  send_bundle_mtls(host, port, happy, stream_id=1,
                                   client_context=ctx,
                                   allowed_server_fingerprints=allowed))
    await asyncio.sleep(2.0)
    # 2. replay of the same bundle via relay
    await attempt("2 replay",
                  send_bundle_mtls(host, port, happy, stream_id=1,
                                   client_context=ctx,
                                   allowed_server_fingerprints=allowed))
    await asyncio.sleep(2.0)
    # 3. PSAT tamper inside a valid P3 frame, via relay
    tampered = wrap_for("tamper")
    tampered["envelope"]["transit"]["hash"] = "0" * 64
    await attempt("3 tamper",
                  send_bundle_mtls(host, port, tampered, stream_id=1,
                                   client_context=ctx,
                                   allowed_server_fingerprints=allowed))
    await asyncio.sleep(2.0)
    # 4. expired permit, via relay
    expired = wrap_for("expired")
    await attempt("4 expired",
                  send_bundle_mtls(host, port, expired, stream_id=1,
                                   client_context=ctx,
                                   allowed_server_fingerprints=allowed))
    await asyncio.sleep(2.0)
    _write_public(os.path.join(args.run_dir, "relay_send.json"),
                  {"steps": send_log})
    _log("relay-send done: " + "; ".join(send_log))


# --------------------------------------------------------------------- main

def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("certs")
    p.add_argument("--out-dir", required=True)

    p = sub.add_parser("relay-run")
    p.add_argument("--run-dir", required=True)
    p.add_argument("--origin-pub", required=True)
    p.add_argument("--manifest", required=True)
    p.add_argument("--relay-id", default="node-r1")
    p.add_argument("--tls-host", required=True)
    p.add_argument("--tls-port", type=int, default=18444)
    p.add_argument("--ca", required=True)
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--client-cert", required=True,
                   help="Peer's (origin) certificate: its SHA-256 "
                        "fingerprint is the server roster.")
    p.add_argument("--next-host", required=True)
    p.add_argument("--next-port", type=int, default=18443)
    p.add_argument("--next-ca", required=True)
    p.add_argument("--next-cert", required=True)
    p.add_argument("--next-key", required=True)
    p.add_argument("--next-server-cert", required=True,
                   help="Next hop's (destination) certificate: its "
                        "SHA-256 fingerprint is the client roster.")
    p.add_argument("--attempts", type=int, default=4)
    p.add_argument("--attempt-timeout", type=float, default=30.0)

    p = sub.add_parser("relay-send")
    p.add_argument("--run-dir", required=True)
    p.add_argument("--manifest", required=True)
    p.add_argument("--tls-peer", required=True)
    p.add_argument("--tls-port", type=int, default=18444)
    p.add_argument("--ca", required=True)
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--server-cert", required=True,
                   help="Peer's (relay) certificate: its SHA-256 "
                        "fingerprint is the client roster.")

    args = parser.parse_args()
    if args.cmd == "certs":
        cmd_certs(args)
    elif args.cmd == "relay-run":
        asyncio.run(cmd_relay_run(args))
    elif args.cmd == "relay-send":
        asyncio.run(cmd_relay_send(args))


if __name__ == "__main__":
    main()
