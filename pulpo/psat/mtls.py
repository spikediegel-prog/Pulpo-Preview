"""mTLS transport for PSAT over P3.

P3 has no TLS by design: it moves opaque frames and never
authenticates a peer. This module is the outer layer that P3
frames ride inside. A PSAT bundle still travels exactly as
``pulpo.psat.p3_transport`` packs it — same container, same
frames, same PSAT envelope, wire v1.1 unchanged — but the
bytes of those frames travel inside one TLS session, and no
frame is read or written until that session has passed two
checks:

* the TLS handshake itself: TLSv1.3 only, both ends present a
  certificate, both ends verify the peer chain against the run
  CA, and the server requires a client certificate
  (``CERT_REQUIRED``). A handshake failure means no P3 bytes
  flow at all.
* the fingerprint roster: after the handshake, each end checks
  the peer certificate's SHA-256 fingerprint against an
  explicit allowed set. The roster is fingerprints only —
  no common name, no hostname, no SAN is ever trusted as
  identity, and ``check_hostname`` stays off for exactly that
  reason. A peer whose certificate verifies against the CA but
  whose fingerprint is not on the roster is closed before any
  frame is read (server) or written (client).

Either check failing fails closed: the server drops the
connection and counts it (``tls_fingerprint_rejected`` for a
roster miss; a handshake failure never reaches the connection
callback), and no frame from a refused peer ever reaches the
P3 handoff, so no bundle is delivered and no permit spent.

TLS 1.3 timing, stated plainly: the client handshake
completes before the server verifies the client certificate,
so a sender whose client certificate the server rejects may
see its send return without raising — the fatal alert
arrives after the client has written. The enforcement point
for a bad client certificate is therefore the server side
(no frames read, no delivery), not a client-side exception.
The reverse is immediate: a server certificate the client
rejects — bad chain, or a fingerprint not on the client's
roster — raises on the client (``ssl.SSLError`` /
``MTLSError``) before any frame is written.

P3 itself is untouched: ``MTLSTCPReceiver`` subclasses
``TCPReceiver`` and only adds the TLS server socket and the
roster check in the connection callback, and
``mtls_send_frames`` is ``send_frames`` over a TLS client
connection. ``deliver_over_p3`` works unchanged against an
``MTLSTCPReceiver`` — it is a ``TCPReceiver``.

Certificates are the operator's: this module builds contexts
from PEM files and verifies fingerprints, it never generates
keys or certificates. Tests generate their own throwaway CA
and node certificates with ``cryptography``; a live run
generates fresh run material the same way.
"""
import asyncio
import hashlib
import math
import ssl

from pulpo.p3.framing import HEADER
from pulpo.p3.tcp import TCPReceiver
from pulpo.psat.p3_transport import (
    DEFAULT_MAX_PAYLOAD, encode_frames, pack_bundle,
)

__all__ = [
    "MTLSError",
    "sha256_fingerprint",
    "fingerprint_of_pem",
    "fingerprint_of_pem_file",
    "build_server_context",
    "build_client_context",
    "verify_peer_fingerprint",
    "MTLSTCPReceiver",
    "mtls_send_frames",
    "send_bundle_mtls",
]


class MTLSError(ValueError):
    """The mTLS layer refused the peer: bad handshake or roster miss.

    Raised before any P3 frame is read or written, so a TLS
    failure can never deliver a bundle or spend a permit. A
    handshake failure inside ``ssl`` itself surfaces as
    ``ssl.SSLError`` instead; both mean the same thing — no
    session, no bytes.
    """


def sha256_fingerprint(cert_der: bytes) -> str:
    """SHA-256 fingerprint of one DER certificate, lowercase hex.

    This is the only peer identity this module trusts: the
    roster is a set of these strings.
    """
    if type(cert_der) is not bytes or not cert_der:
        raise MTLSError("certificate DER bytes required")
    return hashlib.sha256(cert_der).hexdigest()


def fingerprint_of_pem(pem_bytes: bytes) -> str:
    """SHA-256 fingerprint of one PEM certificate."""
    if type(pem_bytes) is not bytes or not pem_bytes:
        raise MTLSError("PEM certificate bytes required")
    try:
        der = ssl.PEM_cert_to_DER_cert(pem_bytes.decode("ascii"))
    except Exception as e:
        raise MTLSError(f"not a PEM certificate: {e}") from e
    return sha256_fingerprint(der)


def fingerprint_of_pem_file(path) -> str:
    """SHA-256 fingerprint of the PEM certificate at ``path``."""
    with open(path, "rb") as f:
        return fingerprint_of_pem(f.read())


def _check_fingerprints(allowed) -> frozenset:
    """Validate a roster: a non-empty set of 64-hex fingerprints."""
    if not isinstance(allowed, (set, frozenset)):
        raise MTLSError("roster must be a set of SHA-256 fingerprints")
    checked = frozenset(allowed)
    if not checked:
        raise MTLSError("roster must not be empty")
    for fp in checked:
        if type(fp) is not str or len(fp) != 64 or any(
                c not in "0123456789abcdef" for c in fp):
            raise MTLSError("roster entries must be lowercase hex SHA-256")
    return checked


def _tls13_context(purpose: ssl.Purpose, *, ca_cert) -> ssl.SSLContext:
    """A TLSv1.3-only context verifying against ``ca_cert``.

    ``check_hostname`` stays off on purpose: identity is the
    fingerprint roster, checked after the handshake, never a
    DNS name or certificate subject.
    """
    ctx = ssl.create_default_context(purpose, cafile=ca_cert)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = False
    return ctx


def build_server_context(*, ca_cert, cert, key) -> ssl.SSLContext:
    """Server context: TLSv1.3 only, client certificate required.

    ``ca_cert`` is the CA the peer chain must verify against;
    ``cert`` / ``key`` are this node's own certificate and
    private key (PEM files). The roster check itself lives in
    ``MTLSTCPReceiver`` — the context only enforces the
    handshake half (chain + expiry + client cert present).
    """
    ctx = _tls13_context(ssl.Purpose.CLIENT_AUTH, ca_cert=ca_cert)
    ctx.load_cert_chain(cert, key)
    return ctx


def build_client_context(*, ca_cert, cert=None, key=None) -> ssl.SSLContext:
    """Client context: TLSv1.3 only, verifies the server chain.

    ``cert`` / ``key`` are this node's own certificate and
    private key (PEM files). Both are required in practice —
    the server requires a client certificate — but they are
    optional here so the no-client-cert negative can build a
    context without one and fail at the handshake, where the
    failure belongs.
    """
    ctx = _tls13_context(ssl.Purpose.SERVER_AUTH, ca_cert=ca_cert)
    if (cert is None) != (key is None):
        raise MTLSError("cert and key go together")
    if cert is not None:
        ctx.load_cert_chain(cert, key)
    return ctx


def verify_peer_fingerprint(ssl_object, allowed, *, role: str) -> str:
    """Check the peer certificate fingerprint against the roster.

    ``ssl_object`` is the ``ssl.SSLObject`` of an established
    TLS session (``writer.get_extra_info("ssl_object")``).
    Returns the peer fingerprint on a roster hit. Raises
    ``MTLSError`` — before any frame is read or written — when
    there is no TLS session, no peer certificate, the session
    is not TLSv1.3, or the fingerprint is not on the roster.
    """
    allowed = _check_fingerprints(allowed)
    if ssl_object is None:
        raise MTLSError(f"{role}: no TLS session")
    if ssl_object.version() != "TLSv1.3":
        raise MTLSError(
            f"{role}: TLS version is {ssl_object.version()!r}, not TLSv1.3")
    try:
        der = ssl_object.getpeercert(binary_form=True)
    except Exception as e:
        raise MTLSError(f"{role}: no peer certificate: {e}") from e
    if not der:
        raise MTLSError(f"{role}: no peer certificate")
    fingerprint = sha256_fingerprint(der)
    if fingerprint not in allowed:
        raise MTLSError(
            f"{role}: peer fingerprint {fingerprint[:16]}... not on roster")
    return fingerprint


class MTLSTCPReceiver(TCPReceiver):
    """A ``TCPReceiver`` that only accepts mTLS sessions.

    P3 is untouched: the frames, the handoff, the counters and
    ``deliver_over_p3`` are exactly the parent's. What changes
    is the socket — ``asyncio.start_server`` gets the server
    context, so the handshake runs before the connection
    callback — and the callback, which checks the peer
    certificate fingerprint against the roster before handing
    the connection to the parent. A roster miss closes the
    connection, counts ``tls_fingerprint_rejected``, and no
    frame from that peer ever reaches the handoff.
    """
    __slots__ = ("_mtls_context", "_mtls_allowed", "last_peer_tls_version")

    def __init__(self, settings, *, server_context,
                 allowed_client_fingerprints):
        if type(server_context) is not ssl.SSLContext:
            raise MTLSError("server_context must be an ssl.SSLContext")
        super().__init__(settings)
        self._mtls_context = server_context
        self._mtls_allowed = _check_fingerprints(
            allowed_client_fingerprints)
        self._counts["tls_fingerprint_rejected"] = 0
        self.last_peer_tls_version = None

    async def start(self):
        if self._server is not None or self._closed:
            raise RuntimeError("receiver cannot be started twice")
        self._server = await asyncio.start_server(
            self._connected, self.settings.host, self.settings.port,
            ssl=self._mtls_context,
            limit=HEADER.size + self.settings.max_payload,
            backlog=self.settings.max_connections)
        return self

    def _connected(self, reader, writer):
        try:
            fingerprint = verify_peer_fingerprint(
                writer.get_extra_info("ssl_object"),
                self._mtls_allowed, role="server")
        except MTLSError:
            self._counts["tls_fingerprint_rejected"] += 1
            writer.close()
            return
        self.last_peer_tls_version = writer.get_extra_info(
            "ssl_object").version()
        # Roster hit: the parent owns the connection from here.
        # The fingerprint itself is not logged — it is identity,
        # and a roster hit needs no more than the count.
        _ = fingerprint
        super()._connected(reader, writer)


async def mtls_send_frames(host: str, port: int, frames, *,
                           client_context, allowed_server_fingerprints,
                           timeout: float = 5.0) -> None:
    """One explicit send of P3 frames inside one mTLS session.

    Like ``send_frames``, but the connection is a TLSv1.3
    session on ``client_context``: the handshake verifies the
    server chain against the context's CA, and the server
    certificate fingerprint must be on
    ``allowed_server_fingerprints`` before any frame is
    written. A server-side failure the client observes raises
    ``ssl.SSLError`` (bad server chain) or ``MTLSError``
    (server fingerprint not on the roster). A client-side
    failure — the server rejecting this client's certificate —
    may only surface as a closed connection after the send
    returns (TLS 1.3 timing; see the module docstring): the
    server is the enforcement point there, and no frame from
    a rejected peer reaches the destination handoff. No
    retry, no receipt — ``drain()`` is local I/O, not remote
    acceptance.
    """
    if type(client_context) is not ssl.SSLContext:
        raise MTLSError("client_context must be an ssl.SSLContext")
    allowed = _check_fingerprints(allowed_server_fingerprints)
    if type(timeout) not in (int, float) or not math.isfinite(timeout) \
            or timeout <= 0:
        raise ValueError("finite positive send timeout required")
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=client_context), timeout)
    try:
        verify_peer_fingerprint(writer.get_extra_info("ssl_object"),
                                allowed, role="client")
        # Framing lives in the bridge, not here: encode_frames turns
        # the frames into wire bytes; this module only writes bytes
        # over the verified TLS session (boundary 2026-12-04).
        for chunk in encode_frames(frames):
            writer.write(chunk)
            await asyncio.wait_for(writer.drain(), timeout)
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout)
        except (ConnectionError, OSError):
            pass


async def send_bundle_mtls(host: str, port: int, bundle: dict, *,
                           stream_id: int, client_context,
                           allowed_server_fingerprints,
                           sequence_start: int = 0,
                           max_payload: int = DEFAULT_MAX_PAYLOAD,
                           timeout: float = 5.0) -> None:
    """One explicit send of one bundle inside one mTLS session.

    The ``send_bundle`` half of ``deliver_over_p3`` with the
    mTLS layer in front: same packing, same frames, same
    no-retry rule — only the connection is a verified TLSv1.3
    session against the fingerprint roster.
    """
    frames = pack_bundle(bundle, stream_id=stream_id,
                         sequence_start=sequence_start,
                         max_payload=max_payload)
    await mtls_send_frames(host, port, frames,
                           client_context=client_context,
                           allowed_server_fingerprints=allowed_server_fingerprints,
                           timeout=timeout)
