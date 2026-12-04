"""Q3 custody ceremony — key custody, rotation, revocation.

Iron's Q3 answers (2026-11-29, see
``docs/psat-wire-v0-revision-after-irons-answers-2026-11-29.md``):

* keypair generated on-node, private key never leaves;
* publics pinned in destination policy;
* trust changes are policy changes under the two-signature design;
* revocation is local and immediate.

What this module builds, and what it does not:

* ``NodeKeyStore`` — on-node keypair generation and load. The
  private key is written once, mode 0600, in a 0700 directory,
  and there is NO export API: no method returns private key
  bytes, and the store never transmits them. Load refuses a
  private file whose mode is not exactly 0600, a symlink, or a
  public file that disagrees with the private key. The public
  key is written beside it (0644, public material) so the
  destination operator can pin it without touching the private
  key. Keys here are PSAT node keys (machine keys). They are
  NOT human signing credentials: the repo invariant forbids a
  governed agent from creating, reading, deriving, invoking,
  enrolling, exporting, or impersonating a human signing
  credential, and the production enrollment of real signer keys
  is a genesis step this build prepares but does not perform.
  Every key exercised in tests is a clearly-labeled test
  double, generated fresh per test.
* ``TrustAnchor`` — the enrolled two-signer trust for PSAT
  trust changes: exactly two distinct enrolled signer public
  keys, fingerprints only, no private material. A trust change
  (pin a new public, rotate a node's key) is a policy change:
  it applies only when two distinct enrolled signers have
  signed the canonical change record. One signature, the same
  key twice, or an unenrolled signer is refused and nothing
  changes.
* ``revoke_key`` — revocation is local and immediate, a
  single-actor act by the destination operator, mirroring the
  existing permit revocation (``DestinationPolicy.revoke``).
  Revocation only NARROWS trust: it removes a pin and
  tombstones the fingerprint so it can never be pinned again.
  Granting trust needs two signatures because one actor must
  not grant authority alone; removing trust fails closed and
  needs no second signature. A revoked key's envelopes are
  refused at the destination with the named ``key_revoked``
  check, and a revoked key is refused again at execute time
  if revocation lands between deliver and execute. Live
  permits already issued are bearer references not bound to
  an origin node, so key revocation does not itself revoke
  them — but a PSAT permit lives at most 60 s
  (``DEFAULT_PERMIT_TTL_NS``), so the exposure window after a
  key revocation is bounded by permit expiry even if no
  permit is revoked individually.
* Rotation is one atomic trust change (``kind="rotate"``):
  pin the new public and tombstone the old fingerprint in
  the same record, under the same two signatures. There is
  no window in which the old key still works after the
  rotation lands.

The single source of truth for pinned trust is
``DestinationPolicy.pinned_keys`` (node_id ->
(public_hex, fingerprint)) plus
``DestinationPolicy.revoked_key_fingerprints`` (fingerprint ->
reason) and the append-only ``DestinationPolicy.trust_changes``
record of every applied change. ``DestinationNode.roster`` is
a read-only view of the policy's pinned keys: initial trust
is seeded at setup from local pinned data (like the pinned
handler table), and every later mutation goes through this
module, never through a roster edit.

Boundaries this module does NOT cover:

* The mTLS layer's TLS-certificate roster is a separate
  credential domain (RSA certificates, the operator's CA).
  Revoking a PSAT node key does not revoke the node's TLS
  certificate: the TLS session still opens, but no envelope
  from that node can deliver. TLS-certificate revocation
  stays an operator act (rotate the roster / CA).
* A relay's roster is courier-local. A revoked key's
  envelopes are still forwarded by a relay that has not
  updated its roster; the destination is the enforcement
  point and drops them.
* Whether the signer-custody veto (Alexandria) also applies
  to PSAT trust changes is NOT decided here — the anchor
  holds only the two signers. That is a decision for Mike.
"""
import os
import stat
import uuid

from cryptography.hazmat.primitives import serialization

from pulpo.psat.canonical import canonical_bytes, sha256_hex
from pulpo.psat.drift import GovernedClock
from pulpo.psat.keys import NodeKey

TRUST_CHANGE_SCHEMA = "pulpo.psat-trust-change.v1"

_PRIVATE_FILENAME = "node_key.pem"
_PUBLIC_FILENAME = "node_public.pem"


class CustodyError(ValueError):
    """The custody ceremony refused: bad key material, bad
    permissions, bad change, or missing/invalid signatures.

    Raised before anything changes, so a refused ceremony
    never half-applies.
    """


# -- on-node key store -------------------------------------------------


class NodeKeyStore:
    """On-node custody for one PSAT node keypair.

    ``generate()`` creates the keypair on this node and writes
    it; ``load()`` reads it back. The private key never leaves
    this object: there is no export, serialization, or network
    method. ``public_hex`` / ``fingerprint`` expose only public
    material, for pinning.
    """

    def __init__(self, directory: str):
        if type(directory) is not str or not directory:
            raise CustodyError("key store directory required")
        self.directory = directory
        self._key: NodeKey | None = None

    @property
    def private_path(self) -> str:
        return os.path.join(self.directory, _PRIVATE_FILENAME)

    @property
    def public_path(self) -> str:
        return os.path.join(self.directory, _PUBLIC_FILENAME)

    def exists(self) -> bool:
        return os.path.exists(self.private_path)

    def generate(self) -> NodeKey:
        """Generate a fresh keypair on this node.

        Refuses if a key already exists: re-keying is a
        rotation ceremony, not a re-generate. The private file
        is created with O_EXCL at mode 0600 in a 0700
        directory, so no other key can be substituted under
        it and no other user can read it.
        """
        if self.exists():
            raise CustodyError(
                "a node key already exists here: re-keying is a "
                "rotation ceremony, not a re-generate")
        os.makedirs(self.directory, exist_ok=True)
        os.chmod(self.directory, 0o700)
        key = NodeKey.generate()
        private_pem = key.private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())
        fd = os.open(self.private_path,
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, private_pem)
        finally:
            os.close(fd)
        public_pem = key.public.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        with open(self.public_path, "wb") as f:
            f.write(public_pem)
        os.chmod(self.public_path, 0o644)
        self._key = key
        return key

    def load(self) -> NodeKey:
        """Load this node's keypair.

        Refuses a private file that is a symlink, unreadable,
        or whose mode is not exactly 0600, and a public file
        that disagrees with the private key. The private key
        is held in memory only, as ``NodeKey`` holds it.
        """
        if os.path.islink(self.private_path):
            raise CustodyError("node private key must not be a symlink")
        if not os.path.exists(self.private_path):
            raise CustodyError("no node key in this store: generate one first")
        mode = stat.S_IMODE(os.stat(self.private_path).st_mode)
        if mode != 0o600:
            raise CustodyError(
                f"node private key mode is {oct(mode)}, not 0600: "
                "refusing to load a key other users can read")
        with open(self.private_path, "rb") as f:
            private_pem = f.read()
        try:
            private_key = serialization.load_pem_private_key(
                private_pem, password=None)
        except Exception as e:
            raise CustodyError(f"node private key does not parse: {e}") from e
        key = NodeKey(private_key)
        if os.path.exists(self.public_path):
            with open(self.public_path, "rb") as f:
                public_pem = f.read()
            try:
                public_key = serialization.load_pem_public_key(public_pem)
            except Exception as e:
                raise CustodyError(
                    f"node public key does not parse: {e}") from e
            if public_key.public_bytes_raw() != key.public_bytes:
                raise CustodyError(
                    "node public key does not match the private key")
        self._key = key
        return key

    @property
    def key(self) -> NodeKey:
        """The loaded / generated key. Raises until generate/load."""
        if self._key is None:
            raise CustodyError("no key loaded: generate or load one first")
        return self._key

    @property
    def public_hex(self) -> str:
        return self.key.public_hex

    @property
    def fingerprint(self) -> str:
        return self.key.fingerprint

    @staticmethod
    def read_public(public_path: str) -> tuple[str, str]:
        """Read a public key file WITHOUT touching any private
        key. Returns (public_hex, fingerprint). This is the
        handoff the destination operator pins from: the origin
        hands over its public file, never its private key.
        """
        if os.path.islink(public_path):
            raise CustodyError("public key file must not be a symlink")
        with open(public_path, "rb") as f:
            public_pem = f.read()
        try:
            public_key = serialization.load_pem_public_key(public_pem)
        except Exception as e:
            raise CustodyError(f"public key does not parse: {e}") from e
        public_hex = public_key.public_bytes_raw().hex()
        return public_hex, sha256_hex(public_key.public_bytes_raw())


# -- two-signature trust -----------------------------------------------


def _check_public_hex(public_hex: str) -> bytes:
    if type(public_hex) is not str:
        raise CustodyError("public_hex must be hex text")
    try:
        raw = bytes.fromhex(public_hex)
    except ValueError as e:
        raise CustodyError(f"public_hex is not hex: {e}") from e
    if len(raw) != 32:
        raise CustodyError("public_hex must be a 32-byte Ed25519 public key")
    return raw


def _check_fingerprint(fingerprint: str) -> None:
    if (type(fingerprint) is not str or len(fingerprint) != 64
            or any(c not in "0123456789abcdef" for c in fingerprint)):
        raise CustodyError("fingerprint must be lowercase hex SHA-256")


class TrustAnchor:
    """The enrolled two-signer trust for PSAT trust changes.

    Exactly two distinct enrolled signer keys, fingerprints
    only — no private material, no enrollment here. The
    signers are (key_id, public_hex) pairs; key_ids and
    fingerprints must both be distinct, so one key cannot
    enroll twice under two names and two names cannot enroll
    one key. Production enrollment of the real signer keys
    is a genesis step, not performed by this code.
    """

    def __init__(self, signers):
        signers = tuple(signers)
        if len(signers) != 2:
            raise CustodyError(
                "trust anchor enrolls exactly two signer keys")
        seen_ids: set[str] = set()
        seen_fps: set[str] = set()
        checked = []
        for entry in signers:
            if (not isinstance(entry, (tuple, list)) or len(entry) != 2):
                raise CustodyError("each signer is a (key_id, public_hex) pair")
            key_id, public_hex = entry
            if type(key_id) is not str or not key_id or key_id != key_id.strip():
                raise CustodyError("signer key_id must be non-empty canonical text")
            _check_public_hex(public_hex)
            fingerprint = sha256_hex(bytes.fromhex(public_hex))
            if key_id in seen_ids:
                raise CustodyError("enrolled signer key ids must be distinct")
            if fingerprint in seen_fps:
                raise CustodyError("enrolled signer keys must be distinct")
            seen_ids.add(key_id)
            seen_fps.add(fingerprint)
            checked.append((key_id, public_hex, fingerprint))
        self.signers = tuple(checked)

    @property
    def signer_key_ids(self) -> tuple[str, str]:
        return (self.signers[0][0], self.signers[1][0])

    def public_hex_for(self, key_id: str) -> str | None:
        for enrolled_id, public_hex, _fp in self.signers:
            if enrolled_id == key_id:
                return public_hex
        return None

    def verify(self, change: dict, signatures) -> tuple[str, str]:
        """Verify two distinct enrolled signatures over the
        canonical change record. Returns the signer key_ids in
        the order signed. Raises CustodyError on any failure —
        one signature, the same key twice, an unenrolled
        signer, or a bad signature — and nothing is verified
        past the failure.
        """
        signatures = list(signatures)
        if len(signatures) != 2:
            raise CustodyError(
                "a trust change needs exactly two signatures")
        seen: set[str] = set()
        verified: list[str] = []
        record = canonical_bytes(change)
        for sig in signatures:
            if not isinstance(sig, dict):
                raise CustodyError("each signature is a {key_id, signature} dict")
            key_id = sig.get("key_id")
            signature_hex = sig.get("signature")
            if type(key_id) is not str or type(signature_hex) is not str:
                raise CustodyError("each signature needs key_id + signature text")
            if key_id in seen:
                raise CustodyError(
                    f"signer {key_id} signed twice: two DISTINCT signers required")
            public_hex = self.public_hex_for(key_id)
            if public_hex is None:
                raise CustodyError(f"signer {key_id} is not enrolled")
            if not NodeKey.verify_bytes(public_hex, record, signature_hex):
                raise CustodyError(f"signature from {key_id} does not verify")
            seen.add(key_id)
            verified.append(key_id)
        return (verified[0], verified[1])


def sign_change(key_id: str, key: NodeKey, change: dict) -> dict:
    """One enrolled signer signs a trust change record.
    Returns {"key_id", "signature"} (hex Ed25519 over the
    canonical change bytes). The signer holds its own key;
    this function only signs what it is given.
    """
    return {"key_id": key_id,
            "signature": key.sign_bytes(canonical_bytes(change))}


# -- trust changes (pin / rotate: two signatures) -----------------------


def propose_trust_change(*, kind: str, node_id: str, public_hex: str,
                         reason: str,
                         supersedes_fingerprint: str | None = None,
                         issued_at_ns: int | None = None) -> dict:
    """Build the canonical trust-change record for signing.

    ``kind`` is "pin" (trust a new public for a node) or
    "rotate" (pin the new public and tombstone the old
    fingerprint, atomically). The fingerprint is derived
    from the public, never caller-supplied, so a change
    cannot pin a public under another key's fingerprint.
    Revocation is NOT a change record: see ``revoke_key``.
    """
    if kind not in ("pin", "rotate"):
        raise CustodyError('trust change kind must be "pin" or "rotate"')
    if type(node_id) is not str or not node_id or node_id != node_id.strip():
        raise CustodyError("node_id must be non-empty canonical text")
    if type(reason) is not str or not reason or reason != reason.strip():
        raise CustodyError("reason must be non-empty canonical text")
    _check_public_hex(public_hex)
    fingerprint = sha256_hex(bytes.fromhex(public_hex))
    if kind == "rotate":
        if supersedes_fingerprint is None:
            raise CustodyError("rotate needs supersedes_fingerprint")
        _check_fingerprint(supersedes_fingerprint)
        if supersedes_fingerprint == fingerprint:
            raise CustodyError("rotate must change the fingerprint")
    elif supersedes_fingerprint is not None:
        raise CustodyError("pin takes no supersedes_fingerprint")
    return {
        "schema": TRUST_CHANGE_SCHEMA,
        "change_id": uuid.uuid4().hex,
        "kind": kind,
        "node_id": node_id,
        "public_hex": public_hex,
        "fingerprint": fingerprint,
        "supersedes_fingerprint": supersedes_fingerprint,
        "reason": reason,
        "issued_at_ns": (GovernedClock.wall_ns() if issued_at_ns is None
                         else issued_at_ns),
    }


def apply_trust_change(policy, change: dict, signatures, anchor: TrustAnchor,
                       *, now_ns: int | None = None) -> dict:
    """Verify two enrolled signatures, then apply a pin/rotate
    to the destination policy's pinned keys.

    Fail-closed at every step, in order: the record must be
    well-formed, both signatures must verify against the
    anchor, the pin must not collide with existing trust or
    a revocation tombstone, and a rotate must supersede the
    fingerprint currently pinned for that node. Only then
    does the roster change, and the applied record (with
    signer key_ids) is appended to ``policy.trust_changes``.
    A refusal raises CustodyError and changes nothing.
    """
    if type(change) is not dict or change.get("schema") != TRUST_CHANGE_SCHEMA:
        raise CustodyError("unsupported trust change schema")
    kind = change.get("kind")
    if kind not in ("pin", "rotate"):
        raise CustodyError('trust change kind must be "pin" or "rotate"')
    node_id = change.get("node_id")
    public_hex = change.get("public_hex")
    fingerprint = change.get("fingerprint")
    supersedes = change.get("supersedes_fingerprint")
    reason = change.get("reason")
    if (type(node_id) is not str or not node_id
            or type(reason) is not str or not reason):
        raise CustodyError("trust change needs node_id + reason")
    _check_public_hex(public_hex)
    _check_fingerprint(fingerprint)
    if fingerprint != sha256_hex(bytes.fromhex(public_hex)):
        raise CustodyError("trust change fingerprint does not match its public key")
    if kind == "rotate":
        _check_fingerprint(supersedes)
    # Signatures before state: an unsigned change changes nothing.
    signer_ids = anchor.verify(change, signatures)
    pinned = policy.pinned_keys
    revoked = policy.revoked_key_fingerprints
    if fingerprint in revoked:
        raise CustodyError(
            f"fingerprint {fingerprint[:16]}... is revoked and can never be pinned again")
    current = pinned.get(node_id)
    if kind == "pin":
        if current is not None:
            if current[1] == fingerprint:
                raise CustodyError(
                    f"{node_id} is already pinned with this fingerprint")
            raise CustodyError(
                f"{node_id} is already pinned with a different key: "
                "rotate it, do not pin over it")
    else:  # rotate
        if current is None:
            raise CustodyError(
                f"cannot rotate {node_id}: no key is currently pinned for it")
        if current[1] != supersedes:
            raise CustodyError(
                "rotate supersedes a fingerprint that is not the one "
                f"currently pinned for {node_id}")
    now = GovernedClock.wall_ns() if now_ns is None else now_ns
    if kind == "rotate":
        revoked[supersedes] = f"rotated: {reason}"
        policy.trust_changes.append({
            "schema": TRUST_CHANGE_SCHEMA, "kind": "revoke",
            "node_id": node_id, "fingerprint": supersedes,
            "reason": f"rotated: {reason}", "actor": "trust-change",
            "change_id": change["change_id"], "at_ns": now,
        })
    pinned[node_id] = (public_hex, fingerprint)
    applied = dict(change)
    applied["signer_key_ids"] = list(signer_ids)
    applied["applied_at_ns"] = now
    policy.trust_changes.append(applied)
    return applied


# -- revocation (local, immediate, single-actor) ------------------------


def revoke_key(policy, *, fingerprint: str, reason: str,
               node_id: str | None = None,
               now_ns: int | None = None) -> dict:
    """Revoke a node key locally and immediately.

    Single-actor, no signatures: revocation only narrows
    trust. The fingerprint is tombstoned (it can never be
    pinned again) and any pin holding it is removed at once,
    so the next envelope sealed with that key is refused
    with ``key_revoked``. A tombstone is kept even for a
    fingerprint that was never pinned, so a compromised key
    cannot be pinned later. The act is recorded in
    ``policy.trust_changes``. Live permits are NOT revoked
    by this call (they are bearer references, not bound to
    an origin node) — they die by their own ≤60 s expiry.
    """
    _check_fingerprint(fingerprint)
    if type(reason) is not str or not reason or reason != reason.strip():
        raise CustodyError("revocation reason must be non-empty canonical text")
    if node_id is not None and (type(node_id) is not str or not node_id):
        raise CustodyError("node_id must be non-empty canonical text")
    now = GovernedClock.wall_ns() if now_ns is None else now_ns
    # Validate before mutating: a node_id mismatch refuses
    # with nothing changed.
    removed = None
    for pinned_id, (_pub, fp) in policy.pinned_keys.items():
        if fp == fingerprint:
            removed = pinned_id
            break
    if node_id is not None and removed is not None and removed != node_id:
        raise CustodyError(
            f"fingerprint belongs to {removed}, not {node_id}")
    if removed is not None:
        del policy.pinned_keys[removed]
    policy.revoked_key_fingerprints[fingerprint] = reason
    record = {
        "schema": TRUST_CHANGE_SCHEMA, "kind": "revoke",
        "node_id": node_id if node_id is not None else removed,
        "fingerprint": fingerprint, "reason": reason,
        "actor": "local-operator", "at_ns": now,
    }
    policy.trust_changes.append(record)
    return record
