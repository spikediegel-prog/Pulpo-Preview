"""Canonical kernel state backends.

The state backend persists replay guards, one-use permits, directives, and the
audit chain for the existing governance kernel. It is storage for that kernel,
not another router, policy engine, or evidence ledger.
"""

from __future__ import annotations

from contextlib import closing
import copy
from dataclasses import dataclass
from hashlib import sha256
import hmac
import json
from os import PathLike
from pathlib import Path
import re
import sqlite3
from threading import RLock
import time
from typing import Any, Callable, Collection, Iterator, Mapping, Protocol

from .audit_parallel import audit_row_has_valid_types
from .database_activity import ObservedConnection


# Reuse the unchanged encoder configuration; per-call state stays in encode().
_CANONICAL_ENCODER = json.JSONEncoder(sort_keys=True, separators=(",", ":"))

# Shared definitions bind publication and subsequent startup validation to the
# same protections. Names alone do not establish what a stored trigger does.
_AUDIT_HEAD_TRIGGERS = {
    "audit_head_check_insert": """
        CREATE TRIGGER audit_head_check_insert BEFORE INSERT ON audit BEGIN
            SELECT CASE WHEN
                (SELECT COUNT(*) FROM audit_head) != 1 OR
                NOT EXISTS (SELECT 1 FROM audit_head WHERE id = 1
                    AND sequence = COALESCE((SELECT sequence FROM audit ORDER BY sequence DESC LIMIT 1), 0)
                    AND hash = COALESCE((SELECT hash FROM audit ORDER BY sequence DESC LIMIT 1),
                        '0000000000000000000000000000000000000000000000000000000000000000')
                    AND hash = NEW.previous_hash)
                THEN RAISE(ABORT, 'audit head missing or mismatched') END;
        END
    """,
    "audit_head_advance": """
        CREATE TRIGGER audit_head_advance AFTER INSERT ON audit BEGIN
            UPDATE audit_head SET sequence = NEW.sequence, hash = NEW.hash WHERE id = 1;
        END
    """,
}


def _normalized_trigger_sql(sql: str) -> str:
    return " ".join(sql.split()).rstrip(";").casefold()


def _canonical(value: Any) -> bytes:
    return _CANONICAL_ENCODER.encode(value).encode()


class AuditSigningKey(Protocol):
    """The signer/verifier seam for audit records.

    A state backend holds one of these: it signs each appended
    record's hash and verifies every signature on the chain at boot.
    ``AuditSigner`` (HMAC) is the original implementation;
    ``Ed25519AuditSigner`` adds the asymmetric era, and
    ``CompositeAuditSigner`` verifies across eras during a
    transition. Verification is the security-critical half: a
    missing, malformed, or wrong-era signature must never verify.
    """

    algorithm: str

    def sign(self, record_hash: str) -> str: ...

    def verify(self, record_hash: str, signature: Any) -> bool: ...


#: Audit signature algorithms, ordered oldest era first. The order is
#: the era order: once a chain carries a signature from a later era,
#: a signature from an earlier era is a downgrade and is refused at
#: verification (see GovernanceKernel.verify_audit_report).
AUDIT_SIGNATURE_ALGORITHMS = ("hmac-sha256", "ed25519")

_ED25519_SIGNATURE_PREFIX = "ed25519:"


def audit_signature_algorithm(signature: Any) -> str | None:
    """Classify a stored audit signature value by era.

    HMAC-era signatures are the bare 64-character lowercase hex of the
    original record shape — byte-identical to every signature written
    before the Ed25519 era existed, so existing chains classify
    without any record being rewritten. Ed25519-era signatures carry
    the explicit ``ed25519:`` tag over the 128-character hex of the
    64-byte signature. Anything else — including a bare tag with no
    well-formed signature behind it — is malformed and classifies as
    None: it verifies under no era.
    """

    if not isinstance(signature, str) or not signature:
        return None
    if signature.startswith(_ED25519_SIGNATURE_PREFIX):
        encoded = signature[len(_ED25519_SIGNATURE_PREFIX):]
        if len(encoded) == 128 and all(
            character in "0123456789abcdef" for character in encoded
        ):
            return "ed25519"
        return None
    if len(signature) == 64 and all(
        character in "0123456789abcdef" for character in signature
    ):
        return "hmac-sha256"
    return None


class AuditSigner:
    """HMAC-SHA256 signer/verifier for audit records (Phase 2, Item 1).

    One signer per deployment, keyed by a dedicated ``audit-secret``
    that is deliberately NOT the kernel secret: a single theft must not
    yield both permit minting and undetectable history forgery. The
    signature covers the record's own ``hash`` and is stored as a
    sibling field, excluded from the hashed body — the exact pattern
    ``AuditAnchor`` uses (``signing_payload()`` excludes ``signature``).
    The field is algorithm-agile: the Ed25519 signer below succeeds
    this class behind the same record shape without changing the
    chain math. Verification is constant-time; a missing, non-string,
    malformed, or wrong-era signature never verifies.
    """

    algorithm = "hmac-sha256"

    def __init__(self, secret: bytes) -> None:
        if not secret:
            raise ValueError("audit secret must be non-empty")
        self._secret = secret

    def sign(self, record_hash: str) -> str:
        if not isinstance(record_hash, str):
            raise TypeError("record hash must be a string")
        return hmac.new(self._secret, record_hash.encode("utf-8"), sha256).hexdigest()

    def verify(self, record_hash: str, signature: Any) -> bool:
        if audit_signature_algorithm(signature) != "hmac-sha256":
            # A tagged Ed25519-era value, or anything malformed, is
            # not an HMAC signature and never verifies as one.
            return False
        try:
            expected = self.sign(record_hash)
        except (AttributeError, TypeError, ValueError):
            return False
        return hmac.compare_digest(expected, signature)


def _ed25519_private_key_class() -> Any:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError as exc:
        raise RuntimeError(
            "Ed25519 audit signing requires the pulpo[authority] extra"
        ) from exc
    return Ed25519PrivateKey


def _ed25519_public_key_class() -> Any:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise RuntimeError(
            "Ed25519 audit verification requires the pulpo[authority] extra"
        ) from exc
    return Ed25519PublicKey


class Ed25519AuditVerifier:
    """Verification-only audit signer pinned to one Ed25519 public key.

    This is the publishable half of the Ed25519 era: anyone holding
    the public key — exported as a standalone artifact (see
    ``Ed25519AuditSigner.public_artifact``) — can verify an
    Ed25519-era chain without holding any deployment secret, the
    property the symmetric HMAC era cannot offer. It holds no private
    material and cannot sign.
    """

    algorithm = "ed25519"

    def __init__(self, public_key: bytes) -> None:
        if len(public_key) != 32:
            raise ValueError("Ed25519 public_key must be exactly 32 bytes")
        self._public_key_bytes = bytes(public_key)
        self._public_key = _ed25519_public_key_class().from_public_bytes(
            self._public_key_bytes
        )
        self.key_fingerprint = sha256(self._public_key_bytes).hexdigest()

    @classmethod
    def from_public_key_hex(cls, text: str) -> "Ed25519AuditVerifier":
        if not isinstance(text, str):
            raise TypeError("public key hex must be a string")
        try:
            public_key = bytes.fromhex(text.strip())
        except ValueError as exc:
            raise ValueError("public key hex is malformed") from exc
        return cls(public_key)

    @classmethod
    def from_artifact(cls, artifact: dict[str, Any]) -> "Ed25519AuditVerifier":
        """Build a verifier from a published verification-key artifact.

        The artifact's fingerprint is checked against the key it
        carries: a substituted key under a copied fingerprint (or the
        reverse) is refused here, before any chain is trusted to it.
        """

        if not isinstance(artifact, dict):
            raise TypeError("verification-key artifact must be a mapping")
        if artifact.get("algorithm") != "ed25519":
            raise ValueError("verification-key artifact is not an Ed25519 key")
        verifier = cls.from_public_key_hex(artifact.get("public_key"))
        fingerprint = artifact.get("key_fingerprint")
        if fingerprint is not None and fingerprint != verifier.key_fingerprint:
            raise ValueError(
                "verification-key artifact fingerprint does not match its key"
            )
        return verifier

    def public_key_bytes(self) -> bytes:
        return self._public_key_bytes

    def public_key_hex(self) -> str:
        return self._public_key_bytes.hex()

    def sign(self, record_hash: str) -> str:
        raise RuntimeError("an Ed25519 audit verifier holds no signing key")

    def verify(self, record_hash: str, signature: Any) -> bool:
        if audit_signature_algorithm(signature) != "ed25519":
            # A bare HMAC-era value, or anything malformed, is not an
            # Ed25519 signature and never verifies as one.
            return False
        encoded = signature[len(_ED25519_SIGNATURE_PREFIX):]
        if len(encoded) != 128 or any(
            character not in "0123456789abcdef" for character in encoded
        ):
            return False
        if not isinstance(record_hash, str):
            return False
        try:
            from cryptography.exceptions import InvalidSignature

            self._public_key.verify(
                bytes.fromhex(encoded), record_hash.encode("utf-8")
            )
        except (InvalidSignature, ValueError):
            return False
        return True


class Ed25519AuditSigner:
    """Ed25519 signer/verifier for audit records.

    The asymmetric successor to ``AuditSigner``: the signature still
    covers the record's ``hash`` and is stored as the same sibling
    field, but the stored value is tagged (``ed25519:<hex>``) so a
    chain can carry both eras and verification can dispatch per
    record. The private key is a 32-byte seed held as a custody file
    (hex text in an owner-only file beside the state it attests —
    the ``audit-secret`` pattern, with asymmetric custody: the file
    is the deployment's signing key and must never be published);
    the public key is exportable as a standalone artifact for
    publication, so third parties verify with
    ``Ed25519AuditVerifier`` and no secret at all.
    """

    algorithm = "ed25519"

    def __init__(self, private_key: bytes) -> None:
        if len(private_key) != 32:
            raise ValueError("Ed25519 private_key must be exactly 32 bytes")
        self._private_key = _ed25519_private_key_class().from_private_bytes(
            bytes(private_key)
        )
        self._verifier = Ed25519AuditVerifier(self.public_key_bytes())

    @classmethod
    def generate(cls) -> "Ed25519AuditSigner":
        private_key = _ed25519_private_key_class().generate()
        from cryptography.hazmat.primitives import serialization

        seed = private_key.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        return cls(seed)

    @classmethod
    def from_custody_file(cls, path: str | PathLike[str]) -> "Ed25519AuditSigner":
        """Load the signing key from its custody file.

        The file holds the 32-byte seed as hex text (the deployment
        secret-file shape). Loading never creates or repairs the
        file: provisioning is an explicit operator act
        (``save_custody_file``), mirroring the load-only half of the
        ops secret custody split.
        """

        with open(path, "rb") as handle:
            raw = handle.read()
        try:
            seed = bytes.fromhex(raw.decode("utf-8").strip())
        except (UnicodeDecodeError, ValueError):
            seed = raw.strip()
        if len(seed) != 32:
            raise ValueError("Ed25519 audit custody file is malformed")
        return cls(seed)

    def save_custody_file(self, path: str | PathLike[str]) -> None:
        """Write the signing key to a new owner-only custody file.

        Refuses to overwrite: a collision means a key already lives
        there, and silently replacing a deployment's audit signing
        key would orphan every chain it signed. The caller owns the
        path; rotation is generate-new + re-provision, never an
        in-place rewrite.
        """

        import os
        import stat as _stat

        seed = self._seed_bytes()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.fchmod(fd, _stat.S_IRUSR | _stat.S_IWUSR)
            view = memoryview((seed.hex() + "\n").encode("utf-8"))
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)

    def _seed_bytes(self) -> bytes:
        from cryptography.hazmat.primitives import serialization

        return self._private_key.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )

    def public_key_bytes(self) -> bytes:
        from cryptography.hazmat.primitives import serialization

        return self._private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    def public_key_hex(self) -> str:
        return self._verifier.public_key_hex()

    @property
    def key_fingerprint(self) -> str:
        return self._verifier.key_fingerprint

    def public_artifact(self) -> dict[str, Any]:
        """The publishable verification-key artifact for this signer.

        Carries everything a third party needs to verify an
        Ed25519-era chain and nothing that can sign: the algorithm,
        the public key, and its fingerprint. Suitable for publication
        at a well-known evidence URL.
        """

        return {
            "schema": "pulpo.audit-verification-key.v1",
            "algorithm": "ed25519",
            "public_key": self.public_key_hex(),
            "key_fingerprint": self.key_fingerprint,
        }

    def verifier(self) -> Ed25519AuditVerifier:
        """The verification-only half of this signer."""

        return self._verifier

    def sign(self, record_hash: str) -> str:
        if not isinstance(record_hash, str):
            raise TypeError("record hash must be a string")
        signature = self._private_key.sign(record_hash.encode("utf-8"))
        return _ED25519_SIGNATURE_PREFIX + signature.hex()

    def verify(self, record_hash: str, signature: Any) -> bool:
        return self._verifier.verify(record_hash, signature)


class CompositeAuditSigner:
    """Dual-era audit signer: signs in the current era, verifies all.

    The transition handle. ``signer`` (when given) signs every new
    record — during an HMAC → Ed25519 transition it is the Ed25519
    signer; with no signer the composite is verification-only.
    ``verifiers`` carries one verifier per era the chain may contain
    (the signer's own era is included automatically). Verification
    dispatches on the record's own signature form, so a mixed chain
    verifies end to end, while a record signed in an era the
    deployment never configured verification for is refused — there
    is nothing it could be verified against. Era monotonicity (no
    downgrade after a transition) is enforced by the kernel's
    verification pass, which classifies each signature with
    ``audit_signature_algorithm``.
    """

    def __init__(
        self,
        signer: AuditSigningKey | None = None,
        verifiers: Any = (),
    ) -> None:
        self._signer = signer
        by_algorithm: dict[str, AuditSigningKey] = {}
        for verifier in verifiers:
            by_algorithm[verifier.algorithm] = verifier
        if signer is not None:
            by_algorithm.setdefault(signer.algorithm, signer)
        self._verifiers = by_algorithm
        self.algorithm = signer.algorithm if signer is not None else "dual-era"

    def sign(self, record_hash: str) -> str:
        if self._signer is None:
            raise RuntimeError("this composite audit signer is verification-only")
        return self._signer.sign(record_hash)

    def verify(self, record_hash: str, signature: Any) -> bool:
        algorithm = audit_signature_algorithm(signature)
        if algorithm is None:
            return False
        verifier = self._verifiers.get(algorithm)
        if verifier is None:
            return False
        return verifier.verify(record_hash, signature)


def _audit_record_with_payload_bytes(previous_hash: str, event: str, payload: dict[str, Any], timestamp_ns: int, signer: AuditSigningKey | None = None) -> tuple[dict[str, Any], bytes]:
    """Build one audit record and its canonical payload bytes, serializing once.

    The canonical body keys sort as event < payload < previous_hash <
    timestamp_ns, so the canonical body bytes are exactly the concatenation
    below: one canonical dump of the payload, reused for the hash and for
    storage, instead of a body dump plus a second payload dump. The small
    scalars are still dumped per field, so their encoding is exactly the
    canonical one for any JSON value. Byte-identical to the two-dump path
    by construction; pinned by tests/test_memory_first_byte_identity.py
    across the adversarial corpus (lone surrogates, non-ASCII, emoji,
    nested payloads, big ints).
    """
    payload_bytes = _canonical(payload)
    body_bytes = (
        b'{"event":' + _canonical(event)
        + b',"payload":' + payload_bytes
        + b',"previous_hash":' + _canonical(previous_hash)
        + b',"timestamp_ns":' + _canonical(timestamp_ns)
        + b'}'
    )
    record: dict[str, Any] = {
        "event": event,
        "payload": payload,
        "previous_hash": previous_hash,
        "timestamp_ns": timestamp_ns,
        "hash": sha256(body_bytes).hexdigest(),
    }
    if signer is not None:
        # The signature is computed over the record hash and stored as a
        # sibling field: it is NOT part of the hashed body, so the
        # unkeyed chain math is unchanged and old verifiers recomputing
        # the body still agree on the hash. Verification of the
        # signature is the kernel's job (verify_audit), not this
        # constructor's.
        record["signature"] = signer.sign(record["hash"])
    return record, payload_bytes


def _audit_record(previous_hash: str, event: str, payload: dict[str, Any], timestamp_ns: int, signer: AuditSigningKey | None = None) -> dict[str, Any]:
    """Single-record constructor; the payload bytes are discarded here.

    Callers that also store the payload (SQLiteKernelState._append_many)
    use _audit_record_with_payload_bytes directly so the payload is
    canonicalized once, not twice.
    """
    record, _payload_bytes = _audit_record_with_payload_bytes(
        previous_hash, event, payload, timestamp_ns, signer=signer
    )
    return record


@dataclass(frozen=True)
class ApprovalUse:
    approval_id: str
    nonce: str
    audit_payload: dict[str, Any]
    ceremony_evidence_id: str | None = None


def _approval_audit_payload(approval: ApprovalUse) -> dict[str, Any]:
    """The approval_verified payload the backend records for an approval.

    Ceremony single-use is enforced by scanning recorded
    approval_verified payloads for the evidence id (both backends), so
    the recorded payload must carry the id that was checked -- as a
    fact the backend records, not one the caller may omit or misstate.
    The kernel already embeds the same id; a payload naming a
    different id is corrected to the checked one, so the record can
    never disagree with the replay check it is evidence for.
    (Canonical #342 records ceremony use in state inside the locked
    issue transition; this is the Preview-shape equivalent.)
    """

    if approval.ceremony_evidence_id is None:
        return approval.audit_payload
    return {**approval.audit_payload, "ceremony_evidence_id": approval.ceremony_evidence_id}


@dataclass(frozen=True)
class LeaseIssuance:
    """The governed facts of one kernel lease issuance.

    A lease (actuation lease port, canonical PR #383) is recorded atomically with
    its directive binding at issuance — unlike a permit, whose
    binding is a separate governed step, a lease's binding is
    intrinsic: the artifact authorizes bounded physical actuation
    under exactly one directive, and an unbound lease is precisely
    the Autonomous shape this port exists to retire. The store
    records the binding, the signed expiry, the command budget, the
    sequence floor, and the mandatory safe fallback in the same
    transition that records the issuance, so the consume-time checks
    below are computed from governed records, never from quantities
    a caller presents later.
    """

    lease_digest: str
    binding: DirectivePermitBinding
    expires_at_ns: int
    max_commands: int
    sequence_floor: int
    safe_fallback: str

    def audit_payload(self) -> dict[str, Any]:
        return {
            "lease_digest": self.lease_digest,
            **self.binding.audit_payload(),
            "expires_at_ns": self.expires_at_ns,
            "max_commands": self.max_commands,
            "sequence_floor": self.sequence_floor,
            "safe_fallback": self.safe_fallback,
        }


@dataclass
class _LeaseEntry:
    """Mutable consume-side counters for one issued lease (in-memory)."""

    lease_digest: str
    intent_hash: str
    binding: DirectivePermitBinding
    expires_at_ns: int
    max_commands: int
    sequence_floor: int
    safe_fallback: str
    commands_used: int = 0
    last_sequence: int | None = None


@dataclass(frozen=True)
class DirectivePermitBinding:
    directive_id: str
    version: int
    directive_hash: str
    issued_at_ns: int
    expires_at_ns: int
    parent_directive_hash: str | None = None
    # Cumulative disclosure budget (port of canonical PR #369, kernel
    # build item #1): when the governing directive carries an
    # aggregate budget, the projection records the evaluated intent's
    # budget facts on the binding at issuance. The consume-time
    # check-and-debit is computed from this governed record — never
    # from a quantity the caller presents at release time. All three
    # stay None for permits under budget-less directives, and the
    # audit payload below is then byte-identical to the pre-budget
    # shape.
    budget_principal: str | None = None
    budget_session_id: str | None = None
    budget_cost: int | None = None

    def audit_payload(self) -> dict[str, Any]:
        payload = {
            "directive_id": self.directive_id,
            "directive_version": self.version,
            "directive_hash": self.directive_hash,
            "directive_issued_at_ns": self.issued_at_ns,
            "directive_expires_at_ns": self.expires_at_ns,
        }
        if self.parent_directive_hash is not None:
            payload["parent_directive_hash"] = self.parent_directive_hash
        if self.budget_cost is not None:
            payload["budget_principal"] = self.budget_principal
            payload["budget_session_id"] = self.budget_session_id
            payload["budget_cost"] = self.budget_cost
        return payload


_BUDGET_SCOPE_COMPONENTS = frozenset({"directive", "principal", "session"})


@dataclass(frozen=True)
class DirectiveBudget:
    """One directive's aggregate (cumulative) budget policy.

    ``ceiling`` is the maximum total cost consumable under the
    budget, in the same units as ``Intent.cost``. ``scope`` names the
    bucket the total accumulates over: a non-empty combination of
    ``directive``, ``principal``, and ``session`` that always
    includes ``directive`` (a bucket is owned by exactly one
    directive definition, so its ceiling is never ambiguous).
    ``session_reset`` states whether opening a new session starts a
    fresh allowance: it must agree with the scope — a scope that
    includes ``session`` gives every session its own bucket, which
    IS a reset, and the policy says so; a scope without ``session``
    shares one bucket across sessions, which is no reset, and the
    policy says that too. A disagreement is a malformed policy and
    fails closed here, at construction, identically everywhere the
    policy is read. There is no silent reset.
    """

    ceiling: int
    scope: tuple[str, ...]
    session_reset: bool

    def __post_init__(self) -> None:
        if isinstance(self.ceiling, bool) or not isinstance(self.ceiling, int) or self.ceiling < 0:
            raise ValueError("directive budget ceiling is invalid")
        if not isinstance(self.session_reset, bool):
            raise ValueError("directive budget session_reset must be boolean")
        scope = tuple(self.scope)
        if (
            not scope
            or len(set(scope)) != len(scope)
            or not set(scope) <= _BUDGET_SCOPE_COMPONENTS
        ):
            raise ValueError("directive budget scope is invalid")
        if "directive" not in scope:
            raise ValueError("directive budget scope must include the directive")
        if ("session" in scope) != self.session_reset:
            raise ValueError("directive budget session reset must match its scope")
        object.__setattr__(self, "scope", scope)


def budget_scope_key(
    scope: tuple[str, ...],
    *,
    directive_id: str,
    version: int,
    principal: str,
    session_id: str,
) -> str:
    """The canonical ledger key for one budget bucket.

    Built as a hash of the canonical JSON of exactly the components
    the scope names, so caller-controlled principal/session strings
    cannot collide buckets through separator injection, and a
    component the scope does not name cannot split the bucket.
    """

    components: dict[str, Any] = {}
    for component in scope:
        if component == "directive":
            components["directive"] = f"{directive_id}:{version}"
        elif component == "principal":
            components["principal"] = principal
        elif component == "session":
            components["session"] = session_id
        else:
            raise ValueError("unknown budget scope component")
    return "budget:" + sha256(_canonical(components)).hexdigest()


def _binding_carries_budget_facts(binding: DirectivePermitBinding) -> bool:
    """Whether a binding claims any budget facts at all.

    The projection records all three facts together, and only for
    permits under a budgeted directive, so a binding carrying any
    of them was issued against a budget policy. If no policy is
    then found in the store at consume time, the policy is MISSING
    (deleted row, partial restore) — the consumption must fail
    closed with ``budget_policy_missing``, never spend against an
    unrecorded mandate.
    """

    return (
        binding.budget_cost is not None
        or binding.budget_principal is not None
        or binding.budget_session_id is not None
    )


def _budget_scope_key_for(
    budget: DirectiveBudget,
    binding: DirectivePermitBinding,
    *,
    directive_id: str | None = None,
    version: int | None = None,
) -> tuple[str | None, str | None]:
    """(failure_status, scope_key) for a bound permit's budget facts.

    Exactly one element of the pair is set: a failure status when
    the binding's recorded budget facts are missing or malformed —
    the consumption then fails closed, because a budgeted
    directive's permit may not spend against a debit the backend
    cannot compute — or the bucket key when the facts are usable.

    The bucket's directive component names the directive that OWNS
    the budget: by default the binding's own directive; for a
    budgeted ancestor reached through the lineage walk, the
    ancestor's identity is passed explicitly. The principal and
    session components always resolve from the permit's recorded
    facts — the ancestor's scope definition decides which of them
    name its bucket.
    """

    if (
        binding.budget_cost is None
        or binding.budget_principal is None
        or binding.budget_session_id is None
    ):
        return "budget_context_missing", None
    if (
        isinstance(binding.budget_cost, bool)
        or not isinstance(binding.budget_cost, int)
        or binding.budget_cost < 0
        or not isinstance(binding.budget_principal, str)
        or not binding.budget_principal
        or not isinstance(binding.budget_session_id, str)
        or not binding.budget_session_id
    ):
        return "budget_context_invalid", None
    return None, budget_scope_key(
        budget.scope,
        directive_id=binding.directive_id if directive_id is None else directive_id,
        version=binding.version if version is None else version,
        principal=binding.budget_principal,
        session_id=binding.budget_session_id,
    )


def _budget_lineage_ancestors(
    binding: DirectivePermitBinding,
    resolve_identity: Callable[[str], "tuple[str, int] | None"],
    parent_hash_of: Callable[[str, int], "str | None"],
) -> tuple[list[tuple[str, int]], bool]:
    """The derivation lineage above a bound permit's directive.

    Returns (ancestors, complete): the (directive_id, version) of
    every ancestor from the nearest parent upward, and whether the
    chain was followed all the way to a root. Activation requires
    the parent to pre-exist and directive records are immutable,
    so a governed store's chains are finite and acyclic; the walk
    still stops incomplete on a missing record or a cycle (the
    store was then written out of band), and the caller must not
    enforce a partial lineage as if it were whole.
    """

    ancestors: list[tuple[str, int]] = []
    seen = {binding.directive_hash}
    parent_hash = binding.parent_directive_hash
    while parent_hash is not None:
        if parent_hash in seen:
            return ancestors, False
        seen.add(parent_hash)
        identity = resolve_identity(parent_hash)
        if identity is None:
            return ancestors, False
        ancestors.append(identity)
        parent_hash = parent_hash_of(identity[0], identity[1])
    return ancestors, True


def _budget_from_row(ceiling: Any, scope_json: Any, session_reset: Any) -> DirectiveBudget | None:
    """Rebuild a stored budget policy, or None when the row is malformed.

    The SQLite backend stores the policy as (ceiling, scope JSON,
    reset flag); a row a direct store writer corrupted must not be
    guessed at — None here makes the consume path refuse with
    ``budget_policy_invalid``, failing closed.
    """

    try:
        scope = json.loads(scope_json)
        if not isinstance(scope, list) or session_reset not in (0, 1):
            return None
        return DirectiveBudget(
            ceiling=ceiling,
            scope=tuple(scope),
            session_reset=bool(session_reset),
        )
    except (TypeError, ValueError):
        return None


def _directive_budget(directive: Any) -> DirectiveBudget | None:
    """The budget policy a directive object carries, or None.

    Read through getattr so directive-shaped values without the
    budget fields keep their pre-budget behavior. A present but
    malformed policy raises (DirectiveBudget validation), so
    activation fails closed instead of recording a directive whose
    budget the backends would later have to guess at.
    """

    ceiling = getattr(directive, "aggregate_budget", None)
    if ceiling is None:
        return None
    return DirectiveBudget(
        ceiling=ceiling,
        scope=tuple(getattr(directive, "budget_scope", ("directive",))),
        session_reset=getattr(directive, "budget_session_reset", False),
    )


def _payload_matches_filters(payload: dict[str, Any], filters: Mapping[str, Any]) -> bool:
    """Every top-level `filters` entry matches `payload` by equality.

    Shared by the targeted audit lookups on both backends: the filter
    runs in Python over the payload of one event's rows, exactly as
    `find_audit_payload` filters its single key today. A later
    json_extract pushdown can evaluate the same filters in SQL.
    """
    return all(payload.get(key) == value for key, value in filters.items())


# A field name safe to interpolate into a JSON path (`$.<field>`): a
# plain identifier only. Anything else -- a dotted path, a quoted key,
# a Unicode name -- falls back to the Python scan in append_unique,
# where `payload.get(field)` is the literal-key lookup, not a path.
_IDENTITY_FIELD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _json_extract_filter_eligible(field: str, value: Any) -> bool:
    """Whether one top-level filter entry can be expressed as a bound
    SQL parameter over `json_extract(payload_json, '$.<field>')`.

    A JSON scalar only: str, int, float, or bool (a bool binds as 1/0,
    exactly as Python's True == 1). Two bind limits force a fallback
    to the Python scan instead of a new error: an int outside signed
    64-bit raises OverflowError on bind (and json_extract would
    answer with an imprecise REAL anyway), and a str with a lone
    surrogate raises UnicodeEncodeError on bind. Both still answer
    exactly under the Python scan. The field must be a plain
    identifier, so the interpolated JSON path `$.<field>` is exactly
    the literal key `payload.get` reads, never a nested path or an
    injection. Entries that are not eligible -- None (SQL `= NULL`
    never matches, while Python matches a missing or null field),
    dict/list (unbindable), or a dotted/quoted field -- are checked
    in Python; the SQL filter only ever narrows which rows reach
    Python, never what a match means.
    """
    if not isinstance(value, (str, int, float)):
        return False
    if isinstance(value, int) and not -(2**63) <= value < 2**63:
        return False
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            return False
    return _IDENTITY_FIELD_RE.fullmatch(field) is not None


# The production append_unique identity fields, one per caller: policy
# head admission (kernel.py) keys on policy_version, outcome memory
# (custody_reconcile.py, kernel.py) keys on
# reconciliation_transition_hash. Each gets a payload-content
# expression index, so the uniqueness guard seeks instead of scanning
# the event's rows. Any other field falls back to the json_extract
# pushdown scan -- correct, just slower -- and a future change can
# add its field to this list. The list is a constant, not derived
# from callers, so adding an index is a deliberate, reviewable step.
_INDEXED_IDENTITY_FIELDS = ("policy_version", "reconciliation_transition_hash")


def _identity_index_name(field: str) -> str:
    return f"audit_identity_{field}"


def _identity_index_expr(field: str) -> str:
    """The indexed value of one identity field: the field itself for
    valid JSON, NULL for malformed JSON or a missing/null field.

    The CASE is load-bearing -- json_extract raises on malformed
    input, so an unguarded expression index could not even be built
    on a tampered chain. The expression text is shared verbatim
    between the CREATE INDEX and the queries, so the planner matches
    it; a differently-worded equivalent would not use the index.
    """
    return (
        "CASE WHEN json_valid(payload_json) "
        f"THEN json_extract(payload_json, '$.{field}') END"
    )


class KernelState(Protocol):
    @property
    def audit(self) -> list[dict[str, Any]]: ...
    def approval_replay_reason(self, approval_id: str, nonce: str) -> str | None: ...
    def ceremony_replay_reason(self, evidence_id: str) -> str | None: ...
    def issue_permit(self, permit: str, intent_hash: str, decision_reason: str, timestamp_ns: int, approval: ApprovalUse | None = None, *, policy_hash: str | None = None, issuer_hash: str | None = None, expires_at_ns: int | None = None, clock: Callable[[], int] | None = None) -> str | None: ...
    def bind_permit_to_directive(self, permit: str, intent_hash: str, binding: DirectivePermitBinding, timestamp_ns: int) -> None: ...
    def consume_permit(self, permit: str, intent_hash: str, timestamp_ns: int, *, policy_hash: str | None = None, issuer_hash: str | None = None, clock: Callable[[], int] | None = None) -> bool: ...
    def revalidate_consumed_permit(self, permit: str, intent_hash: str, timestamp_ns: int, *, policy_hash: str | None = None, issuer_hash: str | None = None) -> str: ...
    def budget_spent(self, scope_key: str) -> int: ...
    def issue_lease(self, lease: str, intent_hash: str, issuance: LeaseIssuance, timestamp_ns: int, approval: ApprovalUse | None = None, decision_reason: str = "policy_satisfied") -> str | None: ...
    def consume_lease_command(self, lease: str, lease_digest: str, intent_hash: str, sequence: int, timestamp_ns: int) -> bool: ...
    def lease_directive_budget_failure(self, binding: DirectivePermitBinding) -> str | None: ...
    def directive_hash_status(self, directive_hash: str) -> str: ...
    def append(self, event: str, payload: dict[str, Any], timestamp_ns: int) -> None: ...
    def append_unique(self, event: str, identity_field: str, identity_value: Any, payload: dict[str, Any], timestamp_ns: int, *, guard: Callable[[list[dict[str, Any]]], None] | None = None) -> dict[str, Any] | None: ...
    def find_audit_payload(self, events: Collection[str], key: str, value: Any) -> tuple[str, dict[str, Any]] | None: ...
    def find_latest_audit_payload(self, events: Collection[str], filters: Mapping[str, Any]) -> tuple[str, dict[str, Any]] | None: ...
    def find_audit_payloads(self, events: Collection[str], filters: Mapping[str, Any]) -> list[tuple[str, dict[str, Any]]]: ...
    def audit_event_payloads(self, event: str) -> list[dict[str, Any]]: ...
    def audit_tip(self) -> dict[str, Any] | None: ...
    def audit_count(self) -> int: ...


class InMemoryKernelState:
    def __init__(self, audit_signer: AuditSigningKey | None = None, legacy_audit_records: int = 0) -> None:
        # Audit signing (Phase 2, Item 1): when a signer is supplied,
        # every appended record carries an HMAC over its hash. When no
        # signer is supplied the backend stays in legacy mode — records
        # are unsigned and a later kernel configured with a signer
        # refuses the chain rather than silently trusting it.
        # ``legacy_audit_records`` is the count of unsigned records at
        # the head of the chain the backend inherits (for example from
        # a pre-signing snapshot): verification skips them instead of
        # treating the whole chain as unsigned. It is 0 for a fresh
        # backend.
        self.audit_signer = audit_signer
        self.legacy_audit_records = legacy_audit_records
        self._issued: dict[str, str] = {}
        self._spent: set[str] = set()
        self._permit_context: dict[str, tuple[str | None, int, int | None, str | None]] = {}
        self._approval_ids: set[str] = set()
        self._approval_nonces: set[str] = set()
        self._directives: dict[tuple[str, int], tuple[str, bool]] = {}
        # Cumulative disclosure budget (canonical PR #369 port): the
        # budget policy recorded at directive activation, and the
        # per-bucket totals debited inside consume_permit's
        # transition. Both live in this backend's canonical store —
        # there is no second ledger.
        self._directive_budgets: dict[tuple[str, int], DirectiveBudget] = {}
        self._budget_spent: dict[str, int] = {}
        # Derivation lineage (Codex P1(i) fix on canonical PR #369):
        # each directive's parent link, recorded at activation, so
        # consume_permit can walk the lineage and charge budgeted
        # ancestors. Recorded for every activation (None for a
        # root); the directive records themselves stay immutable.
        self._directive_parents: dict[tuple[str, int], str | None] = {}
        self._permit_directives: dict[str, DirectivePermitBinding] = {}
        # Actuation leases (port of canonical PR #383): issued lease
        # tokens and their consume-side counters, recorded at
        # issuance inside the same locked transitions as permits --
        # there is no second ledger; the audit appends are the
        # evidence.
        self._leases: dict[str, _LeaseEntry] = {}
        self._audit: list[dict[str, Any]] = []
        self._audit_lock = RLock()
        self._event_index: dict[str, list[Any]] = {}
        self._indexed_len = 0

    def _require_audit_signing_available(self) -> None:
        # Finding 7 (Codex P1 on PR #420): every mutating transition
        # below appends its signed audit record AFTER recording its
        # mutations, so a signer that cannot sign — a verification-only
        # CompositeAuditSigner raises on every sign() — failed the
        # transition with the mutations already landed: canonical state
        # changed with no signed evidence, irreversibly for a spent
        # permit. Signing availability is a property of the signer's
        # configuration, not of the record (every signer behind the
        # AuditSigningKey seam either signs any record hash or none),
        # so each transition probes the signer BEFORE its first
        # mutation, inside the same locked sequence: a signer that
        # cannot sign refuses the transition here, against an unchanged
        # state, and a signer that passes the probe signs the
        # transition's appends. The probe signature is discarded; it
        # is recorded nowhere.
        if self.audit_signer is not None:
            self.audit_signer.sign("0" * 64)

    @property
    def audit(self) -> list[dict[str, Any]]:
        # Detached deep copies under the audit lock (canonical #351),
        # matching the SQLite backend, which rebuilds fresh records
        # from rows on every read. Returning the live list let any
        # holder delete records, append forged ones, or rewrite a
        # payload in the stored trail through the read path alone.
        with self._audit_lock:
            return copy.deepcopy(self._audit)

    def approval_replay_reason(self, approval_id: str, nonce: str) -> str | None:
        with self._audit_lock:
            if approval_id in self._approval_ids: return "approval_id_replayed"
            if nonce in self._approval_nonces: return "approval_nonce_replayed"
            return None

    def ceremony_replay_reason(self, evidence_id: str) -> str | None:
        with self._audit_lock:
            for record in self._audit:
                if record.get("event") != "approval_verified":
                    continue
                payload = record.get("payload")
                if not isinstance(payload, dict):
                    raise ValueError("approval audit payload invalid")
                if payload.get("ceremony_evidence_id") == evidence_id:
                    return "ceremony_evidence_replayed"
            return None

    def issue_permit(self, permit: str, intent_hash: str, decision_reason: str, timestamp_ns: int, approval: ApprovalUse | None = None, *, policy_hash: str | None = None, issuer_hash: str | None = None, expires_at_ns: int | None = None, clock: Callable[[], int] | None = None) -> str | None:
        with self._audit_lock:
            previous_ns = timestamp_ns
            timestamp_ns = _sample_post_lock_timestamp(timestamp_ns, clock)
            if clock is not None and type(expires_at_ns) is int and type(previous_ns) is int:
                # Preserve the permit lifetime the kernel computed, anchored at
                # the post-lock sample instead of the pre-lock one. A None
                # expiry ("no expiry") is preserved unchanged.
                expires_at_ns = timestamp_ns + (expires_at_ns - previous_ns)
            # A permit string is issued once: re-issuing it must not
            # silently rewrite the permit's terms (expiry, policy,
            # intent). SQLite refuses via its PRIMARY KEY; refuse here
            # with the same domain error, before any mutation, so a
            # refused re-issue leaves state byte-identical.
            if permit in self._issued:
                raise ValueError("permit already issued")
            if approval is not None:
                replay = self.approval_replay_reason(approval.approval_id, approval.nonce)
                if replay: return replay
                self._require_audit_signing_available()
                if approval.ceremony_evidence_id is not None:
                    replay = self.ceremony_replay_reason(approval.ceremony_evidence_id)
                    if replay: return replay
                self._approval_ids.add(approval.approval_id); self._approval_nonces.add(approval.nonce)
                self.append("approval_verified", _approval_audit_payload(approval), timestamp_ns)
            self._require_audit_signing_available()
            self._issued[permit] = intent_hash
            self._permit_context[permit] = (policy_hash, timestamp_ns, expires_at_ns, issuer_hash)
            self.append("decision", {"outcome": "allow", "reason": decision_reason, "intent_hash": intent_hash, "policy_hash": policy_hash, "issuer_hash": issuer_hash, "issued_at_ns": timestamp_ns, "expires_at_ns": expires_at_ns}, timestamp_ns)
            return None

    def bind_permit_to_directive(self, permit: str, intent_hash: str, binding: DirectivePermitBinding, timestamp_ns: int) -> None:
        with self._audit_lock:
            if self._issued.get(permit) != intent_hash or permit in self._spent: raise ValueError("permit unavailable for directive binding")
            context = self._permit_context.get(permit)
            if context is not None and (timestamp_ns < context[1] or (context[2] is not None and timestamp_ns >= context[2]) or (context[0] is not None and context[2] is None)):
                raise ValueError("permit unavailable for directive binding")
            if permit in self._permit_directives: raise ValueError("permit directive binding is immutable")
            if self.directive_status(binding.directive_id, binding.version, binding.directive_hash) != "active": raise ValueError("directive is not active for permit binding")
            if binding.parent_directive_hash is not None and self.directive_hash_status(binding.parent_directive_hash) != "active": raise ValueError("parent directive is not active for permit binding")
            self._require_audit_signing_available()
            self._permit_directives[permit] = binding
            self.append("permit_bound_to_directive", {"intent_hash": intent_hash, **binding.audit_payload()}, timestamp_ns)

    def consume_permit(self, permit: str, intent_hash: str, timestamp_ns: int, *, policy_hash: str | None = None, issuer_hash: str | None = None, clock: Callable[[], int] | None = None) -> bool:
        with self._audit_lock:
            timestamp_ns = _sample_post_lock_timestamp(timestamp_ns, clock)
            valid = self._issued.get(permit) == intent_hash and permit not in self._spent
            context = self._permit_context.get(permit)
            if policy_hash is not None:
                valid = valid and context is not None and context[0] == policy_hash and context[3] == issuer_hash and type(context[2]) is int
            if context is not None:
                valid = valid and type(timestamp_ns) is int and timestamp_ns >= context[1]
                valid = valid and (context[2] is None or timestamp_ns < context[2])
            binding = self._permit_directives.get(permit)
            payload: dict[str, Any] = {"intent_hash": intent_hash}
            # Cumulative disclosure budget (canonical PR #369 port):
            # the decisive check is HERE, inside the same locked
            # transition that spends the permit — an atomic
            # check-and-debit. A consumption that would cross the
            # bucket's ceiling is refused with the permit unspent and
            # no debit taken; the refusal is recorded in this same
            # audit record under budget_status, never as a bare silent
            # False. Permits under budget-less directives take none of
            # this path and their audit payloads are unchanged.
            #
            # Lineage (Codex P1(i) fix): derivation narrows a child
            # beneath its parent's ceiling, but the child's bucket
            # key names the child — without lineage charging, parent
            # and child each hold an independent allowance and the
            # lineage total multiplies past the ancestor's cap.
            # Every budgeted ancestor's bucket is therefore planned
            # against the same recorded facts and debited in this
            # same transition, all-or-nothing: every bucket is
            # checked before any is debited, and any failure — a
            # crossing bucket, an unresolvable scope, a lineage that
            # cannot be walked completely — refuses the whole
            # consumption with the permit unspent.
            budget_key: str | None = None
            budget_amount = 0
            budget_spent_before = 0
            lineage_entries: list[dict[str, Any]] = []
            lineage_debits: list[tuple[str, int]] = []
            if binding is not None:
                status = self.directive_status(binding.directive_id, binding.version, binding.directive_hash)
                if status == "active" and binding.parent_directive_hash is not None:
                    status = self.directive_hash_status(binding.parent_directive_hash)
                if status == "active" and not (binding.issued_at_ns <= timestamp_ns < binding.expires_at_ns): status = "directive_inactive"
                valid = valid and status == "active"
                payload.update(binding.audit_payload()); payload["directive_status"] = status
                budget = self._directive_budgets.get((binding.directive_id, binding.version))
                facts = _binding_carries_budget_facts(binding)
                budget_failure: str | None = None
                if budget is None and facts:
                    # Codex P1(ii) fix: the binding carries budget
                    # facts but no policy is recorded for its
                    # directive (deleted entry, partial restore).
                    # A malformed policy already fails closed; a
                    # missing one must too — never spend against a
                    # mandate the backend cannot read.
                    budget_failure = "budget_policy_missing"
                if budget is not None:
                    payload["budget_scope"] = list(budget.scope)
                    payload["budget_ceiling"] = budget.ceiling
                    failure, key = _budget_scope_key_for(budget, binding)
                    if failure is not None:
                        budget_failure = failure
                    else:
                        budget_key = key
                        budget_amount = binding.budget_cost
                        budget_spent_before = self._budget_spent.get(budget_key, 0)
                        payload["budget_amount"] = budget_amount
                        payload["budget_spent_before"] = budget_spent_before
                ancestors, lineage_complete = _budget_lineage_ancestors(
                    binding,
                    self._directive_identity_for_hash,
                    lambda directive_id, version: self._directive_parents.get(
                        (directive_id, version)
                    ),
                )
                engaged = budget is not None or facts
                for ancestor_id, ancestor_version in ancestors:
                    ancestor_budget = self._directive_budgets.get(
                        (ancestor_id, ancestor_version)
                    )
                    if ancestor_budget is None:
                        continue
                    engaged = True
                    if budget_failure is not None:
                        continue
                    failure, key = _budget_scope_key_for(
                        ancestor_budget,
                        binding,
                        directive_id=ancestor_id,
                        version=ancestor_version,
                    )
                    if failure is not None:
                        budget_failure = failure
                        continue
                    spent_before = self._budget_spent.get(key, 0)
                    lineage_entries.append(
                        {
                            "directive_id": ancestor_id,
                            "directive_version": ancestor_version,
                            "budget_scope": list(ancestor_budget.scope),
                            "budget_ceiling": ancestor_budget.ceiling,
                            "budget_amount": binding.budget_cost,
                            "budget_spent_before": spent_before,
                        }
                    )
                    lineage_debits.append((key, spent_before))
                if not lineage_complete and engaged and budget_failure is None:
                    # A lineage that cannot be walked completely is
                    # never enforced partially: some ancestor above
                    # the break could carry a budget this consumption
                    # would silently escape.
                    budget_failure = "budget_lineage_unresolvable"
                if budget_failure is None:
                    if budget_key is not None and budget_spent_before + budget_amount > budget.ceiling:
                        budget_failure = "aggregate_budget_exceeded"
                    else:
                        for entry in lineage_entries:
                            if entry["budget_spent_before"] + entry["budget_amount"] > entry["budget_ceiling"]:
                                budget_failure = "aggregate_budget_exceeded"
                                break
                if lineage_entries:
                    payload["budget_lineage"] = lineage_entries
                if budget_failure is not None:
                    valid = False
                    payload["budget_status"] = budget_failure
                elif budget_key is not None:
                    payload["budget_status"] = "within_budget"
            # Finding 7: signing availability is established before
            # the first mutation on either path below — the spend on
            # the valid path, the rejection record on the invalid one.
            # The spend stays on its own one-line form: the race test
            # in test_governance_security_regressions anchors its
            # trace on that line's text. The budget debits land
            # immediately after it, inside this same locked
            # transition, so spend and debit are atomic together.
            self._require_audit_signing_available()
            if valid: self._spent.add(permit)
            if valid:
                if budget_key is not None:
                    self._budget_spent[budget_key] = budget_spent_before + budget_amount
                    payload["budget_spent"] = budget_spent_before + budget_amount
                for entry, (key, spent_before) in zip(lineage_entries, lineage_debits):
                    total = spent_before + entry["budget_amount"]
                    self._budget_spent[key] = total
                    entry["budget_spent"] = total
            self.append("permit_consumed" if valid else "permit_rejected", payload, timestamp_ns)
            return valid


    def lease_directive_budget_failure(self, binding: DirectivePermitBinding) -> str | None:
        """Why a lease under this binding would escape a budget, or None.

        Preview integration (cumulative disclosure budget, #237):
        lease commands debit the lease's own command budget and
        never a directive's cumulative ceiling, so a lease may not
        be issued or spent under a directive -- or beneath a
        budgeted ancestor, whose ceiling consume_permit charges by
        lineage -- that carries an aggregate budget. The check reads
        the stored budget policies, not the presented directive
        object, and walks the recorded lineage to its root: a link
        that cannot be resolved, a cycle, or a missing parent record
        means the lineage cannot be proven budget-free, which fails
        closed as ``budget_lineage_unresolvable`` rather than
        enforcing a partial lineage as if it were whole.
        """

        with self._audit_lock:
            if (binding.directive_id, binding.version) in self._directive_budgets:
                return "lease_directive_budget_unsupported"
            seen = {binding.directive_hash}
            parent_hash = binding.parent_directive_hash
            while parent_hash is not None:
                if parent_hash in seen:
                    return "budget_lineage_unresolvable"
                seen.add(parent_hash)
                identity = self._directive_identity_for_hash(parent_hash)
                if identity is None:
                    return "budget_lineage_unresolvable"
                if identity in self._directive_budgets:
                    return "lease_directive_budget_unsupported"
                if identity not in self._directive_parents:
                    return "budget_lineage_unresolvable"
                parent_hash = self._directive_parents[identity]
            return None

    def issue_lease(self, lease: str, intent_hash: str, issuance: LeaseIssuance, timestamp_ns: int, approval: ApprovalUse | None = None, decision_reason: str = "policy_satisfied") -> str | None:
        # Mirrors issue_permit's locked transition: the approval
        # replay checks, the approval record, the lease record, and
        # the issuance audit record land atomically, so a lease can
        # never exist without its governed issuance record (and an
        # approval can never be spent twice minting leases). Preview
        # ordering follows issue_permit: a replayed token and the
        # budget-lineage refusal are decided before any approval is
        # consumed, and signing availability is probed before the
        # first mutation (Finding 7), so a refused issuance leaves
        # state unchanged.
        with self._audit_lock:
            if lease in self._leases: return "lease_token_replayed"
            budget_failure = self.lease_directive_budget_failure(issuance.binding)
            if budget_failure is not None: return budget_failure
            if approval is not None:
                replay = self.approval_replay_reason(approval.approval_id, approval.nonce)
                if replay: return replay
                if approval.ceremony_evidence_id is not None:
                    ceremony_replay = self.ceremony_replay_reason(approval.ceremony_evidence_id)
                    if ceremony_replay: return ceremony_replay
            self._require_audit_signing_available()
            if approval is not None:
                # Preview records ceremony use in the approval_verified
                # payload itself (ceremony_replay_reason scans it);
                # _approval_audit_payload guarantees the recorded
                # payload carries the checked evidence id.
                self._approval_ids.add(approval.approval_id); self._approval_nonces.add(approval.nonce)
                self.append("approval_verified", _approval_audit_payload(approval), timestamp_ns)
            self._leases[lease] = _LeaseEntry(
                lease_digest=issuance.lease_digest,
                intent_hash=intent_hash,
                binding=issuance.binding,
                expires_at_ns=issuance.expires_at_ns,
                max_commands=issuance.max_commands,
                sequence_floor=issuance.sequence_floor,
                safe_fallback=issuance.safe_fallback,
            )
            self.append("lease_issued", {"intent_hash": intent_hash, "reason": decision_reason, **issuance.audit_payload()}, timestamp_ns)
            return None

    def consume_lease_command(self, lease: str, lease_digest: str, intent_hash: str, sequence: int, timestamp_ns: int) -> bool:
        # The store layer of lease verification, serialized under the
        # same lock as consume_permit: the directive status, the
        # stored expiry (second layer behind the kernel's signed
        # expiry), the signed sequence floor and monotonicity, and
        # the command budget are checked and debited in one
        # transition, so two concurrent commands can never both
        # observe the same remaining budget or the same last
        # sequence. The kernel has already authenticated the token,
        # its signed expiry, the presenter, and the exact command
        # binding before this layer is consulted — but this surface
        # is itself a governed capability, reachable without the
        # kernel funnel, so the floor is enforced here too: a first
        # consume below the floor must not record consumption
        # evidence outside the lease's signed sequence bounds
        # (Codex P2 on PR #383).
        with self._audit_lock:
            entry = self._leases.get(lease)
            payload: dict[str, Any] = {"lease_digest": lease_digest, "intent_hash": intent_hash, "sequence": sequence}
            reason: str | None = None
            if entry is None:
                reason = "lease_not_issued"
            else:
                payload.update(entry.binding.audit_payload())
                if entry.lease_digest != lease_digest or entry.intent_hash != intent_hash:
                    reason = "lease_binding_mismatch"
                else:
                    status = self.directive_status(entry.binding.directive_id, entry.binding.version, entry.binding.directive_hash)
                    if status == "active" and entry.binding.parent_directive_hash is not None:
                        status = self.directive_hash_status(entry.binding.parent_directive_hash)
                    if status == "active" and not (entry.binding.issued_at_ns <= timestamp_ns < entry.binding.expires_at_ns):
                        status = "directive_inactive"
                    payload["directive_status"] = status
                    if status != "active":
                        reason = status
                    elif (budget_failure := self.lease_directive_budget_failure(entry.binding)) is not None:
                        # Preview #237 integration, re-checked inside
                        # this atomic transition: a budget policy that
                        # appears in the lineage after issuance (only
                        # an out-of-band writer can do that -- governed
                        # directives are immutable) stops further
                        # actuation instead of letting it escape the
                        # ceiling. No debit is taken.
                        reason = budget_failure
                        payload["lease_status"] = reason
                    elif timestamp_ns >= entry.expires_at_ns:
                        reason = "lease_expired"
                        payload["lease_status"] = reason
                    elif sequence < entry.sequence_floor:
                        reason = "lease_sequence_below_floor"
                        payload["lease_status"] = reason
                    elif entry.last_sequence is not None and sequence <= entry.last_sequence:
                        reason = "lease_replayed"
                        payload["lease_status"] = reason
                    elif entry.commands_used >= entry.max_commands:
                        reason = "lease_budget_exhausted"
                        payload["lease_status"] = reason
            # Finding 7: signing availability before the first
            # mutation on either path -- the debit on the valid path,
            # the rejection record on the invalid one.
            self._require_audit_signing_available()
            if reason is None:
                assert entry is not None
                entry.commands_used += 1
                entry.last_sequence = sequence
                payload["commands_used"] = entry.commands_used
                payload["commands_remaining"] = entry.max_commands - entry.commands_used
                self.append("lease_command_consumed", payload, timestamp_ns)
                return True
            payload["reason"] = reason
            self.append("lease_rejected", payload, timestamp_ns)
            if reason in ("lease_expired", "lease_budget_exhausted") and entry is not None:
                # Expiry and budget exhaustion terminate the lease
                # into its safe fallback (spec §6): the termination
                # is an actuation event, journaled here in the same
                # transition that refused the command — not a silent
                # lapse. Executing the fallback on a device is the
                # device layer's duty (PR 2); this record is the
                # governed evidence that termination was reached.
                self.append(
                    "lease_fallback",
                    {"lease_digest": lease_digest, "intent_hash": intent_hash, "safe_fallback": entry.safe_fallback, "cause": reason},
                    timestamp_ns,
                )
            return False

    def budget_spent(self, scope_key: str) -> int:
        with self._audit_lock:
            return self._budget_spent.get(scope_key, 0)

    def revalidate_consumed_permit(self, permit: str, intent_hash: str, timestamp_ns: int, *, policy_hash: str | None = None, issuer_hash: str | None = None) -> str:
        # Read-only re-check of the exact state consume_permit validated, under
        # the same lock, for the window between consumption and execution. It
        # appends nothing: callers record the refusal or unknown outcome.
        # A NULL expires_at_ns means no expiry (load-bearing fork semantics);
        # this re-check must not re-impose a stricter expiry invariant.
        with self._audit_lock:
            if permit not in self._issued:
                return "permit_not_found"
            if self._issued.get(permit) != intent_hash:
                return "permit_intent_mismatch"
            if permit not in self._spent:
                return "permit_not_consumed"
            context = self._permit_context.get(permit)
            if policy_hash is not None:
                if context is None or context[0] != policy_hash:
                    return "permit_policy_mismatch"
                if context[3] != issuer_hash:
                    return "permit_issuer_mismatch"
            if context is not None:
                if type(timestamp_ns) is not int or timestamp_ns < context[1]:
                    return "permit_not_yet_valid"
                if context[2] is not None and timestamp_ns >= context[2]:
                    return "permit_expired"
            binding = self._permit_directives.get(permit)
            if binding is not None:
                status = self.directive_status(binding.directive_id, binding.version, binding.directive_hash)
                if status == "active" and binding.parent_directive_hash is not None:
                    status = self.directive_hash_status(binding.parent_directive_hash)
                if status == "active" and not (binding.issued_at_ns <= timestamp_ns < binding.expires_at_ns):
                    status = "directive_inactive"
                if status != "active":
                    return status
            return "valid"

    def activate_directive(self, directive, authority_evidence: dict[str, object], timestamp_ns: int) -> None:
        # Cumulative budget: a malformed budget policy refuses the
        # activation here, before any mutation — the directive is
        # never recorded in a state whose budget the backends would
        # have to guess at.
        budget = _directive_budget(directive)
        with self._audit_lock:
            key = (directive.directive_id, directive.version)
            if key in self._directives: raise ValueError("directive version is immutable")
            parent_hash = getattr(directive, "parent_directive_hash", None)
            if parent_hash is not None and self.directive_hash_status(parent_hash) != "active":
                raise ValueError("parent directive is not active for activation")
            self._require_audit_signing_available()
            self._directives[key] = (directive.directive_hash, False)
            self._directive_parents[key] = parent_hash
            if budget is not None:
                self._directive_budgets[key] = budget
            self.append("directive_activated", {"directive_id": directive.directive_id, "version": directive.version, "directive_hash": directive.directive_hash, "authority_evidence": authority_evidence}, timestamp_ns)

    def revoke_directive(self, directive_id: str, version: int, authority_evidence: dict[str, object], timestamp_ns: int) -> None:
        with self._audit_lock:
            key = (directive_id, version)
            if key not in self._directives: raise ValueError("directive version not found")
            self._require_audit_signing_available()
            digest, _ = self._directives[key]; self._directives[key] = (digest, True)
            self.append("directive_revoked", {"directive_id": directive_id, "version": version, "directive_hash": digest, "authority_evidence": authority_evidence}, timestamp_ns)

    def directive_status(self, directive_id: str, version: int, directive_hash: str) -> str:
        with self._audit_lock:
            value = self._directives.get((directive_id, version))
            if value is None: return "directive_not_authorized"
            digest, revoked = value
            if digest != directive_hash: return "directive_version_mismatch"
            return "directive_revoked" if revoked else "active"

    def directive_hash_status(self, directive_hash: str) -> str:
        with self._audit_lock:
            for digest, revoked in self._directives.values():
                if digest == directive_hash:
                    return "directive_parent_revoked" if revoked else "active"
            return "directive_parent_not_authorized"

    def _directive_identity_for_hash(self, directive_hash: str) -> tuple[str, int] | None:
        # The (directive_id, version) a stored hash belongs to, for
        # the budget lineage walk. A directive hash binds its own
        # identity fields, so at most one record can match.
        for (directive_id, version), (digest, _revoked) in self._directives.items():
            if digest == directive_hash:
                return directive_id, version
        return None

    def append(self, event: str, payload: dict[str, Any], timestamp_ns: int) -> None:
        # Writer-custody Phase 1 (canonical #355, Repro C): detach the
        # caller's payload at write, matching the SQLite backend's
        # serialize-at-write semantics. Embedding it by reference let
        # a caller mutate the stored audit record in place after the
        # call, with no state call at all.
        payload = copy.deepcopy(payload)
        with self._audit_lock:
            previous = self._audit[-1]["hash"] if self._audit else "0" * 64
            record = _audit_record(previous, event, payload, timestamp_ns, signer=self.audit_signer)
            self._audit.append(record)
            self._index_record(record)

    def append_unique(
        self,
        event: str,
        identity_field: str,
        identity_value: Any,
        payload: dict[str, Any],
        timestamp_ns: int,
        *,
        guard: Callable[[list[dict[str, Any]]], None] | None = None,
    ) -> dict[str, Any] | None:
        if not event or not identity_field or payload.get(identity_field) != identity_value:
            raise ValueError("unique audit identity invalid")
        payload = copy.deepcopy(payload)  # canonical #355 Repro C, as append()
        with self._audit_lock:
            # A guard runs under the same lock as the append, against
            # the chain as it stands now: a caller whose pre-check read
            # an older chain cannot let a record land after the guarded
            # condition changed. It runs before the uniqueness match so
            # a guard refusal keeps the precedence the caller's
            # pre-check had, and before any mutation, so a refusal
            # leaves state unchanged.
            if guard is not None:
                guard(self.audit)
            matches = [
                record["payload"]
                for record in self._audit
                if record.get("event") == event
                and isinstance(record.get("payload"), dict)
                and record["payload"].get(identity_field) == identity_value
            ]
            if len(matches) > 1:
                raise ValueError("unique audit identity ambiguous")
            if matches:
                # Detached copy, as on the SQLite backend: the caller
                # must not rewrite the stored record through it.
                return copy.deepcopy(matches[0])
            previous = self._audit[-1]["hash"] if self._audit else "0" * 64
            record = _audit_record(previous, event, payload, timestamp_ns, signer=self.audit_signer)
            self._audit.append(record)
            self._index_record(record)
            return None

    def find_audit_payload(
        self, events: Collection[str], key: str, value: Any
    ) -> tuple[str, dict[str, Any]] | None:
        """First audit record whose event is in `events` and whose dict
        payload has `payload[key] == value`, in chain order.

        Reads only the records it inspects: the list scan here is the
        whole cost, and it stays trivial at any chain length the
        in-memory backend holds.
        """

        if not events:
            raise ValueError("audit event lookup requires at least one event")
        with self._audit_lock:
            for record in self._audit:
                payload = record.get("payload")
                if (
                    record.get("event") in events
                    and isinstance(payload, dict)
                    and payload.get(key) == value
                ):
                    return (record["event"], copy.deepcopy(payload))
        return None

    def find_latest_audit_payload(
        self, events: Collection[str], filters: Mapping[str, Any]
    ) -> tuple[str, dict[str, Any]] | None:
        """Newest audit record whose event is in `events` and whose dict
        payload matches every `filters` entry, in reverse chain order.

        Reads only the records it inspects: the scan stops at the first
        match, so a recently locked target answers without touching
        the rest of the chain. Callers that need the newest record for
        one identity (for example `get_locked_target`) use this instead
        of materializing `audit` and scanning it backwards.
        """

        if not events:
            raise ValueError("audit event lookup requires at least one event")
        if not filters:
            raise ValueError("audit lookup requires at least one filter")
        with self._audit_lock:
            for record in reversed(self._audit):
                payload = record.get("payload")
                if (
                    record.get("event") in events
                    and isinstance(payload, dict)
                    and _payload_matches_filters(payload, filters)
                ):
                    return (record["event"], copy.deepcopy(payload))
        return None

    def find_audit_payloads(
        self, events: Collection[str], filters: Mapping[str, Any]
    ) -> list[tuple[str, dict[str, Any]]]:
        """Every audit record whose event is in `events` and whose dict
        payload matches every `filters` entry, in chain order.

        Callers that must count matches -- exactly one target lock for
        a hash, exactly one custody evidence record for a transition --
        use this instead of materializing `audit` and filtering it.
        The list scan here is the whole cost, and it stays trivial at
        any chain length the in-memory backend holds.
        """

        if not events:
            raise ValueError("audit event lookup requires at least one event")
        if not filters:
            raise ValueError("audit lookup requires at least one filter")
        with self._audit_lock:
            return [
                (record["event"], copy.deepcopy(record["payload"]))
                for record in self._audit
                if record.get("event") in events
                and isinstance(record.get("payload"), dict)
                and _payload_matches_filters(record["payload"], filters)
            ]

    def _index_record(self, record: dict[str, Any]) -> None:
        self._event_index.setdefault(record.get("event"), []).append(
            record.get("payload"))
        self._indexed_len = len(self._audit)

    def audit_event_payloads(self, event: str) -> list[dict[str, Any]]:
        with self._audit_lock:
            if self._indexed_len != len(self._audit):
                self._event_index = {}
                for record in self._audit:
                    self._event_index.setdefault(
                        record.get("event"), []).append(record.get("payload"))
                self._indexed_len = len(self._audit)
            return copy.deepcopy(self._event_index.get(event, []))

    def audit_tip(self) -> dict[str, Any] | None:
        """The last audit record, or None on an empty chain.

        Callers that only need the tip (the hash just appended, the
        consumption record just spent) use this instead of
        materializing `audit` for `audit[-1]`. The record is a
        detached copy, as `audit` returns. The tip is unverified on
        its own:
        callers that trust it verify the chain first, exactly as the
        `find_audit_payload` callers do.
        """

        with self._audit_lock:
            return copy.deepcopy(self._audit[-1]) if self._audit else None

    def audit_count(self) -> int:
        """The number of audit records, without materializing the chain."""

        with self._audit_lock:
            return len(self._audit)


class StateRecoveryError(ValueError):
    """Recovery cannot establish equality with the independently trusted state."""


class StateClockError(ValueError):
    """A post-lock clock sample failed, or the clock regressed between the
    pre-lock sample and the post-lock sample.

    Fail-closed: the write is refused rather than stamping canonical evidence
    with an untrusted time. For SQLite the enclosing transaction rolls back,
    so a refused consume leaves the permit unspent.
    """


def _sample_post_lock_timestamp(timestamp_ns: int, clock: Callable[[], int] | None) -> int:
    """Re-sample the clock after the lock; fall back to the caller's timestamp.

    Call only after BEGIN IMMEDIATE (SQLite) or after acquiring _audit_lock
    (in-memory), so the returned timestamp cannot predate the lock. This is
    the custody pattern (``_custody_now`` in custody.py) ported to the kernel
    paths: expiry/validity checks inside the transaction then run on a
    post-lock timestamp instead of the kernel's pre-lock sample.

    The regression check compares the post-lock sample against the same
    clock's pre-lock sample, not against the audit tip. Custody can compare
    against its head time because one custody store has one clock and the head
    time was written by that same clock. Kernel state has no clock of its own:
    its audit tip conflates timestamps from every kernel sharing the state
    (each with its own injected clock) and from direct state callers, and
    legacy adoption deliberately preserves non-monotonic histories (see
    test_audit_integrity_migration's seed: 100, 10, 10, -1). A tip comparison
    would reject legitimate skewed-clock writes -- e.g. two kernels sharing
    state with clocks 1 ns apart (test_governance_security_regressions).
    Adjacent samples from one clock are the faithful analogue, and the
    strongest per-clock check available without new state: a regression
    between the two samples means the clock went backwards across exactly
    the lock boundary the TOCTOU fix closes. With no clock supplied the
    caller owns the timestamp and no regression check applies; the
    permit-window checks still bound it.
    """
    if clock is None:
        return timestamp_ns
    try:
        fresh = clock()
    except Exception as exc:
        raise StateClockError("state_clock_unavailable") from exc
    if type(fresh) is not int or fresh <= 0:
        raise StateClockError("state_clock_invalid")
    if type(timestamp_ns) is int and fresh < timestamp_ns:
        raise StateClockError("state_clock_rollback")
    return fresh


_RECOVERY_PREFIX = "pulpo.sqlite.recovery.v1:"
_RECOVERY_TABLES = frozenset({"permits", "approvals", "directives", "permit_directives",
                              "audit", "audit_head", "audit_integrity_schema"})
# Cumulative disclosure budget (canonical PR #369 port): the budget
# policy and ledger tables are canonical state, so a recovery pin
# must cover them — a restore that silently dropped the ledger
# would restore spent allowance. They arrive by migration, so a
# pre-budget database legitimately has neither: the pin accepts
# exactly the pre-budget table set (digest unchanged from pins
# captured before this port) or the full set with both budget
# tables, and refuses a partial budget schema.
_RECOVERY_BUDGET_TABLES = frozenset({"directive_budgets", "budget_spend"})
# Actuation leases (port of canonical PR #383): the leases table is
# canonical state, so a recovery pin must cover it -- a restore that
# silently dropped it would restore spent command budget and replay
# protection. It arrives by migration, so a pre-lease database
# legitimately lacks it: the pin accepts the table sets with or
# without it (digest unchanged from pins captured before this port
# over databases that never gained the table).
_RECOVERY_LEASE_TABLES = frozenset({"leases"})
# Group-commit dedupe ledger (2026-12-15): dedupe keys are canonical
# state, so a recovery pin must cover them -- a restore that dropped
# the ledger would let a reconciled retry append a second time. It
# arrives by migration, so a pre-group-commit database legitimately
# lacks it: the pin accepts the table sets with or without it.
_RECOVERY_GROUP_COMMIT_TABLES = frozenset({"group_commit_dedupe"})


def _validate_recovery_checkpoint(value: str) -> None:
    if (type(value) is not str or not value.startswith(_RECOVERY_PREFIX)
            or len(value) != len(_RECOVERY_PREFIX) + 64
            or any(char not in "0123456789abcdef" for char in value[len(_RECOVERY_PREFIX):])):
        raise StateRecoveryError("a valid independently trusted recovery checkpoint is required")


def _recovery_checkpoint(connection: sqlite3.Connection) -> str:
    """Fingerprint canonical data in the caller's single SQLite transaction.

    A digest is a comparison value, not evidence of freshness or an approval.
    The disposable audit-verification cache is deliberately excluded. Unexpected
    tables/views are refused rather than silently leaving state outside the pin.
    """
    objects = connection.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name"
    ).fetchall()
    tables = {name for kind, name, _, _ in objects if kind == "table" and not name.startswith("sqlite_")}
    canonical_tables = tables - {"audit_verification_checkpoint"}
    _optional = (_RECOVERY_BUDGET_TABLES, _RECOVERY_LEASE_TABLES,
                 _RECOVERY_GROUP_COMMIT_TABLES)
    _accepted = {
        _RECOVERY_TABLES | frozenset().union(*combo)
        for mask in range(1 << len(_optional))
        for combo in [[t for i, t in enumerate(_optional) if mask & (1 << i)]]
    }
    if (canonical_tables not in _accepted
            or any(kind == "view" or (sql and "CREATE VIRTUAL TABLE" in sql.upper())
                   for kind, _, _, sql in objects)):
        raise StateRecoveryError("unsupported or incomplete recovery schema")
    digest = sha256(_RECOVERY_PREFIX.encode())
    def add(value):
        encoded = _canonical(value)
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
    add([obj for obj in objects if not (obj[0] == "table" and obj[1] == "audit_verification_checkpoint")
         and not obj[1].startswith("sqlite_")])
    for table in sorted(canonical_tables):
        add(table)
        # Identifiers come only from the fixed canonical table allowlist.
        rows = connection.execute('SELECT * FROM "' + table + '"').fetchall()
        for encoded in sorted(_canonical(row) for row in rows):
            digest.update(len(encoded).to_bytes(8, "big"))
            digest.update(encoded)
    return _RECOVERY_PREFIX + digest.hexdigest()



class _CheckedAuditRowStream:
    """One-shot iterator over checked audit rows, inside one read transaction.

    The streaming counterpart of ``_checked_audit_rows``: construction
    opens a read transaction (unless the connection is already inside
    one), records the snapshot's row count, and asserts the audit head
    -- all before the first row is yielded -- and iteration then
    streams rows from the cursor in sequence order, validating each
    row's types as it arrives. The rows, the type checks and the head
    assertion all see the same snapshot, so a concurrent append
    committed by another connection mid-iteration is invisible here
    and can never shift rows under the consumer: the stream yields
    exactly the snapshot's rows, in order, and nothing else.

    The transaction is held for the stream's lifetime. Exhausting the
    stream ends it; closing the stream early (or abandoning it) rolls
    it back -- the rows already yielded were still snapshot-consistent,
    and no verdict may be drawn from a partial stream: the consumer
    must treat an abandoned stream as no verification at all. The
    stream is one-shot and cannot be re-iterated; ``row_count`` is the
    snapshot's row count at open and ``rows_yielded`` counts what was
    actually delivered.
    """

    def __init__(self, state: "SQLiteKernelState", *, with_signature: bool = False) -> None:
        self._state = state
        self._connection = state._connection
        self._with_signature = with_signature
        self._owns_transaction = not self._connection.in_transaction
        self._cursor: sqlite3.Cursor | None = None
        self._exhausted = False
        self._closed = False
        self.rows_yielded = 0
        self.row_count: int | None = None
        if self._owns_transaction:
            self._connection.execute("BEGIN")
        try:
            self.row_count = self._connection.execute(
                "SELECT COUNT(*) FROM audit"
            ).fetchone()[0]
            # Head assertion up front, inside the same transaction and
            # snapshot as the rows below: the head must match the
            # snapshot's tip before any row is trusted.
            self._state._assert_audit_head()
            columns = "sequence, event, payload_json, previous_hash, timestamp_ns, hash"
            if with_signature:
                columns += ", signature"
            self._cursor = self._connection.execute(
                f"SELECT {columns} FROM audit ORDER BY sequence"
            )
        except Exception:
            self.close()
            raise

    def __iter__(self) -> "_CheckedAuditRowStream":
        return self

    def __next__(self) -> tuple:
        if self._closed or self._exhausted:
            raise StopIteration
        assert self._cursor is not None
        row = self._cursor.fetchone()
        if row is None:
            self._exhausted = True
            self.close()
            raise StopIteration
        sequence = row[0]
        body = row[1:6]
        if type(sequence) is not int or not audit_row_has_valid_types(body):
            self.close()
            raise ValueError("audit row types invalid")
        self.rows_yielded += 1
        if self._with_signature:
            return (row[1], row[2], row[3], row[4], row[5], row[6])
        return (row[1], row[2], row[3], row[4], row[5])

    def close(self) -> None:
        """End the stream's transaction and release the cursor.

        Safe to call repeatedly and after exhaustion. A stream closed
        early never verifies anything: the consumer must not draw a
        verdict from the rows it yielded. The transaction is rolled
        back (it is read-only, so there is nothing to lose); when the
        stream inherited an outer transaction it is left to its owner.
        """
        if self._closed:
            return
        self._closed = True
        try:
            if self._cursor is not None:
                self._cursor.close()
        finally:
            self._cursor = None
            if self._owns_transaction:
                try:
                    self._connection.rollback()
                except sqlite3.Error:
                    pass

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


class SQLiteKernelState:
    def __init__(self, path: str | PathLike[str], *, audit_signer: AuditSigningKey | None = None,
                 legacy_audit_records: int = 0, migrate_schema: bool = True,
                 index_audit_events: bool = True,
                 expected_recovery_checkpoint: str | None = None) -> None:
        if expected_recovery_checkpoint is not None:
            _validate_recovery_checkpoint(expected_recovery_checkpoint)
            # Recovery must never turn a missing snapshot into a new empty state.
            path = Path(path).absolute().as_uri() + "?mode=rw"
        elif not migrate_schema:
            # A read-only open cannot create or migrate a state file: a
            # missing path fails here instead of materializing an empty
            # database, and an unmigrated schema is reported rather than
            # rewritten. ``as_uri()`` already percent-encodes the path.
            path = Path(path).absolute().as_uri() + "?mode=ro"
        # Audit signing (Phase 2, Item 1): see InMemoryKernelState for
        # the semantics. ``_audit_has_signature`` records whether the
        # audit table carries the signature column after migration;
        # it is set by _initialize_transaction before any read or
        # append can observe the state.
        self.audit_signer = audit_signer
        self.legacy_audit_records = legacy_audit_records
        self._migrate_schema = migrate_schema
        self._read_only = expected_recovery_checkpoint is None and not migrate_schema
        self._audit_has_signature = False
        # Cumulative disclosure budget surfaces (canonical PR #369
        # port): set from the actual schema after _initialize, like
        # _audit_has_signature. A legacy database opened without
        # migration has neither the binding budget columns nor the
        # budget tables; no budgeted directive can exist in such a
        # database — activation under a budget requires a mutating
        # open, which migrates — so the consume path treats every
        # permit there as budget-less, exactly as it was before
        # budgets existed.
        self._permit_directives_has_budget = False
        self._directives_has_parent = False
        self._has_budget_tables = False
        # Actuation lease surface (port of canonical PR #383): set
        # from the actual schema after _initialize, like the budget
        # surfaces above. A legacy database opened without migration
        # has no leases table; no lease can exist in such a database
        # -- issuance requires a mutating open, which creates the
        # table -- so the consume path treats every presented lease
        # there as not issued, exactly as before leases existed, and
        # issuance fails loudly.
        self._has_lease_table = False
        self._has_group_commit_dedupe = False
        # Runtime verification cache (see GovernanceKernel.verify_audit):
        # the fingerprint a full verification last covered, or None.
        # (record count, head hash, total_changes, data_version).
        self._verified_audit: tuple[int, str, int, int] | None = None
        self._connection = sqlite3.connect(path, factory=ObservedConnection,
                                           uri=expected_recovery_checkpoint is not None or not migrate_schema)
        self._closed = False
        try:
            self._initialize(index_audit_events=index_audit_events,
                             expected_recovery_checkpoint=expected_recovery_checkpoint,
                             migrate_schema=migrate_schema)
        except BaseException:
            self.close()
            raise
        # `json_valid` (SQLite 3.38+) is the only JSON validity check
        # that answers instead of raising on malformed input, and the
        # append_unique pushdown needs it to keep malformed rows
        # flowing into Python's json.loads. Probe once here: where it
        # is missing, append_unique uses the Python scan, unchanged.
        try:
            self._connection.execute("SELECT json_valid('{}')").fetchone()
            self._json_valid_available = True
        except sqlite3.OperationalError:
            self._json_valid_available = False
        # Which append_unique identity indexes exist on this database:
        # the indexed guard is only taken for fields whose index is
        # present. A read-only open of a database that never had a
        # migrating open simply reports none, and the guard falls
        # back to the pushdown scan -- correct, just slower.
        placeholders = ", ".join("?" for _ in _INDEXED_IDENTITY_FIELDS)
        present = {
            row[0]
            for row in self._connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index' "
                f"AND name IN ({placeholders})",
                tuple(_identity_index_name(f) for f in _INDEXED_IDENTITY_FIELDS),
            )
        }
        self._identity_indexes = {
            name[len("audit_identity_"):] for name in present
        }
        # Budget surfaces, probed the same way: which of the budget
        # columns/tables this database actually carries after any
        # migration _initialize performed.
        permit_directive_columns = {row[1] for row in self._connection.execute("PRAGMA table_info(permit_directives)").fetchall()}
        self._permit_directives_has_budget = "budget_cost" in permit_directive_columns
        directive_columns = {row[1] for row in self._connection.execute("PRAGMA table_info(directives)").fetchall()}
        self._directives_has_parent = "parent_directive_hash" in directive_columns
        table_names = {row[0] for row in self._connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()}
        self._has_budget_tables = "directive_budgets" in table_names and "budget_spend" in table_names
        self._has_lease_table = "leases" in table_names
        self._has_group_commit_dedupe = "group_commit_dedupe" in table_names

    @classmethod
    def recover(cls, path: str | PathLike[str], *, expected_checkpoint: str) -> "SQLiteKernelState":
        """Open restored state only against a separately retained CURRENT pin.

        Keep execution stopped. If the latest trusted pin is unavailable, do not
        derive it from this backup or use ordinary construction as a fallback.
        This does not protect raw file replacement or co-rollback of the pin.
        """
        _validate_recovery_checkpoint(expected_checkpoint)
        return cls(path, expected_recovery_checkpoint=expected_checkpoint)

    def recovery_checkpoint(self) -> str:
        """Capture a read-only comparison pin after canonical audit verification.

        Quiesce all writers and retain the pin independently of backup rollback.
        Every subsequent canonical write invalidates it; freshness is the trusted
        operator's responsibility. No checkpoint store or writer is created.
        """
        if self._connection.in_transaction:
            raise StateRecoveryError("checkpoint capture requires no pending transaction")
        with self._connection:
            self._connection.execute("BEGIN")
            self._checked_audit_rows()
            return _recovery_checkpoint(self._connection)

    def _initialize(self, *, index_audit_events: bool, migrate_schema: bool = True,
                    expected_recovery_checkpoint: str | None = None) -> None:
        # Explicit, not inherited from the connect() default: the
        # migration's BEGIN IMMEDIATE below must wait out a peer
        # cold-opening the same fresh file instead of failing the
        # open. 5000ms matches the timeout=5.0 the commerce,
        # custody, and proposal stores already pass explicitly.
        # Connection-local; safe on read-only opens.
        self._connection.execute("PRAGMA busy_timeout = 5000")
        self._connection.execute("PRAGMA foreign_keys = ON")
        self._connection.execute("PRAGMA synchronous = FULL")
        # executescript commits an existing transaction before running. Execute
        # each DDL statement under one explicit transaction instead, including
        # validation, legacy ALTERs, head adoption and trigger publication.
        with self._connection:
            self._connection.execute("BEGIN IMMEDIATE")
            if expected_recovery_checkpoint is not None:
                actual = _recovery_checkpoint(self._connection)
                if not hmac.compare_digest(actual, expected_recovery_checkpoint):
                    raise StateRecoveryError("restored state does not match the trusted current checkpoint")
            self._initialize_transaction(index_audit_events=index_audit_events, migrate_schema=migrate_schema)
        # WAL, after validation and outside any transaction. Two
        # placements are wrong, so this one is load-bearing:
        # * before the migration transaction, the pragma would write
        #   the file header before the recovery/schema checks run,
        #   and a rejected recovery would mutate a database it must
        #   leave untouched;
        # * inside the transaction, SQLite refuses the mode change.
        # It is also skipped for read-only opens: the pragma raises
        # "attempt to write a readonly database" there, and a
        # read-only open must never mutate the file anyway. Best
        # effort, not a requirement: `:memory:` answers "memory"
        # and a filesystem without WAL keeps its mode; behavior is
        # identical either way, only slower. `synchronous = FULL`
        # above is unchanged, so WAL + FULL keeps the same
        # durability a committed transaction had under DELETE +
        # FULL. This aligns the kernel store with the commerce,
        # custody, proposal, and PSAT stores, which already run WAL.
        if not self._read_only:
            # Bounded retry, because busy_timeout does not apply
            # here: SQLite returns SQLITE_BUSY immediately for a
            # journal-mode change while a peer connection holds a
            # write transaction (verified: 0.0s at busy_timeout
            # 0 and 5000 alike), so concurrent cold-opens of one
            # fresh file raced this pragma against each other's
            # migration transaction and the loser failed the whole
            # open with "database is locked". The contention window
            # is one migration; retry within the same 5s budget,
            # then fail closed with the lock error rather than
            # proceed in an unknown journal mode.
            deadline = time.monotonic() + 5.0
            while True:
                try:
                    self._connection.execute("PRAGMA journal_mode=WAL")
                    break
                except sqlite3.OperationalError as exc:
                    if "locked" not in str(exc) or time.monotonic() >= deadline:
                        raise
                    time.sleep(0.01)

    def _initialize_transaction(self, *, index_audit_events: bool, migrate_schema: bool = True) -> None:
        tables = {row[0] for row in self._connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )}
        upgraded = "audit_integrity_schema" in tables
        if upgraded and "audit_head" not in tables:
            raise ValueError("audit head table missing")
        schema = """
            CREATE TABLE IF NOT EXISTS permits (permit TEXT PRIMARY KEY, intent_hash TEXT NOT NULL, spent INTEGER NOT NULL DEFAULT 0 CHECK (spent IN (0, 1)));
            CREATE TABLE IF NOT EXISTS approvals (approval_id TEXT PRIMARY KEY, nonce TEXT NOT NULL UNIQUE);
            CREATE TABLE IF NOT EXISTS directives (directive_id TEXT NOT NULL, version INTEGER NOT NULL, directive_hash TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)), parent_directive_hash TEXT, PRIMARY KEY (directive_id, version));
            CREATE TABLE IF NOT EXISTS permit_directives (permit TEXT PRIMARY KEY REFERENCES permits(permit) ON DELETE CASCADE, directive_id TEXT NOT NULL, directive_version INTEGER NOT NULL, directive_hash TEXT NOT NULL, directive_issued_at_ns INTEGER NOT NULL, directive_expires_at_ns INTEGER NOT NULL, parent_directive_hash TEXT);
            CREATE TABLE IF NOT EXISTS directive_budgets (directive_id TEXT NOT NULL, version INTEGER NOT NULL, ceiling INTEGER NOT NULL, scope_json TEXT NOT NULL, session_reset INTEGER NOT NULL, PRIMARY KEY (directive_id, version));
            CREATE TABLE IF NOT EXISTS budget_spend (scope_key TEXT PRIMARY KEY, spent INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS leases (lease TEXT PRIMARY KEY, lease_digest TEXT NOT NULL, intent_hash TEXT NOT NULL, directive_id TEXT NOT NULL, directive_version INTEGER NOT NULL, directive_hash TEXT NOT NULL, directive_issued_at_ns INTEGER NOT NULL, directive_expires_at_ns INTEGER NOT NULL, parent_directive_hash TEXT, expires_at_ns INTEGER NOT NULL, max_commands INTEGER NOT NULL, commands_used INTEGER NOT NULL DEFAULT 0, sequence_floor INTEGER NOT NULL, last_sequence INTEGER, safe_fallback TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS audit (sequence INTEGER PRIMARY KEY, event TEXT NOT NULL, payload_json TEXT NOT NULL, previous_hash TEXT NOT NULL, timestamp_ns INTEGER NOT NULL, hash TEXT NOT NULL, signature TEXT);
            CREATE TABLE IF NOT EXISTS audit_verification_checkpoint (id INTEGER PRIMARY KEY CHECK (id = 1), checkpoint_json TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS group_commit_dedupe (dedupe_key TEXT PRIMARY KEY, payload_digest TEXT NOT NULL, sequence INTEGER NOT NULL, hash TEXT NOT NULL);
        """
        if migrate_schema:
            for statement in schema.split(";"):
                if statement.strip():
                    self._connection.execute(statement)
        else:
            # The budget tables are deliberately not required here:
            # a read-only open of a pre-budget database reports the
            # budget surfaces absent (see __init__) and the budget
            # path stays inert, because no budgeted directive can
            # exist in a database that never had a migrating open
            # under this code.
            required = {"permits", "approvals", "directives", "permit_directives", "audit", "audit_verification_checkpoint"}
            if not required <= tables:
                raise ValueError("state schema requires migration; open with migration enabled")
        # On by default: the index makes the targeted audit lookups
        # (find_audit_payload, audit_event_payloads) constant-time
        # instead of a full table scan, and the benchmark shows no
        # measurable cost on plain appends. Existing databases gain
        # it on their next migrating open. Opt out with
        # index_audit_events=False. A read-only open never creates
        # it. Existing indexes stay.
        if index_audit_events and migrate_schema:
            self._connection.execute("CREATE INDEX IF NOT EXISTS audit_event_sequence ON audit(event, sequence)")
            # The same gate covers the append_unique identity
            # indexes: one payload-content expression index per
            # production identity field, so the uniqueness guard
            # seeks on (event, identity value) instead of scanning
            # the event's rows. Existing databases gain them on
            # their next migrating open, same as audit_event_sequence.
            for field in _INDEXED_IDENTITY_FIELDS:
                self._connection.execute(
                    f"CREATE INDEX IF NOT EXISTS {_identity_index_name(field)} "
                    f"ON audit(event, ({_identity_index_expr(field)}))"
                )
        if migrate_schema:
            permit_columns = {row[1] for row in self._connection.execute("PRAGMA table_info(permits)")}
            for name, kind in (("policy_hash", "TEXT"), ("issued_at_ns", "INTEGER"), ("expires_at_ns", "INTEGER"), ("issuer_hash", "TEXT")):
                if name not in permit_columns:
                    self._connection.execute(f"ALTER TABLE permits ADD COLUMN {name} {kind}")
            columns = {row[1] for row in self._connection.execute("PRAGMA table_info(permit_directives)").fetchall()}
            if "parent_directive_hash" not in columns:
                self._connection.execute("ALTER TABLE permit_directives ADD COLUMN parent_directive_hash TEXT")
            # The directives parent link (Codex P1(i) fix on
            # canonical PR #369): same migration pattern. Existing
            # directive rows keep a NULL parent link — they predate
            # lineage recording, and no budgeted directive can exist
            # among them (budgets arrive with this port), so the
            # consume path's lineage walk ending at a NULL link is
            # exact for every lineage that can carry a budget.
            directive_columns = {row[1] for row in self._connection.execute("PRAGMA table_info(directives)").fetchall()}
            if "parent_directive_hash" not in directive_columns:
                self._connection.execute("ALTER TABLE directives ADD COLUMN parent_directive_hash TEXT")
            # The permit_directives budget columns (canonical PR
            # #369 port): same migration pattern. Existing binding
            # rows keep NULL budget facts — they are permits bound
            # under budget-less directives (or before budgets
            # existed), and the consume path treats them accordingly.
            if "budget_cost" not in columns:
                self._connection.execute("ALTER TABLE permit_directives ADD COLUMN budget_principal TEXT")
                self._connection.execute("ALTER TABLE permit_directives ADD COLUMN budget_session_id TEXT")
                self._connection.execute("ALTER TABLE permit_directives ADD COLUMN budget_cost INTEGER")
        audit_columns = {row[1] for row in self._connection.execute("PRAGMA table_info(audit)")}
        if migrate_schema and "signature" not in audit_columns:
            self._connection.execute("ALTER TABLE audit ADD COLUMN signature TEXT")
            audit_columns.add("signature")
        self._audit_has_signature = "signature" in audit_columns
        if upgraded:
            versions = self._connection.execute("SELECT * FROM audit_integrity_schema").fetchall()
            if (versions != [(1, 1)]
                    or any(type(value) is not int for row in versions for value in row)):
                raise ValueError("audit head schema invalid")
            self._assert_audit_head()
            triggers = dict(self._connection.execute(
                "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit'"
            ))
            for name, expected in _AUDIT_HEAD_TRIGGERS.items():
                actual = triggers.get(name)
                if not isinstance(actual, str) or _normalized_trigger_sql(actual) != _normalized_trigger_sql(expected):
                    raise ValueError("audit head trigger missing or substituted")
            return

        # Legacy adoption cannot establish whether history was lost before this
        # upgrade. Validate every existing record before trusting its current tip.
        previous = "0" * 64
        for event, encoded, link, timestamp, digest in self._connection.execute(
            "SELECT event, payload_json, previous_hash, timestamp_ns, hash FROM audit ORDER BY sequence"
        ):
            try:
                payload = json.loads(encoded)
                valid = (type(event) is str and type(encoded) is str
                         and isinstance(payload, dict) and type(timestamp) is int
                         and type(link) is str and type(digest) is str
                         and link == previous
                         and digest == _audit_record(link, event, payload, timestamp)["hash"])
            except (ValueError, TypeError):
                valid = False
            if not valid:
                raise ValueError("legacy audit chain invalid")
            previous = digest
        if not migrate_schema:
            # The chain above is valid, but adoption writes the head,
            # the integrity schema, and the audit triggers: a read-only
            # open refuses rather than rewriting the schema it was
            # asked only to inspect.
            raise ValueError("state schema requires migration; open with migration enabled")
        self._connection.execute("""
            CREATE TABLE IF NOT EXISTS audit_head (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                sequence INTEGER NOT NULL CHECK (sequence >= 0),
                hash TEXT NOT NULL CHECK (length(hash) = 64)
            )
        """)
        if "audit_head" in tables:
            # A preexisting head is evidence to reconcile, never overwrite it.
            self._assert_audit_head()
        else:
            tip = self._connection.execute(
                "SELECT sequence, hash FROM audit ORDER BY sequence DESC LIMIT 1"
            ).fetchone() or (0, "0" * 64)
            self._connection.execute("INSERT INTO audit_head VALUES (1, ?, ?)", tip)
        self._connection.execute("""
            CREATE TABLE audit_integrity_schema (
                id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL CHECK (version = 1)
            )
        """)
        self._connection.execute("INSERT INTO audit_integrity_schema VALUES (1, 1)")
        # Both existing canonical append paths (kernel and custody projection)
        # advance this subordinate tip metadata in the audit insert transaction.
        for sql in _AUDIT_HEAD_TRIGGERS.values():
            self._connection.execute(sql)

    def _assert_audit_head(self, rows=None) -> None:
        if rows is None:
            tip = self._connection.execute(
                "SELECT sequence, hash FROM audit ORDER BY sequence DESC LIMIT 1"
            ).fetchone() or (0, "0" * 64)
        else:
            tip = (rows[-1][0], rows[-1][-1]) if rows else (0, "0" * 64)
        heads = self._connection.execute("SELECT id, sequence, hash FROM audit_head").fetchall()
        valid_types = (len(heads) == 1 and type(heads[0][0]) is int
                       and type(heads[0][1]) is int and type(heads[0][2]) is str)
        if not valid_types or heads != [(1, *tip)]:
            raise ValueError("audit head missing or mismatched")

    def _checked_audit_rows(self):
        def read():
            rows = self._connection.execute(
                "SELECT sequence, event, payload_json, previous_hash, timestamp_ns, hash FROM audit ORDER BY sequence"
            ).fetchall()
            self._assert_audit_head(rows)
            self._validate_audit_row_types(rows)
            return rows
        if self._connection.in_transaction:
            return read()
        with self._connection:
            self._connection.execute("BEGIN")
            return read()

    @staticmethod
    def _validate_audit_row_types(rows) -> None:
        for sequence, *body in rows:
            if type(sequence) is not int or not audit_row_has_valid_types(body):
                raise ValueError("audit row types invalid")

    def iter_audit(
        self,
        *,
        event: str | None = None,
        reverse: bool = False,
    ) -> Iterator[dict[str, Any]]:
        """Stream audit records without materializing the whole chain.

        Preview adaptation of upstream #250: Preview's audit table has no
        delta columns (delta-audit projection not adopted), so only the
        canonical columns are selected. The chain is NOT verified here.
        """
        order = "DESC" if reverse else "ASC"
        columns = "event, payload_json, previous_hash, timestamp_ns, hash"
        if self._audit_has_signature:
            columns += ", signature"
        if event is None:
            cursor = self._connection.execute(
                f"SELECT {columns} FROM audit ORDER BY sequence {order}"
            )
        else:
            cursor = self._connection.execute(
                f"SELECT {columns} FROM audit WHERE event = ? ORDER BY sequence {order}",
                (event,),
            )
        for row in cursor:
            record: dict[str, Any] = {"event": row[0], "payload": json.loads(row[1]), "previous_hash": row[2], "timestamp_ns": row[3], "hash": row[4]}
            if self._audit_has_signature and row[5] is not None:
                record["signature"] = row[5]
            yield record

    @property
    def audit(self) -> list[dict[str, Any]]:
        # Validation (head + row types) and the signature read share one
        # transaction, so a concurrent append cannot shift the rows
        # between the two reads.
        if self._connection.in_transaction:
            return self._audit_records_with_signatures()
        with self._connection:
            self._connection.execute("BEGIN")
            return self._audit_records_with_signatures()

    def _audit_records_with_signatures(self) -> list[dict[str, Any]]:
        rows = self._checked_audit_rows()
        records = [{"event": e, "payload": json.loads(p), "previous_hash": ph, "timestamp_ns": ts, "hash": h} for _, e, p, ph, ts, h in rows]
        if self._audit_has_signature:
            signatures = [row[0] for row in self._connection.execute("SELECT signature FROM audit ORDER BY sequence")]
            if len(signatures) != len(records):
                raise ValueError("audit signature read inconsistent")
            for record, signature in zip(records, signatures):
                # The key exists only when a signature exists: an
                # unsigned record carries no "signature" key at all
                # (not None), so the record shape is identical to the
                # pre-signing shape and hash recomputation over the
                # body is unchanged.
                if signature is not None:
                    record["signature"] = signature
        return records

    def audit_verification_rows(self) -> list[tuple[str, str, str, int, str]]:
        """Return raw immutable audit row bodies for optional decode/hash workers."""
        rows = self._checked_audit_rows()
        return [
            (event, payload_json, previous_hash, timestamp_ns, digest)
            for _, event, payload_json, previous_hash, timestamp_ns, digest in rows
        ]


    def iter_audit_verification_rows(self) -> "_CheckedAuditRowStream":
        """Stream checked raw audit row bodies for optional decode/hash workers.

        The streaming counterpart of :meth:`audit_verification_rows`:
        yields ``(event, payload_json, previous_hash, timestamp_ns,
        digest)`` rows in sequence order from one snapshot, without
        materializing the chain -- the read transaction is held for
        the stream's lifetime, so a concurrent append cannot shift
        rows mid-read (see ``_CheckedAuditRowStream``). The stream is
        one-shot: consume it once, then close it (the verification
        engine closes it for you). ``row_count`` is the snapshot's
        row count at open. The list-returning
        :meth:`audit_verification_rows` is unchanged for callers that
        need a re-usable list.
        """
        return _CheckedAuditRowStream(self)

    def iter_audit_records(self) -> Iterator[dict[str, Any]]:
        """Stream checked audit records (dicts, with signatures) from one snapshot.

        The streaming counterpart of the :attr:`audit` property: yields
        one record dict per row in sequence order, without
        materializing the chain -- the read transaction is held for
        the stream's lifetime, so a concurrent append cannot shift
        rows mid-read (see ``_CheckedAuditRowStream``). The signature
        is read in the same SELECT as the row, so no second pass is
        needed. The stream is one-shot; closing it early ends the
        transaction and no verdict may be drawn from the records it
        yielded. The :attr:`audit` property is unchanged for callers
        that need a re-usable list.
        """
        stream = _CheckedAuditRowStream(self, with_signature=True)
        try:
            for event, payload_json, previous_hash, timestamp_ns, digest, signature in stream:
                record: dict[str, Any] = {
                    "event": event,
                    "payload": json.loads(payload_json),
                    "previous_hash": previous_hash,
                    "timestamp_ns": timestamp_ns,
                    "hash": digest,
                }
                # The key exists only when a signature exists: an
                # unsigned record carries no "signature" key at all
                # (not None), so the record shape is identical to the
                # pre-signing shape and hash recomputation over the
                # body is unchanged.
                if signature is not None:
                    record["signature"] = signature
                yield record
        finally:
            stream.close()

    def audit_verification_snapshot(self) -> tuple[int, str, int, int]:
        """Cheap fingerprint of the current audit chain for the runtime
        verification cache (see GovernanceKernel.verify_audit).

        (record count, head hash, total_changes, data_version). A
        direct SQL write through this connection moves
        total_changes, so it invalidates the mark even when it leaves
        count and head unchanged; a write committed by any other
        connection moves data_version, so an external writer
        invalidates it too. Appends through this backend refresh the
        mark in _append_many instead of invalidating it. Two integer
        index reads and two counters: no payload is parsed and the
        chain is never materialized.
        """
        row = self._connection.execute(
            "SELECT COUNT(*), (SELECT hash FROM audit ORDER BY sequence DESC LIMIT 1) FROM audit"
        ).fetchone()
        data_version = self._connection.execute("PRAGMA data_version").fetchone()[0]
        return (row[0], row[1] or "0" * 64, self._connection.total_changes, data_version)

    def verified_audit_snapshot(self) -> tuple[int, str, int, int] | None:
        """The fingerprint recorded by the last full verification, if any."""
        return self._verified_audit

    def note_audit_verified(self, verified_length: int | None) -> None:
        """Record that a full verification just covered `verified_length`
        records, or clear the record when `verified_length` is None.

        Only stores the mark when the chain still has exactly the
        verified length: records appended after the verification
        leave the mark unset, so the next check verifies the whole
        chain once and marks the longer prefix then.
        """
        if verified_length is None:
            self._verified_audit = None
            return
        snapshot = self.audit_verification_snapshot()
        self._verified_audit = snapshot if snapshot[0] == verified_length else None

    def verify_audit_bootstrap(self, secret: bytes, full_verify: Callable[[], bool]) -> bool:
        """Use a disposable authenticated cache, never a source of authority.

        Read *all* prefix bytes on every restart. A head-only checkpoint cannot
        detect historical edits. The MAC uses the existing kernel secret with
        a separate domain; neither the secret nor new authority is persisted.
        BEGIN IMMEDIATE keeps validation and cache publication in one snapshot.
        """
        with self._connection:
            self._connection.execute("BEGIN IMMEDIATE")
            rows = self._connection.execute(
                "SELECT sequence, event, payload_json, previous_hash, timestamp_ns, hash "
                "FROM audit ORDER BY sequence"
            ).fetchall()
            self._assert_audit_head(rows)
            # Validate even authenticated cached prefixes. Older optional
            # verifiers could publish a cache after coercing malformed values.
            self._validate_audit_row_types(rows)
            # Signatures are verified over the same snapshot as the hash
            # chain, before any cached prefix can short-circuit the boot:
            # a wrong-secret or keyless verifier kernel refuses the
            # signed chain here instead of trusting it.
            if not self._verify_audit_signatures(rows):
                return False
            cached = self._connection.execute(
                "SELECT checkpoint_json FROM audit_verification_checkpoint WHERE id = 1"
            ).fetchone()
            prefix_length = 0
            previous = "0" * 64
            if cached is not None:
                try:
                    checkpoint = json.loads(cached[0])
                    if set(checkpoint) != {"schema", "sequence", "head", "prefix_digest", "mac"}:
                        raise ValueError("checkpoint fields")
                    if checkpoint["schema"] != "pulpo.audit-checkpoint.v1":
                        raise ValueError("checkpoint version")
                    sequence = checkpoint["sequence"]
                    if type(sequence) is not int or sequence < 1:
                        raise ValueError("checkpoint sequence")
                    for field in ("head", "prefix_digest", "mac"):
                        value = checkpoint[field]
                        if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
                            raise ValueError("checkpoint digest")
                    body = {k: v for k, v in checkpoint.items() if k != "mac"}
                    expected = hmac.new(secret, b"pulpo.audit-checkpoint.v1\0" + _canonical(body), sha256).hexdigest()
                    if not hmac.compare_digest(checkpoint["mac"], expected):
                        raise ValueError("checkpoint authentication")
                    prefix_length = next(i + 1 for i, row in enumerate(rows) if row[0] == sequence)
                    prefix = rows[:prefix_length]
                    if prefix[-1][-1] != checkpoint["head"] or sha256(_canonical(prefix)).hexdigest() != checkpoint["prefix_digest"]:
                        raise ValueError("checkpoint prefix changed")
                    previous = checkpoint["head"]
                except (ValueError, TypeError, KeyError, StopIteration):
                    prefix_length = 0
                    previous = "0" * 64
            if prefix_length:
                if prefix_length == len(rows):
                    return True
                for _, event, payload_json, link, timestamp, digest in rows[prefix_length:]:
                    if link != previous or not hmac.compare_digest(
                        digest, _audit_record(link, event, json.loads(payload_json), timestamp)["hash"]
                    ):
                        return False
                    previous = digest
            elif not full_verify():
                return False
            if rows and not self._read_only:
                # The cache is disposable: a read-only inspection
                # open verifies without publishing it.
                body = {"schema": "pulpo.audit-checkpoint.v1", "sequence": rows[-1][0],
                        "head": rows[-1][-1], "prefix_digest": sha256(_canonical(rows)).hexdigest()}
                checkpoint = {**body, "mac": hmac.new(
                    secret, b"pulpo.audit-checkpoint.v1\0" + _canonical(body), sha256
                ).hexdigest()}
                self._connection.execute(
                    "INSERT OR REPLACE INTO audit_verification_checkpoint VALUES (1, ?)",
                    (_canonical(checkpoint).decode(),),
                )
            return True

    def _verify_audit_signatures(self, rows) -> bool:
        """Cryptographic signature check for a boot-time chain read.

        Mirrors the kernel report's per-record rules without era
        monotonicity (that is the report's job, applied at kernel
        construction through verify_audit_report): a present
        signature must verify under the configured signer, and a
        missing signature at or after the legacy prefix fails when a
        signer is configured. A signature present with no signer
        configured is refused, not ignored. Runs inside the caller's
        BEGIN IMMEDIATE transaction, over the same snapshot as the
        hash validation.
        """
        if not self._audit_has_signature:
            return True
        signatures = [row[0] for row in self._connection.execute("SELECT signature FROM audit ORDER BY sequence")]
        if len(signatures) != len(rows):
            return False
        signer = self.audit_signer
        for index, (row, signature) in enumerate(zip(rows, signatures)):
            record_hash = row[5]
            if signature is not None:
                # Strict, as on every other verifier path: only
                # literal True verifies. A truthy non-True result
                # from a signer is a refusal, not a verification.
                if signer is None or signer.verify(record_hash, signature) is not True:
                    return False
            elif signer is not None and index >= self.legacy_audit_records:
                return False
        return True

    def approval_replay_reason(self, approval_id: str, nonce: str) -> str | None: return self._approval_replay_reason(approval_id, nonce)
    def ceremony_replay_reason(self, evidence_id: str) -> str | None:
        rows = self._connection.execute(
            "SELECT payload_json FROM audit WHERE event = 'approval_verified' ORDER BY sequence"
        )
        for (encoded,) in rows:
            payload = json.loads(str(encoded))
            if not isinstance(payload, dict):
                raise ValueError("approval audit payload invalid")
            if payload.get("ceremony_evidence_id") == evidence_id:
                return "ceremony_evidence_replayed"
        return None

    def _approval_replay_reason(self, approval_id: str, nonce: str) -> str | None:
        row = self._connection.execute(
            """
            SELECT CASE
                WHEN EXISTS (SELECT 1 FROM approvals WHERE approval_id = ?) THEN 'approval_id_replayed'
                WHEN EXISTS (SELECT 1 FROM approvals WHERE nonce = ?) THEN 'approval_nonce_replayed'
                ELSE NULL
            END
            """,
            (approval_id, nonce),
        ).fetchone()
        return row[0] if row is not None else None

    def issue_permit(self, permit: str, intent_hash: str, decision_reason: str, timestamp_ns: int, approval: ApprovalUse | None = None, *, policy_hash: str | None = None, issuer_hash: str | None = None, expires_at_ns: int | None = None, clock: Callable[[], int] | None = None) -> str | None:
        with self._connection:
            self._connection.execute("BEGIN IMMEDIATE")
            previous_ns = timestamp_ns
            timestamp_ns = _sample_post_lock_timestamp(timestamp_ns, clock)
            if clock is not None and type(expires_at_ns) is int and type(previous_ns) is int:
                # Preserve the permit lifetime the kernel computed, anchored at
                # the post-lock sample instead of the pre-lock one. A None
                # expiry ("no expiry") is preserved unchanged.
                expires_at_ns = timestamp_ns + (expires_at_ns - previous_ns)
            # A permit string is issued once: re-issuing it must not
            # silently rewrite the permit's terms. The PRIMARY KEY is
            # the backstop; check first, under the same BEGIN IMMEDIATE
            # lock, so the refusal is the domain error on both
            # backends and a refused re-issue leaves state unchanged
            # (including an unrecorded approval).
            if self._connection.execute(
                "SELECT 1 FROM permits WHERE permit = ?", (permit,)
            ).fetchone():
                raise ValueError("permit already issued")
            if approval is not None:
                replay = self._approval_replay_reason(approval.approval_id, approval.nonce)
                if replay: return replay
                if approval.ceremony_evidence_id is not None:
                    replay = self.ceremony_replay_reason(approval.ceremony_evidence_id)
                    if replay: return replay
                self._connection.execute("INSERT INTO approvals (approval_id, nonce) VALUES (?, ?)", (approval.approval_id, approval.nonce))
            self._connection.execute("INSERT INTO permits (permit, intent_hash, policy_hash, issued_at_ns, expires_at_ns, issuer_hash) VALUES (?, ?, ?, ?, ?, ?)", (permit, intent_hash, policy_hash, timestamp_ns, expires_at_ns, issuer_hash))
            events = []
            if approval is not None:
                events.append(("approval_verified", _approval_audit_payload(approval)))
            events.append(("decision", {"outcome": "allow", "reason": decision_reason, "intent_hash": intent_hash, "policy_hash": policy_hash, "issuer_hash": issuer_hash, "issued_at_ns": timestamp_ns, "expires_at_ns": expires_at_ns}))
            self._append_many(events, timestamp_ns)
        return None

    def bind_permit_to_directive(self, permit: str, intent_hash: str, binding: DirectivePermitBinding, timestamp_ns: int) -> None:
        with self._connection:
            self._connection.execute("BEGIN IMMEDIATE")
            row = self._connection.execute("SELECT intent_hash, spent, issued_at_ns, expires_at_ns, policy_hash FROM permits WHERE permit = ?", (permit,)).fetchone()
            if row is None or row[0] != intent_hash or row[1] != 0: raise ValueError("permit unavailable for directive binding")
            if ((row[2] is not None and timestamp_ns < row[2]) or (row[3] is not None and timestamp_ns >= row[3]) or (row[4] is not None and row[3] is None)):
                raise ValueError("permit unavailable for directive binding")
            if self._connection.execute("SELECT 1 FROM permit_directives WHERE permit = ?", (permit,)).fetchone(): raise ValueError("permit directive binding is immutable")
            directive = self._connection.execute("SELECT directive_hash, revoked FROM directives WHERE directive_id = ? AND version = ?", (binding.directive_id, binding.version)).fetchone()
            if directive is None or directive[0] != binding.directive_hash or directive[1] != 0: raise ValueError("directive is not active for permit binding")
            if binding.parent_directive_hash is not None and self.directive_hash_status(binding.parent_directive_hash) != "active": raise ValueError("parent directive is not active for permit binding")
            if self._permit_directives_has_budget:
                self._connection.execute("INSERT INTO permit_directives (permit, directive_id, directive_version, directive_hash, directive_issued_at_ns, directive_expires_at_ns, parent_directive_hash, budget_principal, budget_session_id, budget_cost) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (permit, binding.directive_id, binding.version, binding.directive_hash, binding.issued_at_ns, binding.expires_at_ns, binding.parent_directive_hash, binding.budget_principal, binding.budget_session_id, binding.budget_cost))
            elif binding.budget_cost is not None:
                # Fail loudly rather than record a budgeted binding
                # whose facts this schema cannot store. Mutating
                # opens always migrate, so this is reachable only on
                # a read-only open misused for binding.
                raise RuntimeError("permit_directives table has no budget columns; open with schema migration to bind budgeted permits")
            else:
                self._connection.execute("INSERT INTO permit_directives (permit, directive_id, directive_version, directive_hash, directive_issued_at_ns, directive_expires_at_ns, parent_directive_hash) VALUES (?, ?, ?, ?, ?, ?, ?)", (permit, binding.directive_id, binding.version, binding.directive_hash, binding.issued_at_ns, binding.expires_at_ns, binding.parent_directive_hash))
            self._append("permit_bound_to_directive", {"intent_hash": intent_hash, **binding.audit_payload()}, timestamp_ns)

    def consume_permit(self, permit: str, intent_hash: str, timestamp_ns: int, *, policy_hash: str | None = None, issuer_hash: str | None = None, clock: Callable[[], int] | None = None) -> bool:
        with self._connection:
            self._connection.execute("BEGIN IMMEDIATE")
            timestamp_ns = _sample_post_lock_timestamp(timestamp_ns, clock)
            permit_row = self._connection.execute("SELECT intent_hash, spent, policy_hash, issued_at_ns, expires_at_ns, issuer_hash FROM permits WHERE permit = ?", (permit,)).fetchone()
            valid = permit_row is not None and permit_row[0] == intent_hash and permit_row[1] == 0
            if policy_hash is not None:
                valid = valid and permit_row[2] == policy_hash and permit_row[3] is not None and permit_row[5] == issuer_hash and type(permit_row[4]) is int
            if permit_row is not None and permit_row[3] is not None:
                valid = valid and type(timestamp_ns) is int and timestamp_ns >= permit_row[3]
                valid = valid and (permit_row[4] is None or timestamp_ns < permit_row[4])
            payload: dict[str, Any] = {"intent_hash": intent_hash}
            if self._permit_directives_has_budget:
                row = self._connection.execute("SELECT directive_id, directive_version, directive_hash, directive_issued_at_ns, directive_expires_at_ns, parent_directive_hash, budget_principal, budget_session_id, budget_cost FROM permit_directives WHERE permit = ?", (permit,)).fetchone()
            else:
                # Unmigrated legacy schema: no budget columns exist,
                # so every binding reads as carrying no budget facts.
                row = self._connection.execute("SELECT directive_id, directive_version, directive_hash, directive_issued_at_ns, directive_expires_at_ns, parent_directive_hash FROM permit_directives WHERE permit = ?", (permit,)).fetchone()
                if row is not None:
                    row = (row[0], row[1], row[2], row[3], row[4], row[5], None, None, None)
            budget_key: str | None = None
            budget_amount = 0
            budget_spent_before = 0
            lineage_entries: list[dict[str, Any]] = []
            lineage_debits: list[tuple[str, int]] = []
            if row is not None:
                binding = DirectivePermitBinding(row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[7], row[8])
                directive = self._connection.execute("SELECT directive_hash, revoked FROM directives WHERE directive_id = ? AND version = ?", (binding.directive_id, binding.version)).fetchone()
                if directive is None: status = "directive_not_authorized"
                elif directive[0] != binding.directive_hash: status = "directive_version_mismatch"
                elif directive[1] != 0: status = "directive_revoked"
                elif binding.parent_directive_hash is not None: status = self.directive_hash_status(binding.parent_directive_hash)
                else: status = "active"
                if status == "active" and not (binding.issued_at_ns <= timestamp_ns < binding.expires_at_ns): status = "directive_inactive"
                valid = valid and status == "active"
                payload.update(binding.audit_payload()); payload["directive_status"] = status
                # Cumulative disclosure budget (canonical PR #369
                # port): the decisive check is HERE, inside the same
                # BEGIN IMMEDIATE transaction that spends the permit
                # — an atomic check-and-debit, mirroring the
                # in-memory backend. The debits themselves land
                # below, only if the spend lands, in this same
                # transaction.
                #
                # Lineage (Codex P1(i) fix): every budgeted
                # ancestor's bucket is planned against the same
                # recorded facts and debited in this same
                # transaction, all-or-nothing — see the in-memory
                # backend for the full rationale.
                budget_failure: str | None = None
                facts = _binding_carries_budget_facts(binding)
                budget = None
                if self._has_budget_tables:
                    budget_row = self._connection.execute("SELECT ceiling, scope_json, session_reset FROM directive_budgets WHERE directive_id = ? AND version = ?", (binding.directive_id, binding.version)).fetchone()
                    if budget_row is not None:
                        budget = _budget_from_row(budget_row[0], budget_row[1], budget_row[2])
                        if budget is None:
                            budget_failure = "budget_policy_invalid"
                if budget is None and budget_failure is None and facts:
                    # Codex P1(ii) fix: the binding carries budget
                    # facts but no policy row is recorded for its
                    # directive (deleted row, partial restore). A
                    # malformed policy already fails closed; a
                    # missing one must too — never spend against a
                    # mandate the backend cannot read.
                    budget_failure = "budget_policy_missing"
                if budget is not None:
                    payload["budget_scope"] = list(budget.scope)
                    payload["budget_ceiling"] = budget.ceiling
                    failure, key = _budget_scope_key_for(budget, binding)
                    if failure is not None:
                        budget_failure = failure
                    else:
                        budget_key = key
                        budget_amount = binding.budget_cost
                        spent_row = self._connection.execute("SELECT spent FROM budget_spend WHERE scope_key = ?", (budget_key,)).fetchone()
                        budget_spent_before = spent_row[0] if spent_row is not None else 0
                        if isinstance(budget_spent_before, bool) or not isinstance(budget_spent_before, int) or budget_spent_before < 0:
                            # A corrupted ledger row is never
                            # guessed at: fail closed.
                            budget_key = None
                            budget_failure = "budget_ledger_invalid"
                        else:
                            payload["budget_amount"] = budget_amount
                            payload["budget_spent_before"] = budget_spent_before
                ancestors, lineage_complete = _budget_lineage_ancestors(
                    binding,
                    self._directive_identity_for_hash,
                    self._directive_parent_hash,
                )
                engaged = budget is not None or facts
                for ancestor_id, ancestor_version in ancestors:
                    ancestor_budget = None
                    if self._has_budget_tables:
                        ancestor_row = self._connection.execute("SELECT ceiling, scope_json, session_reset FROM directive_budgets WHERE directive_id = ? AND version = ?", (ancestor_id, ancestor_version)).fetchone()
                        if ancestor_row is None:
                            continue
                        engaged = True
                        ancestor_budget = _budget_from_row(ancestor_row[0], ancestor_row[1], ancestor_row[2])
                        if ancestor_budget is None:
                            if budget_failure is None:
                                budget_failure = "budget_policy_invalid"
                            continue
                    if ancestor_budget is None:
                        continue
                    engaged = True
                    if budget_failure is not None:
                        continue
                    failure, key = _budget_scope_key_for(
                        ancestor_budget,
                        binding,
                        directive_id=ancestor_id,
                        version=ancestor_version,
                    )
                    if failure is not None:
                        budget_failure = failure
                        continue
                    spent_row = self._connection.execute("SELECT spent FROM budget_spend WHERE scope_key = ?", (key,)).fetchone()
                    spent_before = spent_row[0] if spent_row is not None else 0
                    if isinstance(spent_before, bool) or not isinstance(spent_before, int) or spent_before < 0:
                        # A corrupted ledger row is never guessed
                        # at: fail closed, for an ancestor's bucket
                        # exactly as for the permit's own.
                        budget_failure = "budget_ledger_invalid"
                        continue
                    lineage_entries.append(
                        {
                            "directive_id": ancestor_id,
                            "directive_version": ancestor_version,
                            "budget_scope": list(ancestor_budget.scope),
                            "budget_ceiling": ancestor_budget.ceiling,
                            "budget_amount": binding.budget_cost,
                            "budget_spent_before": spent_before,
                        }
                    )
                    lineage_debits.append((key, spent_before))
                if not lineage_complete and engaged and budget_failure is None:
                    # A lineage that cannot be walked completely is
                    # never enforced partially: some ancestor above
                    # the break could carry a budget this consumption
                    # would silently escape.
                    budget_failure = "budget_lineage_unresolvable"
                if budget_failure is None:
                    if budget_key is not None and budget_spent_before + budget_amount > budget.ceiling:
                        budget_failure = "aggregate_budget_exceeded"
                    else:
                        for entry in lineage_entries:
                            if entry["budget_spent_before"] + entry["budget_amount"] > entry["budget_ceiling"]:
                                budget_failure = "aggregate_budget_exceeded"
                                break
                if lineage_entries:
                    payload["budget_lineage"] = lineage_entries
                if budget_failure is not None:
                    valid = False
                    payload["budget_status"] = budget_failure
                elif budget_key is not None:
                    payload["budget_status"] = "within_budget"
            if valid:
                cursor = self._connection.execute("UPDATE permits SET spent = 1 WHERE permit = ? AND intent_hash = ? AND spent = 0", (permit, intent_hash))
                valid = cursor.rowcount == 1
            if valid and budget_key is not None:
                self._connection.execute("INSERT INTO budget_spend (scope_key, spent) VALUES (?, ?) ON CONFLICT(scope_key) DO UPDATE SET spent = excluded.spent", (budget_key, budget_spent_before + budget_amount))
                payload["budget_spent"] = budget_spent_before + budget_amount
            if valid:
                # Lineage debits land in this same transaction, or
                # (when the consumption was refused above) none do.
                for entry, (key, spent_before) in zip(lineage_entries, lineage_debits):
                    total = spent_before + entry["budget_amount"]
                    self._connection.execute("INSERT INTO budget_spend (scope_key, spent) VALUES (?, ?) ON CONFLICT(scope_key) DO UPDATE SET spent = excluded.spent", (key, total))
                    entry["budget_spent"] = total
            self._append("permit_consumed" if valid else "permit_rejected", payload, timestamp_ns)
        return valid


    def lease_directive_budget_failure(self, binding: DirectivePermitBinding) -> str | None:
        """The SQLite mirror of the in-memory budget-lineage refusal.

        See ``InMemoryKernelState.lease_directive_budget_failure``:
        a stored aggregate budget on the binding's directive or any
        ancestor refuses lease issuance/consumption, and a lineage
        that cannot be walked to its root fails closed. A schema
        without the budget tables can hold no budgeted directive
        (activation under a budget requires a mutating open, which
        migrates), so it answers None exactly as before budgets.
        """

        if not self._has_budget_tables:
            return None
        if self._connection.execute(
            "SELECT 1 FROM directive_budgets WHERE directive_id = ? AND version = ?",
            (binding.directive_id, binding.version),
        ).fetchone():
            return "lease_directive_budget_unsupported"
        seen = {binding.directive_hash}
        parent_hash = binding.parent_directive_hash
        while parent_hash is not None:
            if parent_hash in seen:
                return "budget_lineage_unresolvable"
            seen.add(parent_hash)
            identity = self._directive_identity_for_hash(parent_hash)
            if identity is None:
                return "budget_lineage_unresolvable"
            if self._connection.execute(
                "SELECT 1 FROM directive_budgets WHERE directive_id = ? AND version = ?",
                identity,
            ).fetchone():
                return "lease_directive_budget_unsupported"
            if not self._directives_has_parent:
                return "budget_lineage_unresolvable"
            parent_hash = self._directive_parent_hash(identity[0], identity[1])
        return None

    def issue_lease(self, lease: str, intent_hash: str, issuance: LeaseIssuance, timestamp_ns: int, approval: ApprovalUse | None = None, decision_reason: str = "policy_satisfied") -> str | None:
        if not self._has_lease_table:
            # Fail loudly rather than record a lease this schema
            # cannot store (the budgeted-binding posture). Mutating
            # opens always create the table, so this is reachable
            # only on a read-only open misused for issuance.
            raise RuntimeError("leases table is missing; open with schema migration to issue leases")
        binding = issuance.binding
        with self._connection:
            self._connection.execute("BEGIN IMMEDIATE")
            # Preview ordering follows issue_permit: a replayed token
            # and the budget-lineage refusal are decided before any
            # approval is consumed, so a refused issuance leaves the
            # approval unspent and state unchanged.
            if self._connection.execute("SELECT 1 FROM leases WHERE lease = ?", (lease,)).fetchone():
                return "lease_token_replayed"
            budget_failure = self.lease_directive_budget_failure(binding)
            if budget_failure is not None:
                return budget_failure
            if approval is not None:
                replay = self._approval_replay_reason(approval.approval_id, approval.nonce)
                if replay: return replay
                if approval.ceremony_evidence_id is not None:
                    ceremony_replay = self.ceremony_replay_reason(approval.ceremony_evidence_id)
                    if ceremony_replay: return ceremony_replay
                self._connection.execute("INSERT INTO approvals (approval_id, nonce) VALUES (?, ?)", (approval.approval_id, approval.nonce))
            self._connection.execute(
                "INSERT INTO leases (lease, lease_digest, intent_hash, directive_id, directive_version, directive_hash, directive_issued_at_ns, directive_expires_at_ns, parent_directive_hash, expires_at_ns, max_commands, commands_used, sequence_floor, last_sequence, safe_fallback) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, NULL, ?)",
                (lease, issuance.lease_digest, intent_hash, binding.directive_id, binding.version, binding.directive_hash, binding.issued_at_ns, binding.expires_at_ns, binding.parent_directive_hash, issuance.expires_at_ns, issuance.max_commands, issuance.sequence_floor, issuance.safe_fallback),
            )
            events = []
            if approval is not None:
                events.append(("approval_verified", _approval_audit_payload(approval)))
            events.append(("lease_issued", {"intent_hash": intent_hash, "reason": decision_reason, **issuance.audit_payload()}))
            self._append_many(events, timestamp_ns)
        return None

    def consume_lease_command(self, lease: str, lease_digest: str, intent_hash: str, sequence: int, timestamp_ns: int) -> bool:
        # Mirrors the in-memory backend inside one BEGIN IMMEDIATE
        # transaction: directive status, stored expiry, the signed
        # sequence floor and monotonicity, and the command-budget
        # check-and-debit are atomic against the row the debit lands
        # on. The floor is enforced at this surface for the same
        # reason as in the in-memory backend (Codex P2 on PR #383).
        with self._connection:
            self._connection.execute("BEGIN IMMEDIATE")
            row = None
            if self._has_lease_table:
                row = self._connection.execute("SELECT lease_digest, intent_hash, directive_id, directive_version, directive_hash, directive_issued_at_ns, directive_expires_at_ns, parent_directive_hash, expires_at_ns, max_commands, commands_used, sequence_floor, last_sequence, safe_fallback FROM leases WHERE lease = ?", (lease,)).fetchone()
            payload: dict[str, Any] = {"lease_digest": lease_digest, "intent_hash": intent_hash, "sequence": sequence}
            reason: str | None = None
            safe_fallback: str | None = None
            commands_used = 0
            max_commands = 0
            if row is None:
                reason = "lease_not_issued"
            else:
                (row_digest, row_intent_hash, d_id, d_version, d_hash, d_issued, d_expires, d_parent, row_expiry, max_commands, commands_used, sequence_floor, last_sequence, safe_fallback) = row
                binding = DirectivePermitBinding(d_id, d_version, d_hash, d_issued, d_expires, d_parent)
                payload.update(binding.audit_payload())
                if row_digest != lease_digest or row_intent_hash != intent_hash:
                    reason = "lease_binding_mismatch"
                else:
                    directive = self._connection.execute("SELECT directive_hash, revoked FROM directives WHERE directive_id = ? AND version = ?", (d_id, d_version)).fetchone()
                    if directive is None: status = "directive_not_authorized"
                    elif directive[0] != d_hash: status = "directive_version_mismatch"
                    elif directive[1] != 0: status = "directive_revoked"
                    elif d_parent is not None: status = self.directive_hash_status(d_parent)
                    else: status = "active"
                    if status == "active" and not (d_issued <= timestamp_ns < d_expires): status = "directive_inactive"
                    payload["directive_status"] = status
                    if status != "active":
                        reason = status
                    elif (budget_failure := self.lease_directive_budget_failure(binding)) is not None:
                        # Preview #237 integration, re-checked inside
                        # this BEGIN IMMEDIATE transition: see the
                        # in-memory backend. No debit is taken.
                        reason = budget_failure
                        payload["lease_status"] = reason
                    elif timestamp_ns >= row_expiry:
                        reason = "lease_expired"
                        payload["lease_status"] = reason
                    elif sequence < sequence_floor:
                        reason = "lease_sequence_below_floor"
                        payload["lease_status"] = reason
                    elif last_sequence is not None and sequence <= last_sequence:
                        reason = "lease_replayed"
                        payload["lease_status"] = reason
                    elif commands_used >= max_commands:
                        reason = "lease_budget_exhausted"
                        payload["lease_status"] = reason
            if reason is None:
                cursor = self._connection.execute("UPDATE leases SET commands_used = commands_used + 1, last_sequence = ? WHERE lease = ?", (sequence, lease))
                if cursor.rowcount != 1:
                    reason = "lease_not_issued"
                    payload["reason"] = reason
                    self._append("lease_rejected", payload, timestamp_ns)
                    return False
                payload["commands_used"] = commands_used + 1
                payload["commands_remaining"] = max_commands - (commands_used + 1)
                self._append("lease_command_consumed", payload, timestamp_ns)
                return True
            payload["reason"] = reason
            events = [("lease_rejected", payload)]
            if reason in ("lease_expired", "lease_budget_exhausted") and safe_fallback is not None:
                # Spec §6 termination journaling, mirroring the
                # in-memory backend, in the same transaction.
                events.append((
                    "lease_fallback",
                    {"lease_digest": lease_digest, "intent_hash": intent_hash, "safe_fallback": safe_fallback, "cause": reason},
                ))
            self._append_many(events, timestamp_ns)
            return False

    def budget_spent(self, scope_key: str) -> int:
        if not self._has_budget_tables:
            return 0
        row = self._connection.execute("SELECT spent FROM budget_spend WHERE scope_key = ?", (scope_key,)).fetchone()
        if row is None or isinstance(row[0], bool) or not isinstance(row[0], int):
            return 0
        return row[0]

    def revalidate_consumed_permit(self, permit: str, intent_hash: str, timestamp_ns: int, *, policy_hash: str | None = None, issuer_hash: str | None = None) -> str:
        # Read-only re-check of the exact state consume_permit validated, under
        # the same BEGIN IMMEDIATE discipline, for the window between
        # consumption and execution. It appends nothing: callers record the
        # refusal or unknown outcome. A NULL expires_at_ns means no expiry
        # (load-bearing fork semantics); this re-check must not re-impose a
        # stricter expiry invariant.
        with self._connection:
            self._connection.execute("BEGIN IMMEDIATE")
            permit_row = self._connection.execute("SELECT intent_hash, spent, policy_hash, issued_at_ns, expires_at_ns, issuer_hash FROM permits WHERE permit = ?", (permit,)).fetchone()
            if permit_row is None:
                return "permit_not_found"
            if permit_row[0] != intent_hash:
                return "permit_intent_mismatch"
            if permit_row[1] != 1:
                return "permit_not_consumed"
            if policy_hash is not None:
                if permit_row[2] != policy_hash:
                    return "permit_policy_mismatch"
                if permit_row[5] != issuer_hash:
                    return "permit_issuer_mismatch"
            if permit_row[3] is not None:
                if type(timestamp_ns) is not int or timestamp_ns < permit_row[3]:
                    return "permit_not_yet_valid"
                if permit_row[4] is not None and timestamp_ns >= permit_row[4]:
                    return "permit_expired"
            row = self._connection.execute("SELECT directive_id, directive_version, directive_hash, directive_issued_at_ns, directive_expires_at_ns, parent_directive_hash FROM permit_directives WHERE permit = ?", (permit,)).fetchone()
            if row is not None:
                binding = DirectivePermitBinding(row[0], row[1], row[2], row[3], row[4], row[5])
                directive = self._connection.execute("SELECT directive_hash, revoked FROM directives WHERE directive_id = ? AND version = ?", (binding.directive_id, binding.version)).fetchone()
                if directive is None: status = "directive_not_authorized"
                elif directive[0] != binding.directive_hash: status = "directive_version_mismatch"
                elif directive[1] != 0: status = "directive_revoked"
                elif binding.parent_directive_hash is not None: status = self.directive_hash_status(binding.parent_directive_hash)
                else: status = "active"
                if status == "active" and not (binding.issued_at_ns <= timestamp_ns < binding.expires_at_ns): status = "directive_inactive"
                if status != "active":
                    return status
            return "valid"

    def activate_directive(self, directive, authority_evidence: dict[str, object], timestamp_ns: int) -> None:
        # Cumulative budget: same pre-mutation refusal as the
        # in-memory backend — a malformed policy writes nothing. A
        # budgeted directive also refuses a schema that cannot
        # record its policy (read-only open misused for activation;
        # mutating opens always migrate).
        budget = _directive_budget(directive)
        if budget is not None and not self._has_budget_tables:
            raise RuntimeError("directive_budgets table is absent; open with schema migration to activate budgeted directives")
        with self._connection:
            self._connection.execute("BEGIN IMMEDIATE")
            if self._connection.execute("SELECT 1 FROM directives WHERE directive_id=? AND version=?", (directive.directive_id, directive.version)).fetchone(): raise ValueError("directive version is immutable")
            parent_hash = getattr(directive, "parent_directive_hash", None)
            if parent_hash is not None:
                parent = self._connection.execute("SELECT revoked FROM directives WHERE directive_hash=?", (parent_hash,)).fetchone()
                if parent is None or parent[0] != 0:
                    raise ValueError("parent directive is not active for activation")
            if self._directives_has_parent:
                self._connection.execute("INSERT INTO directives (directive_id, version, directive_hash, parent_directive_hash) VALUES (?, ?, ?, ?)", (directive.directive_id, directive.version, directive.directive_hash, parent_hash))
            else:
                # Unmigrated legacy schema: no parent-link column
                # exists to record into (reachable only on a
                # read-only open misused for activation — mutating
                # opens always migrate).
                self._connection.execute("INSERT INTO directives (directive_id, version, directive_hash) VALUES (?, ?, ?)", (directive.directive_id, directive.version, directive.directive_hash))
            if budget is not None:
                self._connection.execute("INSERT INTO directive_budgets (directive_id, version, ceiling, scope_json, session_reset) VALUES (?, ?, ?, ?, ?)", (directive.directive_id, directive.version, budget.ceiling, _canonical(list(budget.scope)).decode(), 1 if budget.session_reset else 0))
            self._append("directive_activated", {"directive_id": directive.directive_id, "version": directive.version, "directive_hash": directive.directive_hash, "authority_evidence": authority_evidence}, timestamp_ns)

    def revoke_directive(self, directive_id: str, version: int, authority_evidence: dict[str, object], timestamp_ns: int) -> None:
        with self._connection:
            self._connection.execute("BEGIN IMMEDIATE")
            row = self._connection.execute("SELECT directive_hash FROM directives WHERE directive_id=? AND version=?", (directive_id, version)).fetchone()
            if row is None: raise ValueError("directive version not found")
            self._connection.execute("UPDATE directives SET revoked=1 WHERE directive_id=? AND version=?", (directive_id, version))
            self._append("directive_revoked", {"directive_id": directive_id, "version": version, "directive_hash": row[0], "authority_evidence": authority_evidence}, timestamp_ns)

    def directive_status(self, directive_id: str, version: int, directive_hash: str) -> str:
        row = self._connection.execute("SELECT directive_hash, revoked FROM directives WHERE directive_id=? AND version=?", (directive_id, version)).fetchone()
        if row is None: return "directive_not_authorized"
        if row[0] != directive_hash: return "directive_version_mismatch"
        return "directive_revoked" if row[1] else "active"

    def directive_hash_status(self, directive_hash: str) -> str:
        row = self._connection.execute("SELECT revoked FROM directives WHERE directive_hash=?", (directive_hash,)).fetchone()
        if row is None: return "directive_parent_not_authorized"
        return "directive_parent_revoked" if row[0] else "active"

    def _directive_identity_for_hash(self, directive_hash: str) -> tuple[str, int] | None:
        # The (directive_id, version) a stored hash belongs to, for
        # the budget lineage walk. A directive hash binds its own
        # identity fields, so at most one row can match.
        row = self._connection.execute("SELECT directive_id, version FROM directives WHERE directive_hash = ?", (directive_hash,)).fetchone()
        if row is None:
            return None
        return row[0], row[1]

    def _directive_parent_hash(self, directive_id: str, version: int) -> str | None:
        # The parent link recorded at activation, for the budget
        # lineage walk. A schema without the column (a legacy
        # database opened without migration) reports no link: the
        # walk ends there, which is exact for such a database
        # because it can hold no budgeted directive.
        if not self._directives_has_parent:
            return None
        row = self._connection.execute("SELECT parent_directive_hash FROM directives WHERE directive_id = ? AND version = ?", (directive_id, version)).fetchone()
        return row[0] if row is not None else None

    def append(self, event: str, payload: dict[str, Any], timestamp_ns: int) -> None:
        with self._connection:
            self._connection.execute("BEGIN IMMEDIATE"); self._append(event, payload, timestamp_ns)

    def append_grouped_batch(self, requests: list[dict[str, Any]],
                             timestamp_ns: int) -> list[dict[str, Any]]:
        """Append a group-commit batch in ONE BEGIN IMMEDIATE transaction.

        Each request: {"event", "payload", "dedupe_key",
        "payload_digest"}. Dedupe rows are written in the same
        transaction as their audit records, so an ack after commit
        and a later reconciliation by dedupe key always agree.
        Per-request outcomes, FIFO order: appended (sequence/hash),
        duplicate (original sequence/hash, nothing appended), or
        refused (dedupe key reused with a different payload digest).
        A store-level failure aborts the whole batch: no partial
        outcomes are returned and nothing is acked.
        """
        if not getattr(self, "_has_group_commit_dedupe", False):
            raise RuntimeError(
                "group_commit_dedupe table absent; open with migration enabled")
        outcomes: list[dict[str, Any] | None] = [None] * len(requests)
        with self._connection:
            self._connection.execute("BEGIN IMMEDIATE")
            fresh: list[int] = []
            seen_in_batch: dict[str, int] = {}
            for i, req in enumerate(requests):
                key = req["dedupe_key"]
                if key in seen_in_batch:
                    prior = seen_in_batch[key]
                    if requests[prior]["payload_digest"] == req["payload_digest"]:
                        outcomes[i] = {"status": "duplicate_of_batch",
                                       "prior_index": prior}
                    else:
                        outcomes[i] = {"status": "refused",
                                       "reason": "dedupe_key_payload_mismatch"}
                    continue
                seen_in_batch[key] = i
                row = self._connection.execute(
                    "SELECT payload_digest, sequence, hash FROM "
                    "group_commit_dedupe WHERE dedupe_key = ?",
                    (key,)).fetchone()
                if row is not None:
                    if row[0] == req["payload_digest"]:
                        outcomes[i] = {"status": "duplicate",
                                       "sequence": row[1], "hash": row[2]}
                    else:
                        outcomes[i] = {"status": "refused",
                                       "reason": "dedupe_key_payload_mismatch"}
                else:
                    fresh.append(i)
            if fresh:
                tip = self._connection.execute(
                    "SELECT COALESCE(MAX(sequence), 0) FROM audit"
                ).fetchone()[0]
                self._append_many(
                    [(requests[i]["event"], requests[i]["payload"])
                     for i in fresh], timestamp_ns)
                # Sequences are rowid-alias assignments inside this one
                # transaction: contiguous from the pre-batch tip.
                hashes = [r[0] for r in self._connection.execute(
                    "SELECT hash FROM audit WHERE sequence > ? "
                    "ORDER BY sequence", (tip,)).fetchall()]
                if len(hashes) != len(fresh):
                    raise RuntimeError("grouped append sequence mismatch")
                for offset, i in enumerate(fresh):
                    seq = tip + 1 + offset
                    self._connection.execute(
                        "INSERT INTO group_commit_dedupe VALUES (?, ?, ?, ?)",
                        (requests[i]["dedupe_key"],
                         requests[i]["payload_digest"], seq, hashes[offset]))
                    outcomes[i] = {"status": "appended", "sequence": seq,
                                   "hash": hashes[offset]}
            for i, outcome in enumerate(outcomes):
                if outcome is not None and outcome["status"] == "duplicate_of_batch":
                    prior = outcomes[outcome["prior_index"]]
                    if prior["status"] == "refused":
                        outcomes[i] = dict(prior)
                    else:
                        outcomes[i] = {"status": "duplicate",
                                       "sequence": prior["sequence"],
                                       "hash": prior["hash"]}
        return outcomes  # type: ignore[return-value]

    def group_commit_outcome(self, dedupe_key: str) -> dict[str, Any] | None:
        """Reconcile a dedupe key: original outcome or None if the
        request provably never committed."""
        if not getattr(self, "_has_group_commit_dedupe", False):
            return None
        row = self._connection.execute(
            "SELECT payload_digest, sequence, hash FROM "
            "group_commit_dedupe WHERE dedupe_key = ?",
            (dedupe_key,)).fetchone()
        if row is None:
            return None
        return {"status": "appended", "payload_digest": row[0],
                "sequence": row[1], "hash": row[2]}

    def _append_unique_scan(
        self, event: str, identity_field: str, identity_value: Any
    ) -> tuple[str, tuple[Any, ...]]:
        """The SELECT append_unique scans for its identity, or the old
        full-event scan when the pushdown cannot express this call.

        The pushdown filters by identity in SQL -- `json_extract`
        reads one field per row in C, and Python never parses a
        non-matching payload -- but it is only a filter: the caller
        still parses every returned row and re-checks the match in
        Python, so what a match means never changes.

        It applies only when all three hold:
        * `json_valid` exists (SQLite 3.38+; probed in __init__),
          because it is the only validity check that answers instead
          of raising on malformed input;
        * the identity can be expressed as a bound SQL parameter --
          see `_json_extract_filter_eligible` for the scalar,
          range, and encodability limits;
        * the field is a plain identifier, so the interpolated JSON
          path `$.<field>` is exactly the literal key `payload.get`
          reads, never a nested path or an injection.

        Otherwise the old scan runs, unchanged: a None identity (SQL
        `= NULL` never matches, while Python matches a missing or
        null field), a dict/list identity (unbindable), a >64-bit int
        or a lone-surrogate str (unbindable), or a dotted or quoted
        field all keep the Python semantics.

        The CASE is load-bearing. `json_extract` raises OperationalError
        on malformed JSON, which would replace the json.JSONDecodeError
        the scan must raise and would hide which row is bad; the CASE
        short-circuits, so a malformed row takes the ELSE branch and
        is returned for Python's json.loads to refuse loudly, exactly
        as before. There is no LIMIT and no early exit: every matching
        row is returned, so a later duplicate still raises ambiguous
        and a malformed row is never hidden by an earlier match.
        """
        if (
            getattr(self, "_json_valid_available", False)
            and _json_extract_filter_eligible(identity_field, identity_value)
        ):
            return (
                "SELECT payload_json FROM audit WHERE event = ? "
                "AND CASE WHEN json_valid(payload_json) "
                f"THEN json_extract(payload_json, '$.{identity_field}') = ? "
                "ELSE 1 END ORDER BY sequence",
                (event, identity_value),
            )
        return (
            "SELECT payload_json FROM audit WHERE event = ? ORDER BY sequence",
            (event,),
        )

    def _lookup_scan(
        self,
        events: Collection[str],
        filters: Mapping[str, Any],
        *,
        newest_first: bool,
        limit: int | None = None,
    ) -> tuple[str, tuple[Any, ...]]:
        """The SELECT the targeted lookups scan, or the old full-event
        scan when no filter can be pushed.

        Every pushdown-eligible filter entry becomes one more AND
        clause -- `json_extract` reads one field per row in C, and
        Python never parses a non-matching payload. Entries that are
        not eligible stay out of the SQL entirely and are checked in
        Python by `_payload_matches_filters`, which remains the final
        arbiter of a match for every filter, pushed or not. So the
        SQL filter only ever narrows which rows reach Python, never
        what a match means, and a lookup with no eligible filter is
        byte-for-byte the old scan.

        The CASE is load-bearing, exactly as in `_append_unique_scan`:
        `json_extract` raises OperationalError on malformed JSON,
        which would replace the json.JSONDecodeError the lookup must
        raise; the CASE short-circuits, so a malformed row takes the
        ELSE branch and is returned for Python's json.loads to refuse
        loudly, exactly as before.

        `limit` is for the first-match lookups only, and it applies
        only when every filter entry was pushed -- `len(clauses) ==
        len(filters)`. Then the SQL filter is exactly the Python
        predicate, so the first row LIMIT 1 yields is the first row
        the loop would have examined: a match returns, a malformed
        row raises, same as before. When any filter stays in Python
        (ineligible entry, or no `json_valid`), the loop must see
        every row: the first SQL row may fail an unpushed filter while
        an older row matches, so no LIMIT is emitted and the scan runs
        to the match, exactly as before. The LIMIT is load-bearing:
        measured on SQLite 3.45.1, a json_extract filter without
        LIMIT makes even the first fetchone evaluate the whole event
        (about 1 us per row -- 43 ms at 50,000), while LIMIT 1 stops
        at the first matching row (about 0.01 ms for a recent
        target). The all-matches lookup takes no limit and still
        scans the event; only a payload-content index would remove
        that.
        """
        placeholders = ", ".join("?" for _ in events)
        params: list[Any] = list(events)
        clauses: list[str] = []
        if getattr(self, "_json_valid_available", False):
            for field, value in filters.items():
                if _json_extract_filter_eligible(field, value):
                    clauses.append(
                        "CASE WHEN json_valid(payload_json) "
                        f"THEN json_extract(payload_json, '$.{field}') = ? "
                        "ELSE 1 END"
                    )
                    params.append(value)
        where = f"event IN ({placeholders})"
        if clauses:
            where += " AND " + " AND ".join(clauses)
        order = "ORDER BY sequence DESC" if newest_first else "ORDER BY sequence"
        sql = f"SELECT event, payload_json FROM audit WHERE {where} {order}"
        if limit is not None and len(clauses) == len(filters):
            sql += f" LIMIT {limit:d}"
        return (sql, tuple(params))

    def _append_unique_indexed(
        self, event: str, identity_field: str, identity_value: Any
    ) -> list[dict[str, Any]] | None:
        """Matching payloads via the identity index, or None when the
        indexed path cannot apply.

        Applies only when all four hold: the field is one of the
        indexed production fields, its index exists on this database
        (probed once at open), the value can be expressed as a bound
        SQL parameter (see `_json_extract_filter_eligible`), and
        `json_valid` exists. Otherwise the caller falls back to the
        pushdown scan, unchanged.

        Two queries, both index seeks. First the malformed probe:
        rows whose indexed value is NULL are either malformed,
        missing the field, or null in the field. Each is parsed: a
        malformed one raises, exactly as the full scan did -- the
        probe runs before the match query, so a malformed row raises
        even when a match exists, as the scan's no-early-exit rule
        requires. A missing/null field cannot match a non-null
        scalar identity, so it is skipped -- except the probe also
        collects matches, because the value may still match in
        Python where SQL's expression said NULL: a payload holding
        JSON Infinity, which json_valid rejects but json.loads
        accepts, would otherwise be missed by both queries and a
        duplicate would be appended. Then the match query seeks the
        value itself. The probe's rows and the match query's rows
        are disjoint (NULL versus equal to a non-null value), so no
        row is counted twice, and together they are exactly the rows
        the pushdown scan would have parsed -- the indexed path
        never parses more rows than the scan it replaces.
        """
        if identity_field not in _INDEXED_IDENTITY_FIELDS:
            return None
        if identity_field not in getattr(self, "_identity_indexes", set()):
            return None
        if not _json_extract_filter_eligible(identity_field, identity_value):
            return None
        expr = _identity_index_expr(identity_field)
        matches: list[dict[str, Any]] = []
        probe_sql = (
            "SELECT payload_json FROM audit WHERE event = ? "
            f"AND ({expr}) IS NULL ORDER BY sequence"
        )
        with closing(self._connection.execute(probe_sql, (event,))) as rows:
            for (encoded,) in rows:
                candidate = json.loads(str(encoded))
                if (
                    isinstance(candidate, dict)
                    and candidate.get(identity_field) == identity_value
                ):
                    matches.append(candidate)
        match_sql = (
            "SELECT payload_json FROM audit WHERE event = ? "
            f"AND ({expr}) = ? ORDER BY sequence"
        )
        with closing(
            self._connection.execute(match_sql, (event, identity_value))
        ) as rows:
            for (encoded,) in rows:
                candidate = json.loads(str(encoded))
                if isinstance(candidate, dict) and candidate.get(identity_field) == identity_value:
                    matches.append(candidate)
        return matches

    def append_unique(
        self,
        event: str,
        identity_field: str,
        identity_value: Any,
        payload: dict[str, Any],
        timestamp_ns: int,
        *,
        guard: Callable[[list[dict[str, Any]]], None] | None = None,
    ) -> dict[str, Any] | None:
        if not event or not identity_field or payload.get(identity_field) != identity_value:
            raise ValueError("unique audit identity invalid")
        with self._connection:
            self._connection.execute("BEGIN IMMEDIATE")
            # Same guard discipline as the in-memory backend: the
            # guard reads the chain inside this transaction, so a veto
            # (or any guarded condition) committed by another
            # connection before this transaction cannot slip between
            # the caller's pre-check and the append. A guard refusal
            # rolls the transaction back with nothing written.
            if guard is not None:
                guard(self.audit)
            # The indexed guard first: two index seeks when the field
            # has an identity index, else None and the pushdown scan
            # below runs unchanged. Either way the same `matches`
            # list feeds the ambiguity check and the replay return.
            matches = self._append_unique_indexed(event, identity_field, identity_value)
            if matches is None:
                sql, params = self._append_unique_scan(event, identity_field, identity_value)
                with closing(self._connection.execute(sql, params)) as rows:
                    # Stream raw rows within the same locked transaction. Still scan
                    # every row: later duplicates or malformed JSON must not be hidden.
                    # Close even on failure: a retained traceback must not hold a read lock.
                    # The Python predicate below stays the final arbiter of a
                    # match, so the SQL filter is purely an optimization: it
                    # only decides which rows reach this loop, never what a
                    # match means.
                    matches = []
                    for (encoded,) in rows:
                        candidate = json.loads(str(encoded))
                        if isinstance(candidate, dict) and candidate.get(identity_field) == identity_value:
                            matches.append(candidate)
            if len(matches) > 1:
                raise ValueError("unique audit identity ambiguous")
            if matches:
                return matches[0]
            self._append(event, payload, timestamp_ns)
            return None

    def find_audit_payload(
        self, events: Collection[str], key: str, value: Any
    ) -> tuple[str, dict[str, Any]] | None:
        """First audit record whose event is in `events` and whose dict
        payload has `payload[key] == value`, in chain order.

        A single SELECT over the matching events only: the chain is
        never materialized, so this stays fast at any chain length,
        where iterating `audit` cost ~10 ms at 1,000 records and
        ~616 ms at 50,000. One statement is atomic on its own, so no
        transaction wrapper is needed. Malformed JSON refuses loudly,
        as `append_unique` does -- a tampered chain fails closed
        rather than answering from it.
        """

        if not events:
            raise ValueError("audit event lookup requires at least one event")
        sql, params = self._lookup_scan(events, {key: value}, newest_first=False, limit=1)
        # Stream, don't fetchall: the loop returns at the first match,
        # so a match early in the chain must not wait for every later
        # row to be fetched first. A malformed row after the match is
        # never parsed, exactly as with fetchall -- the loop returned
        # before reaching it either way.
        with closing(self._connection.execute(sql, params)) as rows:
            for event, encoded in rows:
                payload = json.loads(str(encoded))
                if isinstance(payload, dict) and payload.get(key) == value:
                    return (event, payload)
        return None

    def find_latest_audit_payload(
        self, events: Collection[str], filters: Mapping[str, Any]
    ) -> tuple[str, dict[str, Any]] | None:
        """Newest audit record whose event is in `events` and whose dict
        payload matches every `filters` entry, in reverse chain order.

        A single SELECT over the matching events only, newest first:
        the chain is never materialized and the scan stops at the
        first match, so a recently locked target answers without
        parsing the rest of the chain. One statement is atomic on its
        own, so no transaction wrapper is needed. Malformed JSON
        refuses loudly, as `find_audit_payload` does -- a tampered
        chain fails closed rather than answering from it.
        """

        if not events:
            raise ValueError("audit event lookup requires at least one event")
        if not filters:
            raise ValueError("audit lookup requires at least one filter")
        sql, params = self._lookup_scan(events, filters, newest_first=True, limit=1)
        # Stream, don't fetchall: the loop returns at the first match,
        # so a recently locked target answers without fetching the
        # rest of the chain first -- that early exit is the point of
        # the newest-first order. A malformed row older than the match
        # is never parsed, exactly as with fetchall.
        with closing(self._connection.execute(sql, params)) as rows:
            for event, encoded in rows:
                payload = json.loads(str(encoded))
                if isinstance(payload, dict) and _payload_matches_filters(payload, filters):
                    return (event, payload)
        return None

    def find_audit_payloads(
        self, events: Collection[str], filters: Mapping[str, Any]
    ) -> list[tuple[str, dict[str, Any]]]:
        """Every audit record whose event is in `events` and whose dict
        payload matches every `filters` entry, in chain order.

        A single SELECT over the matching events only: the chain is
        never materialized. Callers that must count matches -- exactly
        one target lock for a hash, exactly one custody evidence
        record for a transition -- use this instead of materializing
        `audit` and filtering it. Malformed JSON refuses loudly, as
        `find_audit_payload` does.
        """

        if not events:
            raise ValueError("audit event lookup requires at least one event")
        if not filters:
            raise ValueError("audit lookup requires at least one filter")
        sql, params = self._lookup_scan(events, filters, newest_first=False)
        rows = self._connection.execute(sql, params).fetchall()
        found: list[tuple[str, dict[str, Any]]] = []
        for event, encoded in rows:
            payload = json.loads(str(encoded))
            if isinstance(payload, dict) and _payload_matches_filters(payload, filters):
                found.append((event, payload))
        return found

    def audit_event_payloads(self, event: str) -> list[dict[str, Any]]:
        """Payloads of every audit record with the given event, in chain order.

        A single SELECT over the matching events only: the chain is
        never materialized, so this stays fast at any chain length,
        where iterating `audit` cost ~10 ms at 1,000 records and
        ~567 ms at 50,000. One statement is atomic on its own, so no
        transaction wrapper is needed. Malformed JSON refuses loudly,
        as `append_unique` does -- a tampered chain fails closed
        rather than answering from it.
        """

        rows = self._connection.execute(
            "SELECT payload_json FROM audit WHERE event = ? ORDER BY sequence",
            (event,),
        ).fetchall()
        return [json.loads(str(encoded)) for (encoded,) in rows]

    def audit_tip(self) -> dict[str, Any] | None:
        """The last audit record, or None on an empty chain.

        One indexed row read: the chain is never materialized. The
        record shape is the same one `audit` returns (event, payload,
        previous_hash, timestamp_ns, hash, and signature when one
        exists). The tip is unverified on its own: callers that trust
        it verify the chain first, exactly as the `find_audit_payload`
        callers do.
        """

        columns = "event, payload_json, previous_hash, timestamp_ns, hash"
        if self._audit_has_signature:
            columns += ", signature"
        row = self._connection.execute(
            f"SELECT {columns} FROM audit ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return None
        record: dict[str, Any] = {
            "event": row[0],
            "payload": json.loads(str(row[1])),
            "previous_hash": row[2],
            "timestamp_ns": row[3],
            "hash": row[4],
        }
        if self._audit_has_signature and row[5] is not None:
            record["signature"] = row[5]
        return record

    def audit_count(self) -> int:
        """The number of audit records, without materializing the chain."""

        return self._connection.execute("SELECT COUNT(*) FROM audit").fetchone()[0]

    def _append(self, event: str, payload: dict[str, Any], timestamp_ns: int) -> None:
        self._append_many([(event, payload)], timestamp_ns)

    def _append_many(self, events: list[tuple[str, dict[str, Any]]], timestamp_ns: int) -> None:
        # Callers hold BEGIN IMMEDIATE. Keep the tip local to this transaction:
        # another connection may advance it immediately after we commit.
        if self.audit_signer is not None and not self._audit_has_signature:
            # A signer-configured backend must never silently append
            # unsigned records: the chain would then verify as unsigned
            # under a signer that expects every record signed.
            raise RuntimeError("audit signing is enabled but the state schema has no signature column")
        pre_snapshot = self.audit_verification_snapshot()
        previous = pre_snapshot[1]
        rows = []
        for event, payload in events:
            # Single serialization: the canonical payload bytes built for
            # the hash are the stored payload_json, not a second dump.
            record, payload_bytes = _audit_record_with_payload_bytes(
                previous, event, payload, timestamp_ns, signer=self.audit_signer
            )
            rows.append((event, payload_bytes.decode(), previous, timestamp_ns, record["hash"], record.get("signature")))
            previous = record["hash"]
        if self._audit_has_signature:
            self._connection.executemany(
                "INSERT INTO audit (event, payload_json, previous_hash, timestamp_ns, hash, signature) VALUES (?, ?, ?, ?, ?, ?)",
                rows,
            )
        else:
            # A pre-signature schema opened read-only: the insert
            # itself is refused by the connection, but keep the
            # statement valid against the columns that exist.
            self._connection.executemany(
                "INSERT INTO audit (event, payload_json, previous_hash, timestamp_ns, hash) VALUES (?, ?, ?, ?, ?)",
                [row[:5] for row in rows],
            )
        # The appended records are hash-chained by construction, so a
        # verified prefix that still matches the fingerprint taken
        # before this batch extends over it without re-reading the
        # chain. The full fingerprint is compared, not just the
        # length: a SQL write that landed between the verification
        # and this batch moves total_changes or data_version, so it
        # blocks the advance and the next check falls back to full
        # verification. The batch must also be well-formed -- a
        # malformed record appended through the backend is refused
        # by verification, so it must never extend a verified prefix.
        # The snapshot is taken after the inserts, so it already
        # includes this batch's writes.
        if (
            self._verified_audit is not None
            and self._verified_audit == pre_snapshot
            and type(timestamp_ns) is int
            and all(
                type(event) is str and isinstance(payload, dict)
                for event, payload in events
            )
        ):
            self._verified_audit = self.audit_verification_snapshot()

    def close(self) -> None:
        if not self._closed:
            self._connection.close()
            self._closed = True

    def __enter__(self) -> "SQLiteKernelState":
        if self._closed:
            raise sqlite3.ProgrammingError("kernel state is closed")
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        # Closing rolls back pending work; cleanup must never authorize a commit.
        self.close()


def capture_recovery_pin(path: str | PathLike[str]) -> str:
    """Run the required operator pin-capture step; see docs/RECOVERY_PIN_OPERATOR_STEP.md.

    Opens the state (ordinary construction verifies the audit head and schema),
    verifies the full hash linkage of the audit chain, then captures the pin.
    The pin is returned, never written anywhere: retaining it is the trusted
    operator's job, and it must live independently of the state file and its
    backups. Deliberately no store is created here — a pin persisted alongside
    state would roll back with the file it is meant to detect, which is
    exactly the co-rollback the recovery docstring warns about.

    Call only with writers quiesced. Every subsequent canonical write
    invalidates the pin, so capture it fresh at each backup. Refuses a broken
    audit chain instead of pinning it.
    """
    state = SQLiteKernelState(path)
    try:
        previous = "0" * 64
        for record in state.audit:
            # The signature is a sibling of ``hash``, excluded from the
            # hashed body: recomputation must exclude it too, or a
            # signed chain fails closed spuriously at pin capture.
            body = {key: value for key, value in record.items() if key not in ("hash", "signature")}
            if (record["previous_hash"] != previous
                    or record["hash"] != _audit_record(body["previous_hash"], body["event"],
                                                       body["payload"], body["timestamp_ns"])["hash"]):
                raise StateRecoveryError("recovery pin capture refused: audit chain invalid")
            previous = record["hash"]
        return state.recovery_checkpoint()
    finally:
        state.close()
