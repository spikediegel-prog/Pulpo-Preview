"""Signer conformance harness: re-runnable refusal evidence.

Mike's doctrine (2026-12-17): integrating the enterprise's existing
verification is the best solution instead of making our own -- and
the claim has to be evidence a third party can re-run, not a claim
they have to trust. This harness is that evidence for the signer
stack adopted in #248/#255/#256/#257/#258: a negative-case battery
per adapter class where every case expects a specific REFUSED or
UNKNOWN -- never a pass -- plus a positive control per class proving
the harness is not just refusing everything.

Verdict discipline, same as the four checks: invalid / out-of-bounds
/ expired / revoked reads REFUSED; unknown / unavailable / malformed
reads UNKNOWN. A case whose actual verdict differs from its expected
verdict FAILs its class. A class with no runnable cases (for example
the cryptography extra is absent) reads UNKNOWN, never PASS. A class
cannot PASS without its positive control passing.

Fixtures are ephemeral and in-memory (or in a temporary directory
for the durable stores): keys, certificates, authenticators, codes,
and tokens are generated per run, never committed, never real
credentials, and never appear in the report. The report carries
case ids, plain descriptions, expected/actual verdicts, and refusal
reasons only -- no secrets, codes, signatures, or private material.

Boundaries, stated in every report: this proves the refusal
behaviour of this code against synthetic fixtures. It is not live
proof -- no live CA/OCSP/HSM/IdP/phone ceremony, mock-shape classes
labelled as mock, Beta latency UNKNOWN -- and it is not production
readiness or canonical adoption. Enrollment consults this harness:
a class reading FAIL or UNKNOWN blocks durable enrollment of that
kind (see check_enrollment_gate); the gate can only refuse, never
widen, and disabling it is explicit and named.
"""

from __future__ import annotations

import base64
import dataclasses
import datetime
import hashlib
import json
import secrets as _secrets
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from .signer_adapters import (
    OK, REFUSED, UNKNOWN, Bounds, CallbackAdapter, LocalEd25519Adapter,
    SignedAct, SignerRegistry,
    cloud_kms_adapter, enroll_webauthn_credential, mock_kms_adapter,
)

SCHEMA = "pulpo.signer-conformance.v1"

PASS = "PASS"
PASS_WITH_BOUNDARIES = "PASS_WITH_BOUNDARIES"
FAIL = "FAIL"
# UNKNOWN imported from signer_adapters; same string, same meaning.

GAP_NOTE = (
    "ephemeral synthetic fixtures only; no live CA/OCSP/HSM/IdP/"
    "phone ceremony; mock-shape classes labelled mock and never "
    "live proof; Beta latency UNKNOWN; proves refusal behaviour of "
    "this code, not production readiness or canonical adoption"
)

# Fixed clock for every fixture: deterministic cases, no wall-clock
# flake at window edges.
NOW_DT = datetime.datetime(2026, 12, 17, 12, 0,
                           tzinfo=datetime.timezone.utc)
NOW_S = NOW_DT.timestamp()
NOW_NS = int(NOW_S * 1_000_000_000)
DAY = datetime.timedelta(days=1)
BOUNDS = Bounds(verbs=("append",), target_prefixes=("audit/",),
                max_amount=100.0, envelope_hash="conformance-env")
ACT = {"verb": "append", "target": "audit/chain", "amount": 5}
GENERATION = 3


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True,
                      separators=(",", ":")).encode()


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _have_crypto() -> bool:
    try:
        import cryptography  # noqa: F401
        return True
    except ImportError:
        return False


# ------------------------------------------------------------------ cases

@dataclass(frozen=True)
class ConformanceCase:
    """One battery case. `run` returns (actual, reason)."""

    case_id: str
    adapter_class: str
    description: str
    expected: str  # PASS | REFUSED | UNKNOWN
    run: Callable[[], tuple]
    control: bool = False
    boundary: Optional[str] = None


@dataclass(frozen=True)
class ClassSpec:
    name: str
    boundary: Optional[str]
    requires_crypto: bool
    build_cases: Callable[[], list]


def _from_verdict(verdict) -> tuple:
    status = verdict.status
    return (PASS if status == OK else status), verdict.reason


def _from_verify(result, reason="verify") -> tuple:
    if result is True:
        return PASS, reason
    if result is False:
        return REFUSED, reason
    return UNKNOWN, reason


def _from_call(fn) -> tuple:
    """Run an enrollment/verify call; map refusal exceptions.

    FAIL verdicts on the store/step-up/portal errors are refusals;
    UNKNOWN verdicts stay UNKNOWN. Plain ValueError is a refusal at
    the door (registration/enrollment). Success reads PASS.
    """
    try:
        result = fn()
    except Exception as exc:
        verdict = getattr(exc, "verdict", None)
        reason = getattr(exc, "reason", None) or str(exc)
        if verdict == UNKNOWN:
            return UNKNOWN, reason
        if verdict in (FAIL, REFUSED) or isinstance(exc, ValueError):
            return REFUSED, reason
        return UNKNOWN, f"unexpected {type(exc).__name__}: {reason}"
    if isinstance(result, tuple) and len(result) == 2 \
            and result[0] in (True, False, None):
        # enrollment_check()-style (ok, reason)
        return _from_verify(result[0], str(result[1]))
    if isinstance(result, dict) and "verdict" in result:
        verdict = result["verdict"]
        if verdict in (PASS, PASS_WITH_BOUNDARIES):
            return PASS, str(result.get("detail") or verdict)
        return verdict, str(result.get("detail") or verdict)
    return PASS, "ok"


def _signed_act(*, signer_id, adapter_kind, key_id, sign,
                act=None, bounds=BOUNDS, generation=GENERATION,
                issued_at_ns=NOW_NS - 10 ** 9,
                expires_at_ns=NOW_NS + 10 ** 12) -> SignedAct:
    unsigned = SignedAct(
        act=dict(ACT if act is None else act), signer_id=signer_id,
        adapter_kind=adapter_kind, key_id=key_id, bounds=bounds,
        issued_at_ns=issued_at_ns, expires_at_ns=expires_at_ns,
        generation=generation, signature="00")
    return dataclasses.replace(
        unsigned, signature=sign(unsigned.payload()))


def _registry_case(adapter, *, signer_id="svc-1", sign, **act_kw):
    registry = SignerRegistry()
    registry.register(signer_id, adapter, BOUNDS)
    signed = _signed_act(signer_id=signer_id, adapter_kind=adapter.kind,
                         key_id=adapter.key_id, sign=sign, **act_kw)
    return _from_verdict(registry.verify_act(
        signed, current_generation=GENERATION, now_ns=NOW_NS))


# --- ephemeral Ed25519 fixture signing (RFC 8032, in-memory only) -----
# The seed is generated per run and never leaves the process or the
# report. Signing here exists only so fixtures can present valid and
# substituted signatures to the verify-only adapters.

def _ed25519_keypair():
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey)
        key = Ed25519PrivateKey.generate()
        seed = key.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption())
        public = key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw)
        return seed, public
    except ImportError:
        pass
    from .signer_adapters import _B, _encode_point, _scalarmult
    seed = _secrets.token_bytes(32)
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= (1 << 254)
    public = _encode_point(_scalarmult(_B, scalar))
    return seed, public


def _ed25519_sign(seed: bytes, payload: bytes) -> str:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey)
        return Ed25519PrivateKey.from_private_bytes(
            seed).sign(payload).hex()
    except ImportError:
        pass
    from .signer_adapters import _B, _L, _encode_point, _hint, _scalarmult
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= (1 << 254)
    public = _encode_point(_scalarmult(_B, scalar))
    nonce = _hint(digest[32:] + payload) % _L
    point_r = _encode_point(_scalarmult(_B, nonce))
    challenge = _hint(point_r + public + payload) % _L
    s_value = (nonce + challenge * scalar) % _L
    return (point_r + s_value.to_bytes(32, "little")).hex()


# ------------------------------------------------------------------ runner

def run_cases(cases, *, class_boundaries=None) -> dict:
    """Run an explicit case list; the core every entry point shares."""
    class_boundaries = class_boundaries or {}
    by_class: dict = {}
    for case in cases:
        by_class.setdefault(case.adapter_class, []).append(case)
    classes = {}
    for name in sorted(set(by_class) | set(class_boundaries)):
        class_cases = by_class.get(name, [])
        results = []
        for case in class_cases:
            try:
                actual, reason = case.run()
            except Exception as exc:  # harness bug must read FAIL
                actual, reason = FAIL, (
                    f"harness case raised {type(exc).__name__}: {exc}")
            results.append({
                "case_id": case.case_id,
                "description": case.description,
                "expected": case.expected,
                "actual": actual,
                "passed": actual == case.expected,
                "control": case.control,
                "reason": str(reason)[:300],
                **({"boundary": case.boundary} if case.boundary
                   else {}),
            })
        controls = [r for r in results if r["control"]]
        if not results or not controls:
            verdict = UNKNOWN
        elif any(not r["passed"] for r in results):
            verdict = FAIL
        elif class_boundaries.get(name):
            verdict = PASS_WITH_BOUNDARIES
        else:
            verdict = PASS
        classes[name] = {
            "verdict": verdict,
            "boundary": class_boundaries.get(name),
            "cases_run": len(results),
            "cases_passed": sum(1 for r in results if r["passed"]),
            "positive_controls": len(controls),
            "cases": results,
        }
    verdicts = [c["verdict"] for c in classes.values()]
    if FAIL in verdicts:
        overall = FAIL
    elif UNKNOWN in verdicts or not verdicts:
        overall = UNKNOWN
    elif PASS_WITH_BOUNDARIES in verdicts:
        overall = PASS_WITH_BOUNDARIES
    else:
        overall = PASS
    report = {
        "schema": SCHEMA,
        "verdict": overall,
        "fixture_clock": NOW_DT.isoformat(),
        "classes": classes,
        "gap_note": GAP_NOTE,
    }
    report["report_hash"] = hashlib.sha256(_canonical({
        name: {"verdict": c["verdict"],
               "cases": [(r["case_id"], r["expected"], r["actual"],
                          r["passed"]) for r in c["cases"]]}
        for name, c in classes.items()})).hexdigest()
    return report


def class_specs() -> dict:
    """The full battery registry, keyed by adapter class."""
    specs = [
        ClassSpec(
            "local_ed25519",
            "ephemeral fixture keys; sealed-store custody is the "
            "caller's, not exercised here",
            False, _ed25519_cases),
        ClassSpec(
            "x509_certificate",
            "ephemeral in-memory test CA; no live CA/OCSP call",
            True, _x509_cases),
        ClassSpec(
            "webauthn_passkey",
            "synthetic authenticator (EdDSA fixture); UV proves "
            "biometric-or-PIN unlock, not which; no live ceremony",
            True, _webauthn_cases),
        ClassSpec(
            "totp_stepup",
            "synthetic authenticator codes; TOTP is a shared "
            "secret with no exact-act binding; sealing key local",
            True, _totp_cases),
        ClassSpec(
            "idp_mfa_stepup",
            "synthetic IdP tokens vs pinned JWKS; no live "
            "Entra/Okta/Google call",
            True, _idp_cases),
        ClassSpec(
            "durable_enrollment_store",
            "temporary-directory store; local file store is "
            "tamper-evident against its pin, not HSM-backed",
            True, _enrollment_store_cases),
        ClassSpec(
            "captive_portal_session",
            "portal logic only; no setup network, no phone "
            "portal pop, deployment wires the network",
            False, _portal_cases),
        ClassSpec(
            "ad_identity",
            "synthetic mock directory; read-only identity source, "
            "no live AD instance, live proof UNKNOWN; CRL cases "
            "use ephemeral test CA",
            True, _ad_cases),
        ClassSpec(
            "identity_lifecycle",
            "subject-binding + authority-chain examination "
            "2026-12-17; synthetic operators, mock KMS signer for "
            "kernel seam; signer lane flag-off by default in "
            "deployment (wired only when deployment opts in); "
            "Beta evidence is not production evidence",
            True, _identity_lifecycle_cases),
        ClassSpec(
            "deployment_config",
            "config shape only; assembled deployment is not live "
            "enterprise proof, ISO, or canonical adoption",
            False, _deployment_cases),
        ClassSpec(
            "signed_act_provider",
            "verify-only intake; ephemeral fixture signer presents "
            "acts signed outside the provider; no live CA/HSM/KMS "
            "ceremony, provider never signs or holds private keys",
            True, _signed_act_cases),
        ClassSpec(
            "deployment_callback_kms_pkcs11_workload",
            "MOCK-SHAPE ONLY: callback/KMS/PKCS#11/workload "
            "verifiers are deployment-constructed; live provider "
            "proof is UNKNOWN and never claimed here",
            False, _callback_cases),
    ]
    return {spec.name: spec for spec in specs}


def run_all(classes=None, *, crypto_available=None) -> dict:
    """Run the battery. `classes` limits to named adapter classes."""
    specs = class_specs()
    if classes:
        unknown = [c for c in classes if c not in specs]
        if unknown:
            raise ValueError(
                f"unknown conformance class(es): {unknown}; "
                f"known: {sorted(specs)}")
        specs = {name: specs[name] for name in classes}
    have_crypto = _have_crypto() if crypto_available is None \
        else crypto_available
    cases = []
    boundaries = {}
    for name, spec in specs.items():
        boundaries[name] = spec.boundary
        if spec.requires_crypto and not have_crypto:
            boundaries[name] = (
                "cryptography extra absent: class not runnable, "
                "reads UNKNOWN, never PASS. " + (spec.boundary or ""))
            continue
        cases.extend(spec.build_cases())
    return run_cases(cases, class_boundaries=boundaries)


def render_report(report: dict) -> str:
    lines = [
        f"{report['verdict']}: signer conformance "
        f"({report['schema']}, fixture clock "
        f"{report['fixture_clock']})",
        f"report_hash: {report['report_hash']}",
    ]
    for name, entry in report["classes"].items():
        lines.append(
            f"- {name}: {entry['verdict']} "
            f"({entry['cases_passed']}/{entry['cases_run']} cases, "
            f"{entry['positive_controls']} positive control(s))")
        for case in entry["cases"]:
            mark = "ok " if case["passed"] else "BAD"
            control = " [control]" if case["control"] else ""
            lines.append(
                f"  [{mark}] {case['case_id']}{control}: "
                f"expected {case['expected']}, got {case['actual']}"
                f" -- {case['description']}")
            if not case["passed"]:
                lines.append(f"        reason: {case['reason']}")
        if entry.get("boundary"):
            lines.append(f"  boundary: {entry['boundary']}")
    lines.append(f"gap: {report['gap_note']}")
    return "\n".join(lines)


# ------------------------------------------------------- enrollment gate

# Durable enrollment kinds map onto conformance classes. Step-up and
# portal classes gate their own surfaces by the same verdict rule;
# they are not signer kinds and never enroll as signers.
ENROLLMENT_CLASS_BY_KIND = {
    "local_ed25519": "local_ed25519",
    "x509_certificate": "x509_certificate",
    "webauthn_passkey": "webauthn_passkey",
}

_GATE_CACHE: dict = {}
_GATE_LOCK = threading.Lock()


def class_verdict(adapter_class: str, *, use_cache: bool = True) -> str:
    """Verdict for one class, cached per process for the gate."""
    if use_cache:
        with _GATE_LOCK:
            if adapter_class in _GATE_CACHE:
                return _GATE_CACHE[adapter_class]
    report = run_all(classes=[adapter_class])
    verdict = report["classes"][adapter_class]["verdict"]
    if use_cache:
        with _GATE_LOCK:
            _GATE_CACHE[adapter_class] = verdict
    return verdict


def check_enrollment_gate(kind: str, *, verdict_provider=None) -> dict:
    """Enrollment gate: FAIL/UNKNOWN blocks, PASS* allows.

    Narrow-only: this can refuse an enrollment, never widen one.
    `verdict_provider` is injectable for tests and the harness's own
    gate cases; production reads the cached battery verdict.
    """
    adapter_class = ENROLLMENT_CLASS_BY_KIND.get(kind)
    if adapter_class is None:
        return {"allowed": False, "verdict": UNKNOWN,
                "adapter_class": None,
                "reason": f"no conformance class for kind {kind!r}; "
                          "enrollment blocked (UNKNOWN)"}
    provider = verdict_provider or class_verdict
    verdict = provider(adapter_class)
    allowed = verdict in (PASS, PASS_WITH_BOUNDARIES)
    return {
        "allowed": allowed,
        "verdict": verdict,
        "adapter_class": adapter_class,
        "reason": (
            f"conformance class {adapter_class} reads {verdict}; "
            + ("enrollment may proceed" if allowed else
               "enrollment blocked until the class reads PASS or "
               "PASS_WITH_BOUNDARIES (run: pulpo signers "
               "conformance)")),
    }


# ------------------------------------------------------- local_ed25519

def _ed25519_cases() -> list:
    seed, public = _ed25519_keypair()
    other_seed, _ = _ed25519_keypair()
    adapter = LocalEd25519Adapter(key_id="k1", public_key=public)
    sign = lambda payload: _ed25519_sign(seed, payload)
    cls = "local_ed25519"

    def case(case_id, description, expected, run, control=False):
        return ConformanceCase(case_id, cls, description, expected,
                               run, control=control)

    def registry_with(act_kw=None, signer_id="svc-1", **kw):
        return lambda: _registry_case(
            adapter, signer_id=signer_id, sign=sign,
            **(act_kw or {}), **kw)

    wider = Bounds(verbs=("append", "delete"),
                   target_prefixes=("audit/",), max_amount=100.0,
                   envelope_hash="conformance-env")
    return [
        case("ed25519.positive-control",
             "enrolled key signs an in-bounds act: accepted",
             PASS, registry_with(), control=True),
        case("ed25519.unknown-signer",
             "act from a signer that was never enrolled: UNKNOWN, "
             "never a guess",
             UNKNOWN,
             lambda: _from_verdict(_registry_unknown_signer(
                 adapter, sign))),
        case("ed25519.unknown-adapter-kind",
             "registering an adapter of an unknown kind refuses",
             REFUSED, lambda: _from_call(lambda: _register_unknown())),
        case("ed25519.wrong-key",
             "signature from a different key than the pinned one "
             "refuses",
             REFUSED,
             lambda: _registry_case(
                 adapter,
                 sign=lambda p: _ed25519_sign(other_seed, p))),
        case("ed25519.invalid-signature",
             "garbage signature bytes refuse",
             REFUSED,
             lambda: _registry_case(adapter, sign=lambda p: "ab" * 64)),
        case("ed25519.substituted-signature",
             "valid signature over a different act, replayed onto "
             "this act, refuses",
             REFUSED,
             lambda: _substituted_signature(adapter, sign)),
        case("ed25519.cross-target-substitution",
             "act signed for audit/other presented as audit/chain "
             "refuses (signature binds the exact target)",
             REFUSED,
             lambda: _cross_target(adapter, sign)),
        case("ed25519.out-of-bounds-verb",
             "valid signature, verb outside signed bounds: refused",
             REFUSED,
             registry_with({"act": {"verb": "delete",
                                    "target": "audit/chain",
                                    "amount": 5}})),
        case("ed25519.out-of-bounds-target",
             "valid signature, target outside signed prefixes: "
             "refused",
             REFUSED,
             registry_with({"act": {"verb": "append",
                                    "target": "policy/chain",
                                    "amount": 5}})),
        case("ed25519.out-of-bounds-amount",
             "valid signature, amount over the signed cap: refused",
             REFUSED,
             registry_with({"act": {"verb": "append",
                                    "target": "audit/chain",
                                    "amount": 101}})),
        case("ed25519.bounds-substitution",
             "act carrying wider bounds than registered refuses, "
             "even correctly signed",
             REFUSED, registry_with({"bounds": wider})),
        case("ed25519.key-binding-mismatch",
             "act naming a different key id than pinned refuses",
             REFUSED,
             lambda: _key_binding_mismatch(adapter, sign)),
        case("ed25519.expired",
             "expired act refuses, valid signature or not",
             REFUSED,
             registry_with({"expires_at_ns": NOW_NS})),
        case("ed25519.not-yet-valid",
             "act before its validity window refuses",
             REFUSED,
             registry_with({"issued_at_ns": NOW_NS + 10 ** 9,
                            "expires_at_ns": NOW_NS + 10 ** 12})),
        case("ed25519.revoked-generation",
             "act signed under an older revocation generation "
             "refuses; no grandfathering",
             REFUSED, registry_with({"generation": GENERATION - 1})),
        case("ed25519.future-generation",
             "act from a future generation reads UNKNOWN",
             UNKNOWN, registry_with({"generation": GENERATION + 1})),
        case("ed25519.malformed-act",
             "act with no verb reads UNKNOWN, never a grant",
             UNKNOWN,
             registry_with({"act": {"target": "audit/chain"}})),
        case("ed25519.duplicate-registration",
             "registering the same signer twice refuses; a "
             "substituted adapter never replaces a pinned signer",
             REFUSED, lambda: _from_call(
                 lambda: _duplicate_registration(adapter))),
    ]


def _registry_unknown_signer(adapter, sign):
    registry = SignerRegistry()
    registry.register("svc-1", adapter, BOUNDS)
    signed = _signed_act(signer_id="svc-unknown",
                         adapter_kind=adapter.kind,
                         key_id=adapter.key_id, sign=sign)
    return registry.verify_act(signed, current_generation=GENERATION,
                               now_ns=NOW_NS)


def _register_unknown():
    class Bogus:
        kind = "carrier_pigeon"
        key_id = "k1"
        key_fingerprint = "0" * 64

        def verify(self, payload, signature):
            return True

    SignerRegistry().register("svc-1", Bogus(), BOUNDS)


def _duplicate_registration(adapter):
    registry = SignerRegistry()
    registry.register("svc-1", adapter, BOUNDS)
    registry.register("svc-1", adapter, BOUNDS)


def _substituted_signature(adapter, sign):
    registry = SignerRegistry()
    registry.register("svc-1", adapter, BOUNDS)
    other = _signed_act(
        signer_id="svc-1", adapter_kind=adapter.kind,
        key_id=adapter.key_id, sign=sign,
        act={"verb": "append", "target": "audit/chain", "amount": 99})
    signed = _signed_act(signer_id="svc-1", adapter_kind=adapter.kind,
                         key_id=adapter.key_id,
                         sign=lambda p: other.signature)
    return _from_verdict(registry.verify_act(
        signed, current_generation=GENERATION, now_ns=NOW_NS))


def _cross_target(adapter, sign):
    registry = SignerRegistry()
    registry.register("svc-1", adapter, BOUNDS)
    other = _signed_act(
        signer_id="svc-1", adapter_kind=adapter.kind,
        key_id=adapter.key_id, sign=sign,
        act={"verb": "append", "target": "audit/other", "amount": 5})
    signed = _signed_act(signer_id="svc-1", adapter_kind=adapter.kind,
                         key_id=adapter.key_id,
                         sign=lambda p: other.signature)
    return _from_verdict(registry.verify_act(
        signed, current_generation=GENERATION, now_ns=NOW_NS))


def _key_binding_mismatch(adapter, sign):
    registry = SignerRegistry()
    registry.register("svc-1", adapter, BOUNDS)
    signed = _signed_act(signer_id="svc-1", adapter_kind=adapter.kind,
                         key_id="some-other-key", sign=sign)
    return _from_verdict(registry.verify_act(
        signed, current_generation=GENERATION, now_ns=NOW_NS))


# ------------------------------------------- callback / KMS / PKCS#11 mock

def _callback_cases() -> list:
    cls = "deployment_callback_kms_pkcs11_workload"
    mock_boundary = ("mock-shape only; live provider proof UNKNOWN")

    def case(case_id, description, expected, run, control=False):
        return ConformanceCase(case_id, cls, description, expected,
                               run, control=control,
                               boundary=mock_boundary)

    def with_verifier(verifier, *, mock=False):
        def run():
            registry = SignerRegistry()
            adapter = (mock_kms_adapter if mock else cloud_kms_adapter)(
                provider="aws", key_id="k1",
                key_resource="arn:conformance:key", verifier=verifier)
            registry.register("svc-1", adapter, BOUNDS, mock=mock)
            signed = _signed_act(signer_id="svc-1",
                                 adapter_kind=adapter.kind,
                                 key_id="k1", sign=lambda p: "ab" * 32)
            verdict = registry.verify_act(
                signed, current_generation=GENERATION, now_ns=NOW_NS)
            actual, reason = _from_verdict(verdict)
            if mock and verdict.evidence.get("mock") is not True:
                return FAIL, "mock evidence flag missing"
            return actual, reason
        return run

    def boom(payload, signature):
        raise ConnectionError("provider unreachable (fixture)")

    return [
        case("callback.positive-control-mock",
             "mock KMS verifier accepts and evidence is labelled "
             "mock, never live proof",
             PASS, with_verifier(lambda p, s: True, mock=True),
             control=True),
        case("callback.invalid-signature",
             "provider verifier says invalid: refused",
             REFUSED, with_verifier(lambda p, s: False)),
        case("callback.provider-unavailable",
             "provider verifier unavailable: UNKNOWN, never a grant",
             UNKNOWN, with_verifier(lambda p, s: None)),
        case("callback.provider-exception",
             "provider verifier raises (outage): UNKNOWN",
             UNKNOWN, with_verifier(boom)),
        case("callback.impersonation-refused",
             "a callback cannot impersonate local_ed25519 or "
             "x509_certificate, which have real verifiers",
             REFUSED, lambda: _from_call(lambda: CallbackAdapter(
                 kind="local_ed25519", key_id="k1",
                 key_fingerprint="0" * 64,
                 verifier=lambda p, s: True))),
    ]


# ------------------------------------------------------- x509_certificate

IDENTITY = "spiffe://conformance.example/svc-1"


class _TestCa:
    """Ephemeral in-memory CA fixture. Keys never leave the process."""

    def __init__(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        self.x509 = x509
        self.hashes = hashes
        self.rsa = rsa
        self.NameOID = NameOID
        self.ca, self.ca_key = self._make_ca("Conformance CA", 1000)
        self.other_ca, self.other_ca_key = self._make_ca(
            "Other CA", 1001)
        self.leaf, self.leaf_key = self._make_leaf(
            self.ca, self.ca_key, serial=2000)
        self.good_crl = self._make_crl(self.ca, self.ca_key)

    def _name(self, cn):
        return self.x509.Name(
            [self.x509.NameAttribute(self.NameOID.COMMON_NAME, cn)])

    def _make_ca(self, cn, serial):
        x509 = self.x509
        key = self.rsa.generate_private_key(65537, 2048)
        cert = (x509.CertificateBuilder()
                .subject_name(self._name(cn))
                .issuer_name(self._name(cn))
                .public_key(key.public_key())
                .serial_number(serial)
                .not_valid_before(NOW_DT - DAY)
                .not_valid_after(NOW_DT + 365 * DAY)
                .add_extension(x509.BasicConstraints(
                    ca=True, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(
                    digital_signature=False, content_commitment=False,
                    key_encipherment=False, data_encipherment=False,
                    key_agreement=False, key_cert_sign=True,
                    crl_sign=True, encipher_only=False,
                    decipher_only=False), critical=True)
                .sign(key, self.hashes.SHA256()))
        return cert, key

    def _make_leaf(self, ca_cert, ca_key, *, serial, key=None,
                   san_identity=IDENTITY,
                   not_before=NOW_DT - DAY,
                   not_after=NOW_DT + 90 * DAY):
        from cryptography.x509.oid import ExtendedKeyUsageOID
        x509 = self.x509
        key = key or self.rsa.generate_private_key(65537, 2048)
        builder = (x509.CertificateBuilder()
                   .subject_name(self._name("svc-1"))
                   .issuer_name(ca_cert.subject)
                   .public_key(key.public_key())
                   .serial_number(serial)
                   .not_valid_before(not_before)
                   .not_valid_after(not_after)
                   .add_extension(x509.BasicConstraints(
                       ca=False, path_length=None), critical=True)
                   .add_extension(x509.KeyUsage(
                       digital_signature=True,
                       content_commitment=False,
                       key_encipherment=False,
                       data_encipherment=False, key_agreement=False,
                       key_cert_sign=False, crl_sign=False,
                       encipher_only=False, decipher_only=False),
                       critical=True)
                   .add_extension(x509.ExtendedKeyUsage(
                       [ExtendedKeyUsageOID.CLIENT_AUTH]),
                       critical=False))
        if san_identity:
            builder = builder.add_extension(
                x509.SubjectAlternativeName(
                    [x509.UniformResourceIdentifier(san_identity)]),
                critical=False)
        return builder.sign(ca_key, self.hashes.SHA256()), key

    def _make_crl(self, ca_cert, ca_key, revoked_serials=(),
                  last_update=NOW_DT - DAY,
                  next_update=NOW_DT + 30 * DAY, number=None):
        x509 = self.x509
        builder = (x509.CertificateRevocationListBuilder()
                   .issuer_name(ca_cert.subject)
                   .last_update(last_update)
                   .next_update(next_update))
        if number is not None:
            builder = builder.add_extension(
                x509.CRLNumber(number), critical=False)
        for serial in revoked_serials:
            builder = builder.add_revoked_certificate(
                x509.RevokedCertificateBuilder()
                .serial_number(serial)
                .revocation_date(NOW_DT - datetime.timedelta(hours=1))
                .build())
        return builder.sign(ca_key, self.hashes.SHA256())

    @staticmethod
    def pem(cert_or_crl) -> bytes:
        from cryptography.hazmat.primitives import serialization
        return cert_or_crl.public_bytes(serialization.Encoding.PEM)

    def adapter(self, leaf=None, anchors=None, crls="good", **kw):
        from .signer_adapters import X509CertificateAdapter
        kw.setdefault("revocation_mode", "crl")
        kw.setdefault("clock", lambda: NOW_DT)
        if crls == "good":
            crls = [self.pem(self.good_crl)]
        return X509CertificateAdapter(
            key_id="cert-1",
            leaf_certificate=self.pem(leaf or self.leaf),
            trust_anchors=anchors or [self.pem(self.ca)],
            expected_identities=[IDENTITY], crls=crls, **kw)

    def sign(self, payload, key=None) -> str:
        from cryptography.hazmat.primitives.asymmetric import padding
        return (key or self.leaf_key).sign(
            payload, padding.PKCS1v15(), self.hashes.SHA256()).hex()


def _x509_cases() -> list:
    fixture = _TestCa()
    cls = "x509_certificate"

    def case(case_id, description, expected, run, control=False):
        return ConformanceCase(case_id, cls, description, expected,
                               run, control=control)

    def verify_with(adapter, sign=None):
        return lambda: _registry_case(
            adapter, sign=sign or (lambda p: fixture.sign(p)))

    expired_leaf, expired_key = fixture._make_leaf(
        fixture.ca, fixture.ca_key, serial=2001,
        not_before=NOW_DT - 90 * DAY, not_after=NOW_DT - DAY)
    wrong_identity_leaf, _ = fixture._make_leaf(
        fixture.ca, fixture.ca_key, serial=2002,
        san_identity="spiffe://conformance.example/someone-else")
    revoked_crl = fixture._make_crl(
        fixture.ca, fixture.ca_key, revoked_serials=(2000,))
    stale_crl = fixture._make_crl(
        fixture.ca, fixture.ca_key,
        last_update=NOW_DT - 60 * DAY, next_update=NOW_DT - DAY)
    weak_key = fixture.rsa.generate_private_key(65537, 1024)
    weak_leaf, _ = fixture._make_leaf(
        fixture.ca, fixture.ca_key, serial=2003, key=weak_key)

    def private_key_pem():
        from cryptography.hazmat.primitives import serialization
        return fixture.leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())

    return [
        case("x509.positive-control",
             "leaf under the pinned CA, identity matches, CRL "
             "good, in-bounds act: accepted",
             PASS, verify_with(fixture.adapter()), control=True),
        case("x509.wrong-ca",
             "leaf chains to a CA that is not the pinned anchor: "
             "refused at enrollment and at verify",
             REFUSED, lambda: _from_call(
                 lambda: fixture.adapter(
                     anchors=[fixture.pem(fixture.other_ca)]
                 ).enrollment_check())),
        case("x509.identity-mismatch",
             "certificate SAN does not carry the pinned identity: "
             "refused",
             REFUSED, lambda: _from_call(
                 lambda: fixture.adapter(
                     leaf=wrong_identity_leaf).enrollment_check())),
        case("x509.expired-leaf",
             "expired leaf certificate refuses",
             REFUSED, lambda: _from_call(
                 lambda: fixture.adapter(
                     leaf=expired_leaf).enrollment_check())),
        case("x509.revoked-leaf",
             "leaf serial on the pinned CRL refuses",
             REFUSED, verify_with(fixture.adapter(
                 crls=[fixture.pem(revoked_crl)]))),
        case("x509.stale-crl",
             "stale CRL: revocation UNKNOWN, never assumed good",
             UNKNOWN, verify_with(fixture.adapter(
                 crls=[fixture.pem(stale_crl)]))),
        case("x509.missing-crl",
             "required CRL data missing: UNKNOWN at enrollment",
             UNKNOWN, lambda: _from_call(
                 lambda: fixture.adapter(crls=[]).enrollment_check())),
        case("x509.invalid-signature",
             "signature from a key that is not the leaf key refuses",
             REFUSED, verify_with(
                 fixture.adapter(),
                 sign=lambda p: fixture.sign(p, fixture.ca_key))),
        case("x509.substituted-signature",
             "valid leaf signature over a different act, replayed, "
             "refuses",
             REFUSED, lambda: _x509_substituted(fixture)),
        case("x509.out-of-bounds",
             "valid certificate signature, act outside bounds: "
             "refused (certificate is identity, never authority)",
             REFUSED, lambda: _registry_case(
                 fixture.adapter(),
                 sign=lambda p: fixture.sign(p),
                 act={"verb": "delete", "target": "audit/chain",
                      "amount": 5})),
        case("x509.weak-rsa-leaf",
             "RSA leaf below 2048 bits refuses at enrollment",
             REFUSED, lambda: _from_call(
                 lambda: fixture.adapter(leaf=weak_leaf))),
        case("x509.private-key-offered",
             "private key PEM offered where a certificate belongs "
             "refuses by name; no private material is accepted",
             REFUSED, lambda: _x509_private_key_offered(
                 fixture, private_key_pem())),
        case("x509.no-expected-identity",
             "enrollment without a pinned identity fails closed",
             REFUSED, lambda: _from_call(
                 lambda: _x509_no_identity(fixture))),
    ]


def _x509_substituted(fixture):
    adapter = fixture.adapter()
    registry = SignerRegistry()
    registry.register("svc-1", adapter, BOUNDS)
    other = _signed_act(
        signer_id="svc-1", adapter_kind=adapter.kind,
        key_id=adapter.key_id, sign=lambda p: fixture.sign(p),
        act={"verb": "append", "target": "audit/other", "amount": 5})
    signed = _signed_act(signer_id="svc-1", adapter_kind=adapter.kind,
                         key_id=adapter.key_id,
                         sign=lambda p: other.signature)
    return _from_verdict(registry.verify_act(
        signed, current_generation=GENERATION, now_ns=NOW_NS))


def _x509_private_key_offered(fixture, private_pem):
    from .signer_enrollment import SignerEnrollmentStore
    with tempfile.TemporaryDirectory() as tmp:
        store = SignerEnrollmentStore(tmp, conformance_gate=False)
        return _from_call(lambda: store.enroll_x509(
            signer_id="svc-1", leaf_certificate=private_pem,
            trust_anchors=[fixture.pem(fixture.ca)],
            expected_identities=[IDENTITY], bounds=BOUNDS,
            validity={"not_before_ns": NOW_NS,
                      "not_after_ns": NOW_NS + 10 ** 12},
            revocation_mode="crl", crls=[fixture.pem(fixture.good_crl)],
            enrolled_by="conformance-fixture"))


def _x509_no_identity(fixture):
    from .signer_adapters import X509CertificateAdapter
    return X509CertificateAdapter(
        key_id="cert-1", leaf_certificate=fixture.pem(fixture.leaf),
        trust_anchors=[fixture.pem(fixture.ca)],
        expected_identities=[], revocation_mode="crl",
        crls=[fixture.pem(fixture.good_crl)],
        clock=lambda: NOW_DT)


# ------------------------------------------------------- webauthn_passkey

_RP_ID = "pulpo.example"
_ORIGIN = "https://pulpo.example"
_AAGUID = bytes.fromhex("00112233445566778899aabbccddeeff")


def _cbor(value) -> bytes:
    """Minimal CBOR encoder for the synthetic authenticator fixture."""
    def head(major, arg):
        if arg < 24:
            return bytes([(major << 5) | arg])
        if arg < 256:
            return bytes([(major << 5) | 24, arg])
        if arg < 65536:
            return bytes([(major << 5) | 25]) + arg.to_bytes(2, "big")
        return bytes([(major << 5) | 26]) + arg.to_bytes(4, "big")

    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode()
        return head(3, len(raw)) + raw
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(_cbor(v) for v in value)
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(
            _cbor(k) + _cbor(v) for k, v in value.items())
    raise TypeError(type(value))


class _SyntheticAuthenticator:
    """Ephemeral EdDSA credential; no biometric data anywhere."""

    def __init__(self, credential_id=b"conformance-cred-1"):
        self.seed, self.public = _ed25519_keypair()
        self.credential_id = credential_id

    def _auth_data(self, flags, sign_count, attested):
        raw = hashlib.sha256(_RP_ID.encode()).digest() \
            + bytes([flags]) + sign_count.to_bytes(4, "big")
        if attested:
            cose_key = {1: 1, 3: -8, -1: 6, -2: self.public}
            raw += _AAGUID \
                + len(self.credential_id).to_bytes(2, "big") \
                + self.credential_id + _cbor(cose_key)
        return raw

    @staticmethod
    def _client_data(ceremony, challenge, cross_origin=False,
                     origin=_ORIGIN):
        return json.dumps({
            "type": f"webauthn.{ceremony}",
            "challenge": _b64u(challenge),
            "origin": origin,
            "crossOrigin": cross_origin,
        }).encode()

    def attestation(self, *, flags=0x45, sign_count=5,
                    challenge=b"\x11" * 32, cross_origin=False):
        auth = self._auth_data(flags, sign_count, attested=True)
        client = self._client_data("create", challenge, cross_origin)
        obj = _cbor({"fmt": "none", "attStmt": {}, "authData": auth})
        return obj, client, challenge

    def enroll(self, **kw):
        obj, client, challenge = self.attestation(**kw)
        return enroll_webauthn_credential(
            attestation_object=obj, client_data_json=client,
            expected_challenge=challenge, rp_id=_RP_ID, origin=_ORIGIN)

    def assertion(self, payload, *, flags=0x05, sign_count=6,
                  credential_id=None, cross_origin=False,
                  challenge=None, tamper=False):
        if challenge is None:
            challenge = hashlib.sha256(payload).digest()
        client = self._client_data("get", challenge, cross_origin)
        auth = self._auth_data(flags, sign_count, attested=False)
        signed = auth + hashlib.sha256(client).digest()
        signature = bytes.fromhex(_ed25519_sign(self.seed, signed))
        if tamper:
            signature = bytes([signature[0] ^ 1]) + signature[1:]
        envelope = {
            "credential_id": _b64u(
                self.credential_id if credential_id is None
                else credential_id),
            "authenticator_data": _b64u(auth),
            "client_data_json": _b64u(client),
            "signature": _b64u(signature),
        }
        return json.dumps(envelope).encode().hex()


def _webauthn_cases() -> list:
    authenticator = _SyntheticAuthenticator()
    credential = authenticator.enroll()
    cls = "webauthn_passkey"

    def case(case_id, description, expected, run, control=False):
        return ConformanceCase(case_id, cls, description, expected,
                               run, control=control)

    def adapter_with_counter(counter_box):
        return credential.adapter(
            key_id="passkey-1",
            counter_read=lambda cid: counter_box.get("count"),
            counter_record=lambda cid, count: counter_box.update(
                count=count))

    def verify_case(**assertion_kw):
        def run():
            counter_box = {"count": credential.sign_count}
            adapter = adapter_with_counter(counter_box)
            return _registry_case(
                adapter,
                sign=lambda p: authenticator.assertion(
                    p, **assertion_kw))
        return run

    def counter_regression():
        counter_box = {"count": credential.sign_count}
        adapter = adapter_with_counter(counter_box)
        registry = SignerRegistry()
        registry.register("svc-1", adapter, BOUNDS)
        first = _signed_act(
            signer_id="svc-1", adapter_kind=adapter.kind,
            key_id=adapter.key_id,
            sign=lambda p: authenticator.assertion(p, sign_count=6))
        ok = registry.verify_act(first, current_generation=GENERATION,
                                 now_ns=NOW_NS)
        if ok.status != OK:
            return FAIL, f"first assertion failed: {ok.reason}"
        replay = _signed_act(
            signer_id="svc-1", adapter_kind=adapter.kind,
            key_id=adapter.key_id,
            sign=lambda p: authenticator.assertion(p, sign_count=6))
        return _from_verdict(registry.verify_act(
            replay, current_generation=GENERATION, now_ns=NOW_NS))

    def counter_store_outage():
        def boom(cid):
            raise ConnectionError("counter store down (fixture)")
        adapter = credential.adapter(
            key_id="passkey-1", counter_read=boom,
            counter_record=lambda cid, count: None)
        return _registry_case(
            adapter, sign=lambda p: authenticator.assertion(p))

    return [
        case("webauthn.positive-control",
             "enrolled passkey, UV present, in-bounds act: accepted "
             "(UV proves biometric-or-PIN unlock, not which)",
             PASS, verify_case(), control=True),
        case("webauthn.uv-missing",
             "assertion without user verification refuses; "
             "touch alone is not step-up",
             REFUSED, verify_case(flags=0x01)),
        case("webauthn.up-missing",
             "assertion without user presence refuses",
             REFUSED, verify_case(flags=0x04)),
        case("webauthn.credential-id-mismatch",
             "assertion naming a different credential than pinned "
             "refuses",
             REFUSED, verify_case(credential_id=b"other-cred")),
        case("webauthn.cross-origin",
             "crossOrigin assertion refuses",
             REFUSED, verify_case(cross_origin=True)),
        case("webauthn.wrong-challenge",
             "assertion over a challenge that is not this act "
             "refuses (no cross-act replay)",
             REFUSED, verify_case(challenge=b"\x22" * 32)),
        case("webauthn.invalid-signature",
             "tampered assertion signature refuses",
             REFUSED, verify_case(tamper=True)),
        case("webauthn.counter-regression",
             "sign counter not advancing refuses: possible cloned "
             "authenticator",
             REFUSED, counter_regression),
        case("webauthn.counter-store-outage",
             "counter store unavailable reads UNKNOWN, never a "
             "grant",
             UNKNOWN, counter_store_outage),
        case("webauthn.enroll-uv-missing",
             "enrollment ceremony without UV refuses; nothing is "
             "pinned",
             REFUSED, lambda: _from_call(
                 lambda: authenticator.enroll(flags=0x41))),
        case("webauthn.enroll-cross-origin",
             "crossOrigin enrollment ceremony refuses",
             REFUSED, lambda: _from_call(
                 lambda: authenticator.enroll(cross_origin=True))),
        case("webauthn.out-of-bounds",
             "valid passkey assertion, act outside bounds: refused "
             "(unlock is never authority)",
             REFUSED, lambda: _registry_case(
                 adapter_with_counter(
                     {"count": credential.sign_count}),
                 sign=lambda p: authenticator.assertion(p),
                 act={"verb": "delete", "target": "audit/chain",
                      "amount": 5})),
    ]


# ------------------------------------------------------- totp_stepup

class _TotpFixture:
    """Fresh step-up store in a temp dir, mutable fixture clock."""

    def __init__(self):
        from .authenticator_stepup import AuthenticatorStepUpStore, totp
        self._totp = totp
        self.tmp = tempfile.TemporaryDirectory()
        self.clock_box = {"now": NOW_S}
        self.store = AuthenticatorStepUpStore(
            self.tmp.name, clock=lambda: self.clock_box["now"])
        self.secret = _secrets.token_bytes(20)
        self.subject = "operator-1"
        self.enrollment = self.store.enroll_totp(
            subject=self.subject, secret=self.secret)

    def code(self, offset_seconds=0):
        return self._totp(
            self.secret,
            at_seconds=self.clock_box["now"] + offset_seconds)

    def wrong_code(self):
        valid = {self.code(offset) for offset in (-30, 0, 30)}
        for candidate in ("000000", "111111", "222222", "333333"):
            if candidate not in valid:
                return candidate
        raise AssertionError("no wrong code available")

    def confirm(self):
        result = self.store.confirm_totp(
            subject=self.subject, code=self.code())
        # Move past the confirmation timestep so verify codes are
        # fresh (replay cache would rightly refuse the same step).
        self.clock_box["now"] += 30
        return result

    def verify(self, **kw):
        kw.setdefault("subject", self.subject)
        kw.setdefault("code", self.code())
        kw.setdefault("purpose", "revoke-signer")
        return self.store.verify_totp(**kw)

    def close(self):
        self.tmp.cleanup()


def _totp_case_run(build):
    def run():
        fixture = _TotpFixture()
        try:
            return build(fixture)
        finally:
            fixture.close()
    return run


def _totp_cases() -> list:
    cls = "totp_stepup"

    def case(case_id, description, expected, build, control=False):
        return ConformanceCase(case_id, cls, description, expected,
                               _totp_case_run(build), control=control)

    def positive(fixture):
        fixture.confirm()
        minted = fixture.verify(action_hash="act-hash-1")
        consumed = fixture.store.consume_token(
            minted["token"], purpose="revoke-signer",
            subject=fixture.subject, action_hash="act-hash-1")
        return _from_call(lambda: consumed)

    def replay(fixture):
        fixture.confirm()
        code = fixture.code()
        fixture.verify(code=code)
        return _from_call(lambda: fixture.verify(code=code))

    def wrong_code(fixture):
        fixture.confirm()
        return _from_call(
            lambda: fixture.verify(code=fixture.wrong_code()))

    def lockout(fixture):
        fixture.confirm()
        for _ in range(fixture.store.lockout_threshold):
            _from_call(
                lambda: fixture.verify(code=fixture.wrong_code()))
        # Even the correct code refuses while locked.
        return _from_call(lambda: fixture.verify())

    def unconfirmed(fixture):
        return _from_call(lambda: fixture.verify())

    def unknown_purpose(fixture):
        fixture.confirm()
        return _from_call(
            lambda: fixture.verify(purpose="daily-work"))

    def token_binding(field):
        def build(fixture):
            fixture.confirm()
            minted = fixture.verify(action_hash="act-hash-1")
            consume_kw = {"purpose": "revoke-signer",
                          "subject": fixture.subject,
                          "action_hash": "act-hash-1", "generation": 0}
            consume_kw[field] = {
                "purpose": "widen-bounds",
                "subject": "operator-2",
                "action_hash": "act-hash-2",
                "generation": GENERATION,
            }[field]
            return _from_call(lambda: fixture.store.consume_token(
                minted["token"], **consume_kw))
        return build

    def token_reuse(fixture):
        fixture.confirm()
        minted = fixture.verify(action_hash="act-hash-1")
        fixture.store.consume_token(
            minted["token"], purpose="revoke-signer",
            subject=fixture.subject, action_hash="act-hash-1")
        return _from_call(lambda: fixture.store.consume_token(
            minted["token"], purpose="revoke-signer",
            subject=fixture.subject, action_hash="act-hash-1"))

    def token_expired(fixture):
        fixture.confirm()
        minted = fixture.verify(action_hash="act-hash-1")
        fixture.clock_box["now"] += \
            fixture.store.token_ttl_seconds + 1
        return _from_call(lambda: fixture.store.consume_token(
            minted["token"], purpose="revoke-signer",
            subject=fixture.subject, action_hash="act-hash-1"))

    def recovery_reuse(fixture):
        fixture.confirm()
        recovery = fixture.enrollment["recovery_codes"][0]
        fixture.store.verify_recovery(
            subject=fixture.subject, code=recovery,
            purpose="break-glass")
        return _from_call(lambda: fixture.store.verify_recovery(
            subject=fixture.subject, code=recovery,
            purpose="break-glass"))

    def secret_not_in_reading(fixture):
        fixture.confirm()
        reading = json.dumps(fixture.store.reading())
        manual_key = fixture.enrollment["manual_key"]
        if manual_key in reading or fixture.code() in reading:
            return FAIL, "secret/code leaked into reading"
        return PASS, "reading carries no secret or code"

    return [
        case("totp.positive-control",
             "confirmed authenticator code mints a purpose-bound "
             "token and the token consumes once",
             PASS, positive, control=True),
        case("totp.replay",
             "same code presented twice refuses (replay cache)",
             REFUSED, replay),
        case("totp.wrong-code",
             "wrong authenticator code refuses",
             REFUSED, wrong_code),
        case("totp.lockout",
             "repeated wrong codes lock the credential; even the "
             "correct code then refuses",
             REFUSED, lockout),
        case("totp.unconfirmed-credential",
             "unconfirmed enrollment cannot step up",
             REFUSED, unconfirmed),
        case("totp.unknown-purpose",
             "step-up for a purpose outside the enumerated list "
             "refuses (never daily work)",
             REFUSED, unknown_purpose),
        case("totp.token-wrong-purpose",
             "token minted to revoke cannot be spent widening "
             "bounds",
             REFUSED, token_binding("purpose")),
        case("totp.token-wrong-subject",
             "token minted for one operator cannot be spent by "
             "another",
             REFUSED, token_binding("subject")),
        case("totp.token-wrong-action",
             "token bound to one action hash cannot be spent on "
             "another act",
             REFUSED, token_binding("action_hash")),
        case("totp.token-wrong-generation",
             "token minted under an older generation refuses after "
             "a revocation bump",
             REFUSED, token_binding("generation")),
        case("totp.token-reuse",
             "consumed step-up token cannot be spent again",
             REFUSED, token_reuse),
        case("totp.token-expired",
             "expired step-up token refuses; confirm again",
             REFUSED, token_expired),
        case("totp.recovery-code-reuse",
             "recovery code is single-use; second presentation "
             "refuses",
             REFUSED, recovery_reuse),
        case("totp.secret-not-in-reading",
             "store reading carries no secret and no code",
             PASS, secret_not_in_reading),
    ]


# ------------------------------------------------------- idp_mfa_stepup

class _IdpFixture:
    """Synthetic IdP: ephemeral RSA key, pinned JWKS, minted JWTs."""

    ISSUER = "https://login.conformance.example/tenant"
    AUDIENCE = "pulpo-conformance"

    def __init__(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import (
            padding, rsa)
        self.hashes = hashes
        self.padding = padding
        self.key = rsa.generate_private_key(65537, 2048)
        numbers = self.key.public_key().public_numbers()
        self.jwks = {"keys": [{
            "kty": "RSA", "kid": "conformance-key-1",
            "n": _b64u(numbers.n.to_bytes(
                (numbers.n.bit_length() + 7) // 8, "big")),
            "e": _b64u(numbers.e.to_bytes(
                (numbers.e.bit_length() + 7) // 8, "big")),
        }]}

    def token(self, *, kid="conformance-key-1", tamper=False, **claims):
        base = {
            "iss": self.ISSUER, "aud": self.AUDIENCE,
            "sub": "operator-1", "exp": NOW_S + 600,
            "iat": NOW_S, "auth_time": NOW_S, "amr": ["mfa"],
        }
        base.update(claims)
        header = {"alg": "RS256", "kid": kid, "typ": "JWT"}
        signing_input = (
            _b64u(_canonical(header)) + "."
            + _b64u(_canonical(base))).encode()
        signature = self.key.sign(
            signing_input, self.padding.PKCS1v15(),
            self.hashes.SHA256())
        if tamper:
            signature = bytes([signature[0] ^ 1]) + signature[1:]
        return signing_input.decode() + "." + _b64u(signature)

    def verify(self, token, **kw):
        from .authenticator_stepup import verify_idp_id_token
        kw.setdefault("issuer", self.ISSUER)
        kw.setdefault("audience", self.AUDIENCE)
        kw.setdefault("jwks", self.jwks)
        kw.setdefault("provider", "entra")
        kw.setdefault("now", NOW_S)
        return verify_idp_id_token(token, **kw)


def _identity_lifecycle_cases() -> list:
    """Subject-binding + authority-chain cases (examination
    2026-12-17): authentication establishes identity, never
    authority; a caller must not choose an arbitrary subject to
    skip or imply step-up once any operator is enrolled."""
    cls = "identity_lifecycle"

    def case(case_id, description, expected, build, control=False):
        return ConformanceCase(case_id, cls, description, expected,
                               _totp_case_run(build), control=control)

    def enroll_second(fixture, subject="operator-2"):
        secret = _secrets.token_bytes(20)
        enrollment = fixture.store.enroll_totp(
            subject=subject, secret=secret)
        fixture.store.confirm_totp(
            subject=subject,
            code=fixture._totp(
                secret, at_seconds=fixture.clock_box["now"]))
        fixture.clock_box["now"] += 31
        return secret, enrollment

    def positive(fixture):
        fixture.confirm()
        minted = fixture.verify(action_hash="lifecycle-act")
        return _from_call(lambda: fixture.store.consume_token(
            minted["token"], purpose="revoke-signer",
            subject=fixture.subject, action_hash="lifecycle-act"))

    def arbitrary_subject_skip(fixture):
        fixture.confirm()
        return _from_call(lambda: fixture.store.require_stepup(
            subject="never-enrolled", purpose="revoke-signer"))

    def code_as_other_operator(fixture):
        fixture.confirm()
        enroll_second(fixture)
        return _from_call(lambda: fixture.store.verify_totp(
            subject="operator-2", code=fixture.code(),
            purpose="revoke-signer"))

    def recovery_as_other_operator(fixture):
        fixture.confirm()
        enroll_second(fixture)
        recovery = fixture.enrollment["recovery_codes"][0]
        return _from_call(lambda: fixture.store.verify_recovery(
            subject="operator-2", code=recovery,
            purpose="break-glass"))

    def token_for_other_operator(fixture):
        fixture.confirm()
        enroll_second(fixture)
        minted = fixture.verify(action_hash="lifecycle-act")
        return _from_call(lambda: fixture.store.consume_token(
            minted["token"], purpose="revoke-signer",
            subject="operator-2", action_hash="lifecycle-act"))

    def generation_bump_invalidates(fixture):
        fixture.confirm()
        minted = fixture.verify(action_hash="lifecycle-act",
                                generation=GENERATION)
        return _from_call(lambda: fixture.store.consume_token(
            minted["token"], purpose="revoke-signer",
            subject=fixture.subject, action_hash="lifecycle-act",
            generation=GENERATION + 1))

    def revoked_signer_no_permit(fixture):
        # Authority chain seam: signer lane enabled, generation
        # bumped (revocation) after act signing -> kernel denies,
        # no permit issues. Library/wiring boundary stated in
        # class boundary; deployment flag remains off by default.
        from . import GovernanceKernel, Intent, Policy
        from .kernel_wiring import WiringConfig
        from .revocation_wiring import CanonicalRevocationAuthority
        from .signer_adapters import (
            Bounds as SignerBounds, SignedAct, SignerRegistry,
            cloud_kms_adapter)
        auth = CanonicalRevocationAuthority()
        bounds = SignerBounds(("pay",), ("vendor/",), 1000.0, "env")
        registry = SignerRegistry()
        registry.register("svc", cloud_kms_adapter(
            provider="aws", key_id="k1", key_resource="arn",
            verifier=lambda p, s: True), bounds)
        now = time.time_ns()
        act = SignedAct(
            {"verb": "pay", "target": "vendor/acme", "amount": 500},
            "svc", "cloud_kms", "k1", bounds, now - 10,
            now + 10 ** 12, auth.current(), "ab" * 32)
        kernel = GovernanceKernel(
            Policy(allowed_actions=frozenset({"pay"}), max_cost=1000),
            wiring=WiringConfig(
                signer=True, authority=auth,
                signer_registry=registry,
                signed_act_provider=lambda i, p: act))
        intent = Intent("operator-1", "pay", "vendor/acme", 500, "s1")
        if kernel.evaluate(intent).permit is None:
            return FAIL, "control permit did not issue pre-revocation"
        auth.bump()
        decision = kernel.evaluate(intent)
        if decision.permit is not None:
            return FAIL, "permit issued for revoked-generation signer"
        return REFUSED, f"kernel denied: {decision.reason}"

    def permit_double_consume(fixture):
        from . import GovernanceKernel, Intent, Policy
        kernel = GovernanceKernel(Policy(
            allowed_actions=frozenset({"pay"}), max_cost=1000))
        intent = Intent("operator-1", "pay", "vendor/acme", 500, "s1")
        decision = kernel.evaluate(intent)
        if decision.permit is None:
            return FAIL, "control permit did not issue"
        if not kernel.consume(decision.permit, intent):
            return FAIL, "first consume refused"
        if kernel.consume(decision.permit, intent):
            return FAIL, "permit consumed twice"
        return REFUSED, "second consume refused (one-use permit)"

    return [
        case("lifecycle.positive-control",
             "enrolled operator steps up and token consumes for "
             "the bound action",
             PASS, positive, control=True),
        case("lifecycle.arbitrary-subject-skip",
             "naming a never-enrolled subject while operators "
             "exist refuses instead of skipping step-up",
             REFUSED, arbitrary_subject_skip),
        case("lifecycle.code-as-other-operator",
             "operator A's authenticator code presented as "
             "operator B refuses",
             REFUSED, code_as_other_operator),
        case("lifecycle.recovery-as-other-operator",
             "operator A's recovery code spent for operator B "
             "refuses",
             REFUSED, recovery_as_other_operator),
        case("lifecycle.token-for-other-operator",
             "step-up token minted for A cannot be consumed "
             "as B",
             REFUSED, token_for_other_operator),
        case("lifecycle.generation-bump-invalidates-token",
             "generation bump mid-lifecycle invalidates the "
             "step-up token",
             REFUSED, generation_bump_invalidates),
        case("lifecycle.revoked-signer-no-permit",
             "revocation generation bump denies permit issuance "
             "for the previously valid signer act",
             REFUSED, revoked_signer_no_permit),
        case("lifecycle.permit-double-consume",
             "permit consumes exactly once; replay refuses",
             REFUSED, permit_double_consume),
    ]


def _idp_cases() -> list:
    fixture = _IdpFixture()
    cls = "idp_mfa_stepup"

    def case(case_id, description, expected, run, control=False):
        return ConformanceCase(case_id, cls, description, expected,
                               run, control=control)

    def check(token, **kw):
        return lambda: _from_call(lambda: fixture.verify(token, **kw))

    return [
        case("idp.positive-control",
             "IdP token with MFA evidence, pinned JWKS, fresh "
             "auth_time: step-up satisfied at the seam",
             PASS, check(fixture.token()), control=True),
        case("idp.missing-amr",
             "password-only token (no MFA evidence) does not "
             "satisfy step-up",
             REFUSED, check(fixture.token(amr=["pwd"]))),
        case("idp.wrong-audience",
             "token minted for another audience refuses",
             REFUSED, check(fixture.token(aud="someone-else"))),
        case("idp.wrong-issuer",
             "token from an unpinned issuer refuses",
             REFUSED,
             check(fixture.token(iss="https://evil.example"))),
        case("idp.expired",
             "expired IdP token refuses",
             REFUSED, check(fixture.token(exp=NOW_S - 1))),
        case("idp.stale-auth-time",
             "MFA authentication too old for step-up refuses; "
             "authenticate again",
             REFUSED,
             check(fixture.token(auth_time=NOW_S - 3600))),
        case("idp.unknown-kid",
             "token kid not in pinned JWKS reads UNKNOWN, "
             "refusing",
             UNKNOWN, check(fixture.token(kid="unknown-key"))),
        case("idp.missing-jwks",
             "no pinned JWKS supplied reads UNKNOWN, never a pass",
             UNKNOWN, check(fixture.token(), jwks=None)),
        case("idp.invalid-signature",
             "tampered IdP token signature refuses",
             REFUSED, check(fixture.token(tamper=True))),
        case("idp.malformed-token",
             "malformed token refuses",
             REFUSED, check("not-a-jwt")),
    ]


# ------------------------------------------------- durable_enrollment_store

class _StoreFixture:
    def __init__(self, **store_kw):
        from .signer_enrollment import SignerEnrollmentStore
        self.tmp = tempfile.TemporaryDirectory()
        store_kw.setdefault("conformance_gate", False)
        self.store = SignerEnrollmentStore(
            self.tmp.name, clock=lambda: NOW_NS, **store_kw)
        self.seed, self.public = _ed25519_keypair()
        self.validity = {"not_before_ns": NOW_NS - 10 ** 9,
                         "not_after_ns": NOW_NS + 10 ** 12}

    def enroll(self, signer_id="svc-1", public=None, bounds=BOUNDS):
        return self.store.enroll_ed25519(
            signer_id=signer_id, public_key=public or self.public,
            bounds=bounds, validity=self.validity,
            generation=GENERATION, enrolled_by="conformance-fixture")

    def close(self):
        self.tmp.cleanup()


def _store_case_run(build, **store_kw):
    def run():
        fixture = _StoreFixture(**store_kw)
        try:
            return build(fixture)
        finally:
            fixture.close()
    return run


def _enrollment_store_cases() -> list:
    from .signer_enrollment import (
        LEDGER_NAME, PIN_NAME, SignerEnrollmentStore)
    cls = "durable_enrollment_store"

    def case(case_id, description, expected, build, control=False,
             **store_kw):
        return ConformanceCase(
            case_id, cls, description, expected,
            _store_case_run(build, **store_kw), control=control)

    def positive(fixture):
        fixture.enroll()
        registry = SignerEnrollmentStore(
            fixture.tmp.name, clock=lambda: NOW_NS,
            conformance_gate=False).load().registry()
        signed = _signed_act(
            signer_id="svc-1", adapter_kind="local_ed25519",
            key_id="svc-1",
            sign=lambda p: _ed25519_sign(fixture.seed, p))
        return _from_verdict(registry.verify_act(
            signed, current_generation=GENERATION, now_ns=NOW_NS))

    def duplicate_signer(fixture):
        fixture.enroll()
        _, other_public = _ed25519_keypair()
        return _from_call(
            lambda: fixture.enroll(public=other_public))

    def duplicate_fingerprint(fixture):
        fixture.enroll()
        return _from_call(lambda: fixture.enroll(signer_id="svc-2"))

    def ambiguous_identity(fixture):
        # Two different certificates claiming the same pinned
        # identity: ambiguous enrollment must refuse.
        ca = _TestCa()
        leaf2, _ = ca._make_leaf(ca.ca, ca.ca_key, serial=2009)
        enroll_kw = dict(
            trust_anchors=[ca.pem(ca.ca)],
            expected_identities=[IDENTITY], bounds=BOUNDS,
            validity=fixture.validity, generation=GENERATION,
            revocation_mode="crl", crls=[ca.pem(ca.good_crl)],
            enrolled_by="conformance-fixture")
        fixture.store.enroll_x509(
            signer_id="svc-cert-1",
            leaf_certificate=ca.pem(ca.leaf), **enroll_kw)
        return _from_call(lambda: fixture.store.enroll_x509(
            signer_id="svc-cert-2",
            leaf_certificate=ca.pem(leaf2), **enroll_kw))

    def tampered_ledger(fixture):
        fixture.enroll()
        ledger = Path(fixture.tmp.name) / LEDGER_NAME
        data = json.loads(ledger.read_text())
        entries = data["entries"] if isinstance(data, dict) else data
        entries[0]["payload"]["record"]["bounds"]["verbs"] = [
            "append", "delete"]
        ledger.write_text(json.dumps(data))
        reading = SignerEnrollmentStore.inspect(
            fixture.tmp.name, clock=lambda: NOW_NS)
        return reading["verdict"], reading.get("detail", "")

    def substituted_pin(fixture):
        fixture.enroll()
        pin = Path(fixture.tmp.name) / PIN_NAME
        document = json.loads(pin.read_text())
        document["manifest_hash"] = "0" * 64
        pin.write_text(json.dumps(document))
        reading = SignerEnrollmentStore.inspect(
            fixture.tmp.name, clock=lambda: NOW_NS)
        return reading["verdict"], reading.get("detail", "")

    def truncated_ledger(fixture):
        fixture.enroll()
        ledger = Path(fixture.tmp.name) / LEDGER_NAME
        raw = ledger.read_bytes()
        ledger.write_bytes(raw[:len(raw) // 2])
        reading = SignerEnrollmentStore.inspect(
            fixture.tmp.name, clock=lambda: NOW_NS)
        return reading["verdict"], reading.get("detail", "")

    def private_material(fixture):
        return _from_call(lambda: fixture.store.enroll_config(
            signer_id="svc-1", kind="local_ed25519",
            config={"key_id": "svc-1",
                    "public_key_b64url": _b64u(fixture.public),
                    "note": "-----BEGIN PRIVATE KEY----- fixture"},
            bounds=BOUNDS, validity=fixture.validity,
            enrolled_by="conformance-fixture"))

    def callback_kind(fixture):
        return _from_call(lambda: fixture.store.enroll_config(
            signer_id="svc-1", kind="cloud_kms", config={},
            bounds=BOUNDS, validity=fixture.validity,
            enrolled_by="conformance-fixture"))

    def revoked_excluded(fixture):
        fixture.enroll()
        fixture.store.revoke(
            "svc-1", revoked_by="conformance-fixture",
            reason="conformance case")
        registry = fixture.store.registry()
        signed = _signed_act(
            signer_id="svc-1", adapter_kind="local_ed25519",
            key_id="svc-1",
            sign=lambda p: _ed25519_sign(fixture.seed, p))
        return _from_verdict(registry.verify_act(
            signed, current_generation=GENERATION, now_ns=NOW_NS))

    def rotate_wider(fixture):
        fixture.enroll()
        _, other_public = _ed25519_keypair()
        wider = Bounds(verbs=("append", "delete"),
                       target_prefixes=("audit/",), max_amount=100.0,
                       envelope_hash="conformance-env")
        return _from_call(lambda: fixture.store.rotate(
            "svc-1", signer_id="svc-2", kind="local_ed25519",
            config={"key_id": "svc-2",
                    "public_key_b64url": _b64u(other_public)},
            bounds=wider, validity=fixture.validity,
            generation=GENERATION, rotated_by="conformance-fixture"))


    def enroll_cert(fixture, ca, crl):
        fixture.store.enroll_x509(
            signer_id="svc-cert-1",
            leaf_certificate=ca.pem(ca.leaf),
            trust_anchors=[ca.pem(ca.ca)],
            expected_identities=[IDENTITY], bounds=BOUNDS,
            validity=fixture.validity, generation=GENERATION,
            revocation_mode="crl", crls=[ca.pem(crl)],
            enrolled_by="conformance-fixture")

    def cert_act_verdict(fixture, ca):
        registry = fixture.store.registry()
        signed = _signed_act(
            signer_id="svc-cert-1",
            adapter_kind="x509_certificate", key_id="svc-cert-1",
            sign=lambda payload: ca.sign(payload))
        return _from_verdict(registry.verify_act(
            signed, current_generation=GENERATION, now_ns=NOW_NS))

    def crl_refresh_revokes(fixture):
        ca = _TestCa()
        enroll_cert(fixture, ca, ca._make_crl(
            ca.ca, ca.ca_key, number=1))
        fixture.store.refresh_crl(
            "svc-cert-1",
            ca.pem(ca._make_crl(ca.ca, ca.ca_key, number=2,
                                revoked_serials=(2000,))),
            refreshed_by="conformance-fixture")
        status, reason = cert_act_verdict(fixture, ca)
        if reason != "certificate_revoked":
            return UNKNOWN, f"reason {reason!r} masks revocation"
        return status, reason

    def crl_refresh_rollback(fixture):
        ca = _TestCa()
        crl_v1 = ca._make_crl(ca.ca, ca.ca_key, number=1)
        enroll_cert(fixture, ca, crl_v1)
        fixture.store.refresh_crl(
            "svc-cert-1",
            ca.pem(ca._make_crl(ca.ca, ca.ca_key, number=2,
                                revoked_serials=(2000,))),
            refreshed_by="conformance-fixture")
        return _from_call(lambda: fixture.store.refresh_crl(
            "svc-cert-1", ca.pem(crl_v1),
            refreshed_by="conformance-fixture"))

    def crl_refresh_wrong_issuer(fixture):
        ca = _TestCa()
        enroll_cert(fixture, ca, ca._make_crl(
            ca.ca, ca.ca_key, number=1))
        foreign = ca._make_crl(ca.other_ca, ca.other_ca_key,
                               number=9)
        return _from_call(lambda: fixture.store.refresh_crl(
            "svc-cert-1", ca.pem(foreign),
            refreshed_by="conformance-fixture"))

    def crl_refresh_stale(fixture):
        ca = _TestCa()
        enroll_cert(fixture, ca, ca._make_crl(
            ca.ca, ca.ca_key, number=1))
        stale = ca._make_crl(
            ca.ca, ca.ca_key, number=2, revoked_serials=(2000,),
            last_update=NOW_DT - 60 * DAY,
            next_update=NOW_DT - DAY)
        return _from_call(lambda: fixture.store.refresh_crl(
            "svc-cert-1", ca.pem(stale),
            refreshed_by="conformance-fixture"))

    def crl_refresh_idempotent(fixture):
        ca = _TestCa()
        crl_v1 = ca._make_crl(ca.ca, ca.ca_key, number=1)
        enroll_cert(fixture, ca, crl_v1)
        before = fixture.store.reading()["entry_count"]
        result = fixture.store.refresh_crl(
            "svc-cert-1", ca.pem(crl_v1),
            refreshed_by="conformance-fixture")
        if result["changed"] or fixture.store.reading()[
                "entry_count"] != before:
            return UNKNOWN, "no-change refresh appended state"
        return cert_act_verdict(fixture, ca)

    def gate_blocks(verdict):
        def build(fixture):
            return _from_call(lambda: fixture.enroll())
        return build

    def gate_allows(fixture):
        return _from_call(lambda: fixture.enroll())

    return [
        case("store.positive-control",
             "enrolled signer survives reload and verifies an "
             "in-bounds act",
             PASS, positive, control=True),
        case("store.duplicate-signer",
             "duplicate signer id enrollment refuses; substitution "
             "never replaces a pinned signer",
             UNKNOWN, duplicate_signer),
        case("store.duplicate-fingerprint",
             "same credential enrolled under a second signer id "
             "refuses",
             UNKNOWN, duplicate_fingerprint),
        case("store.ambiguous-identity",
             "two certificates claiming the same pinned identity: "
             "ambiguous enrollment refuses",
             UNKNOWN, ambiguous_identity),
        case("store.tampered-ledger",
             "ledger edited to widen bounds reads UNKNOWN and "
             "refuses load; never repaired",
             UNKNOWN, tampered_ledger),
        case("store.substituted-manifest-pin",
             "manifest pin substituted reads UNKNOWN and refuses "
             "load",
             UNKNOWN, substituted_pin),
        case("store.truncated-ledger",
             "truncated ledger reads UNKNOWN and refuses load",
             UNKNOWN, truncated_ledger),
        case("store.private-material",
             "private key material in an enrollment config "
             "refuses by name",
             REFUSED, private_material),
        case("store.callback-kind-not-durable",
             "KMS/callback kind refuses durable enrollment; "
             "deployment-constructed, not a stored claim",
             REFUSED, callback_kind),
        case("store.revoked-excluded",
             "revoked signer is excluded from the registry; its "
             "acts read UNKNOWN",
             UNKNOWN, revoked_excluded),
        case("store.rotate-wider",
             "rotation to wider bounds refuses; rotation is "
             "same-or-narrower only",
             UNKNOWN, rotate_wider),
        case("store.crl-refresh-revokes",
             "CRL refresh revoking the enrolled leaf refuses the "
             "next act as certificate_revoked (Lane 2a closure)",
             REFUSED, crl_refresh_revokes),
        case("store.crl-refresh-rollback",
             "replaying an older CRL to un-revoke refuses; "
             "monotonic CRL number per issuer",
             REFUSED, crl_refresh_rollback),
        case("store.crl-refresh-wrong-issuer",
             "CRL from an issuer outside the pinned chain "
             "refuses; previous pin retained",
             REFUSED, crl_refresh_wrong_issuer),
        case("store.crl-refresh-stale",
             "stale CRL refresh reads UNKNOWN; freshness is "
             "never extended by a failed refresh",
             UNKNOWN, crl_refresh_stale),
        case("store.crl-refresh-idempotent",
             "no-change CRL refresh appends nothing and the "
             "signer keeps verifying",
             PASS, crl_refresh_idempotent),
        case("store.gate-blocks-fail",
             "enrollment gate: conformance class reading FAIL "
             "blocks enrollment",
             REFUSED, gate_blocks(FAIL),
             conformance_gate=True,
             conformance_verdict_provider=lambda cls_: FAIL),
        case("store.gate-blocks-unknown",
             "enrollment gate: conformance class reading UNKNOWN "
             "blocks enrollment",
             UNKNOWN, gate_blocks(UNKNOWN),
             conformance_gate=True,
             conformance_verdict_provider=lambda cls_: UNKNOWN),
        case("store.gate-allows-pass-with-boundaries",
             "enrollment gate: PASS_WITH_BOUNDARIES allows "
             "enrollment to proceed",
             PASS, gate_allows,
             conformance_gate=True,
             conformance_verdict_provider=(
                 lambda cls_: PASS_WITH_BOUNDARIES)),
    ]


# ------------------------------------------------- captive_portal_session

class _PortalFixture:
    def __init__(self):
        from .captive_portal import CaptivePortal
        self.clock_box = {"now": NOW_S}
        self.generation_box = {"generation": GENERATION}
        self.portal = CaptivePortal(
            box_name="Conformance Box",
            clock=lambda: self.clock_box["now"],
            generation=lambda: self.generation_box["generation"],
            code_ttl_seconds=600, session_ttl_seconds=900,
            max_code_attempts=3)
        self.ceiling = Bounds(
            verbs=("append",), target_prefixes=("audit/",),
            max_amount=100.0, envelope_hash="conformance-env")

    def issue(self):
        return self.portal.issue_code(
            issued_by="conformance-fixture", ceiling=self.ceiling)

    def session(self):
        issued = self.issue()
        verified = self.portal.verify_code(issued["code"])
        return verified["enrollment_session"]


def _portal_cases() -> list:
    cls = "captive_portal_session"

    def case(case_id, description, expected, build, control=False):
        def run():
            return build(_PortalFixture())
        return ConformanceCase(case_id, cls, description, expected,
                               run, control=control)

    def positive(fixture):
        token = fixture.session()
        return _from_call(lambda: fixture.portal.authorize(
            token, "enroll_x509", bounds=BOUNDS))

    def wrong_code(fixture):
        fixture.issue()
        return _from_call(
            lambda: fixture.portal.verify_code("ZZZZ-ZZZZ"))

    def expired_code(fixture):
        issued = fixture.issue()
        fixture.clock_box["now"] += 601
        return _from_call(
            lambda: fixture.portal.verify_code(issued["code"]))

    def reused_code(fixture):
        issued = fixture.issue()
        fixture.portal.verify_code(issued["code"])
        return _from_call(
            lambda: fixture.portal.verify_code(issued["code"]))

    def attempt_limit(fixture):
        issued = fixture.issue()
        for _ in range(3):
            _from_call(lambda: fixture.portal.verify_code("ZZZZ-ZZZZ"))
        # Locked: even the correct code now refuses, portal off.
        actual, reason = _from_call(
            lambda: fixture.portal.verify_code(issued["code"]))
        if fixture.portal.enabled:
            return FAIL, "portal still enabled after lockout"
        return actual, reason

    def session_action(action):
        def build(fixture):
            token = fixture.session()
            return _from_call(
                lambda: fixture.portal.authorize(token, action))
        return build

    def session_widen(fixture):
        token = fixture.session()
        wider = Bounds(verbs=("append", "delete"),
                       target_prefixes=("audit/",), max_amount=100.0,
                       envelope_hash="conformance-env")
        return _from_call(lambda: fixture.portal.authorize(
            token, "enroll_x509", bounds=wider))

    def session_generation_bump(fixture):
        token = fixture.session()
        fixture.generation_box["generation"] = GENERATION + 1
        return _from_call(lambda: fixture.portal.authorize(
            token, "enroll_x509", bounds=BOUNDS))

    def disabled_by_default(fixture):
        return _from_call(
            lambda: fixture.portal.verify_code("ABCD-EFGH"))

    def public_status_minimal(fixture):
        fixture.issue()
        status = fixture.portal.public_status()
        leaked = set(status) - {"box_name", "setup_state",
                                "store_health", "portal_enabled"}
        if leaked:
            return FAIL, f"public status leaks {sorted(leaked)}"
        return PASS, "unauthenticated surface is minimal"

    return [
        case("portal.positive-control",
             "physical-presence code mints an enroll-only session "
             "inside the operator ceiling",
             PASS, positive, control=True),
        case("portal.wrong-code",
             "wrong one-time code refuses",
             REFUSED, wrong_code),
        case("portal.expired-code",
             "expired one-time code reads UNKNOWN; operator "
             "issues a fresh code",
             UNKNOWN, expired_code),
        case("portal.reused-code",
             "one-time code is single-use; second presentation "
             "refuses",
             UNKNOWN, reused_code),
        case("portal.attempt-limit",
             "attempt limit locks the code and turns the portal "
             "off",
             UNKNOWN, attempt_limit),
        case("portal.session-cannot-list",
             "enrollment session cannot list signers",
             REFUSED, session_action("list_signers")),
        case("portal.session-cannot-revoke",
             "enrollment session cannot revoke a signer",
             REFUSED, session_action("revoke_signer")),
        case("portal.session-cannot-widen",
             "enrollment session cannot enroll past the operator "
             "bounds ceiling",
             REFUSED, session_widen),
        case("portal.session-generation-bump",
             "revocation generation bump kills live portal "
             "sessions",
             UNKNOWN, session_generation_bump),
        case("portal.disabled-by-default",
             "portal off by default; code presentation reads "
             "UNKNOWN",
             UNKNOWN, disabled_by_default),
        case("portal.public-status-minimal",
             "unauthenticated surface shows box name, setup state, "
             "and verdict class only",
             PASS, public_status_minimal),
    ]


# ------------------------------------------------------- ad_identity

def _ad_cases() -> list:
    from . import ad_identity as ad
    from .signer_adapters import Bounds as _Bounds

    def case(case_id, description, expected, run, control=False):
        return ConformanceCase(case_id, "ad_identity", description,
                               expected, run, control=control)

    def verdict_of(fn):
        def run():
            try:
                result = fn()
            except ad.AdIdentityError as exc:
                return exc.verdict, exc.reason
            verdict = result.get("verdict", PASS)
            return (PASS if verdict.startswith("PASS") else
                    REFUSED if verdict == FAIL else verdict), verdict
        return run

    def reader_with(mutator=None):
        entries = ad.mock_directory_entries()
        if mutator:
            entries = mutator(entries)
        return ad.AdIdentityReader(
            ad.SnapshotTransport(entries, label="mock"),
            base_dn="DC=example,DC=local",
            bind_identity_class="mock (no bind)",
            source_label="mock", live=False)

    def duplicate_upn(entries):
        clone = {"dn": "CN=Alice Clone,OU=People,DC=example,DC=local",
                 "attributes": dict(entries[0]["attributes"])}
        return entries + [clone]

    def template_variant(**changes):
        def mutate(entries):
            out = []
            for entry in entries:
                entry = {"dn": entry["dn"],
                         "attributes": dict(entry["attributes"])}
                if "pKICertificateTemplate" in str(
                        entry["attributes"].get("objectClass")):
                    entry["attributes"].update(changes)
                out.append(entry)
            return out
        return mutate

    def outage():
        def boom(request):
            raise ConnectionError("directory unreachable (fixture)")
        reader = ad.AdIdentityReader(boom, source_label="mock")
        return reader.resolve_identity("alice@example.local")

    def cycle():
        entries = ad.mock_directory_entries()
        for entry in entries:
            if entry["attributes"].get("cn") == ["AI-All"]:
                entry["attributes"]["memberOf"] = [
                    "CN=AI-Operators,OU=Groups,DC=example,DC=local"]
        reader = reader_with(lambda _e: entries)
        groups, _truncated = reader.group_closure(
            ["CN=AI-Operators,OU=Groups,DC=example,DC=local"])
        return {"verdict": PASS if len(groups) == 2 else FAIL}

    def bounds_never_widens():
        reader = ad.mock_reader()
        proposal = reader.propose_bounds(
            "alice@example.local",
            _Bounds(verbs=("append", "delete"),
                    target_prefixes=("audit/", "etc/"),
                    max_amount=10_000.0),
            {"AI-Operators": _Bounds(
                verbs=("append",), target_prefixes=("audit/",),
                max_amount=50.0)})
        proposed = proposal["proposed_bounds"]
        ok = (proposed["verbs"] == ["append"]
              and proposed["target_prefixes"] == ["audit/"]
              and proposed["max_amount"] == 50.0)
        return {"verdict": PASS if ok else FAIL}

    def write_surface_absent():
        names = [n for n in dir(ad.AdIdentityReader)
                 + dir(ad.SnapshotTransport)
                 if any(w in n.lower() for w in
                        ("add", "modify", "delete", "write", "bind"))]
        return {"verdict": PASS if not names else FAIL}

    def crl_case(kind):
        def run():
            fixture = _TestCa()
            other = _TestCa()
            ca_pem = fixture.pem(fixture.ca)
            if kind == "valid":
                raw = fixture.pem(fixture.good_crl)
            elif kind == "substituted":
                raw = other.pem(other.good_crl)
            else:  # fetch failure
                def fetch():
                    raise ConnectionError("CDP unreachable (fixture)")
                result = ad.refresh_crl_pin(
                    fetch, pinned_ca_pem=ca_pem, now=NOW_DT)
                return result["verdict"], result["boundaries"][0]
            result = ad.refresh_crl_pin(
                lambda: raw, pinned_ca_pem=ca_pem, now=NOW_DT)
            verdict = result["verdict"]
            return (PASS if verdict == PASS else verdict), verdict
        return run

    return [
        case("ad.resolve-user",
             "enabled user UPN resolves with nested groups",
             PASS, verdict_of(lambda: ad.mock_reader()
                              .resolve_identity(
                                  "alice@example.local")),
             control=True),
        case("ad.resolve-gmsa",
             "gMSA service account resolves as gmsa kind",
             PASS, verdict_of(lambda: ad.mock_reader()
                              .resolve_identity(
                                  "svc-orders@example.local"))),
        case("ad.template-good",
             "spec-conforming template checks PASS_WITH_BOUNDARIES "
             "(template ACL unknown in phase 1)",
             PASS, verdict_of(lambda: ad.check_template(
                 ad.mock_reader().template("Pulpo-Service-Signer"))),
             control=True),
        case("ad.ambiguous-upn",
             "two objects claiming one UPN refuse resolution",
             REFUSED, verdict_of(lambda: reader_with(duplicate_upn)
                                 .resolve_identity(
                                     "alice@example.local"))),
        case("ad.disabled-account",
             "disabled account refuses new enrollment resolution",
             REFUSED, verdict_of(lambda: ad.mock_reader()
                                 .resolve_identity(
                                     "bob@example.local"))),
        case("ad.not-found",
             "unknown identity reads UNKNOWN, never assumed",
             UNKNOWN, verdict_of(lambda: ad.mock_reader()
                                 .resolve_identity(
                                     "mallory@example.local"))),
        case("ad.directory-outage",
             "directory outage reads UNKNOWN; enrolled signers keep "
             "pinned material",
             UNKNOWN, verdict_of(outage)),
        case("ad.group-cycle",
             "nested group cycle terminates, membership bounded",
             PASS, verdict_of(cycle)),
        case("ad.template-exportable-key",
             "exportable private key template FAILs the spec check",
             REFUSED, verdict_of(lambda: ad.check_template(
                 reader_with(template_variant(
                     **{"msPKI-Private-Key-Flag": ["1"]}))
                 .template("Pulpo-Service-Signer")))),
        case("ad.template-weak-key",
             "RSA minimum below 2048 FAILs the spec check",
             REFUSED, verdict_of(lambda: ad.check_template(
                 reader_with(template_variant(
                     **{"msPKI-Minimal-Key-Size": ["1024"]}))
                 .template("Pulpo-Service-Signer")))),
        case("ad.template-missing-eku",
             "template without signer EKU FAILs the spec check",
             REFUSED, verdict_of(lambda: ad.check_template(
                 reader_with(template_variant(
                     **{"pKIExtendedKeyUsage":
                        ["1.3.6.1.5.5.7.3.1"]}))
                 .template("Pulpo-Service-Signer")))),
        case("ad.bounds-never-widens",
             "group bounds proposal is an intersection, never wider "
             "than requested or ceiling",
             PASS, verdict_of(bounds_never_widens)),
        case("ad.bounds-no-policy",
             "no matching group ceiling proposes no bounds",
             REFUSED, verdict_of(lambda: ad.mock_reader()
                                 .propose_bounds(
                                     "alice@example.local",
                                     _Bounds(verbs=("append",)),
                                     {}))),
        case("ad.write-surface-absent",
             "reader/transport expose no directory write operation",
             PASS, verdict_of(write_surface_absent)),
        case("ad.crl-refresh-valid",
             "CRL verified against pinned CA pins cleanly",
             PASS, crl_case("valid")),
        case("ad.crl-substituted-issuer",
             "CRL from a substituted issuer reads UNKNOWN, previous "
             "pin retained",
             UNKNOWN, crl_case("substituted")),
        case("ad.crl-fetch-failure",
             "CRL fetch failure reads UNKNOWN, never silent pass",
             UNKNOWN, crl_case("fetch")),
    ]


# ------------------------------------------------------- signed_act_provider

def _signed_act_cases() -> list:
    """Deployment intake battery: exact binding, one use, fail closed."""
    from . import deployment as dep
    from .signed_act_provider import signed_act_to_wire

    def case(case_id, description, expected, run, control=False):
        return ConformanceCase(case_id, "signed_act_provider",
                               description, expected, run,
                               control=control)

    def fixture(*, require_stepup=False):
        tmp = tempfile.TemporaryDirectory()
        seed, public = _ed25519_keypair()
        config = dep.parse_config({
            "deployment": {"state_dir": tmp.name},
            "lanes": {"revocation": True, "signer": True,
                      "stepup": True},
            "signed_act": {"require_stepup": require_stepup}})
        deployment = dep.Deployment.build(config)
        deployment.enrollment_store.enroll_ed25519(
            signer_id="svc-1", public_key=public, bounds=BOUNDS,
            # Adapter verify reads the wall clock, not the fixture
            # clock: validity must span both, or the battery expires
            # ~11.6 days after NOW_DT (bit 2026-12-28).
            validity={"not_before_ns": NOW_NS - 10 ** 9,
                      "not_after_ns": NOW_NS + 10 ** 18},
            generation=deployment.authority.current(),
            enrolled_by="operator-1", )
        provider = deployment.signed_act_provider
        # Fixture clock: deterministic expiry, no wall-clock flake.
        provider._clock = lambda: NOW_NS
        return tmp, seed, deployment, provider

    def act(seed, deployment, **over):
        fields = {
            "act": {"verb": "append", "target": "audit/chain",
                    "amount": 5, "subject": "operator-1",
                    "purpose": "append-audit", "nonce": "n1"},
            "signer_id": "svc-1", "adapter_kind": "local_ed25519",
            "key_id": "svc-1", "bounds": BOUNDS,
            "issued_at_ns": NOW_NS - 10,
            "expires_at_ns": NOW_NS + 60 * 10 ** 9,
            "generation": deployment.authority.current(),
            "signature": "00"}
        fields.update(over)
        unsigned = SignedAct(**fields)
        return dataclasses.replace(
            unsigned,
            signature=_ed25519_sign(seed, unsigned.payload()))

    def positive():
        tmp, seed, deployment, provider = fixture()
        with tmp:
            receipt = provider.submit_wire(
                signed_act_to_wire(act(seed, deployment)),
                subject="operator-1", purpose="append-audit")
            health = deployment.health()
            if health["lanes"]["signer"]["state"] != "wired":
                return FAIL, "signer lane not wired in health"
            return PASS, receipt["detail"]

    def wrong_subject():
        tmp, seed, deployment, provider = fixture()
        with tmp:
            return _from_call(lambda: provider.submit(
                act(seed, deployment), subject="operator-2",
                purpose="append-audit"))

    def purpose_mismatch():
        tmp, seed, deployment, provider = fixture()
        with tmp:
            return _from_call(lambda: provider.submit(
                act(seed, deployment), subject="operator-1",
                purpose="delete-everything"))

    def action_mismatch():
        tmp, seed, deployment, provider = fixture()
        with tmp:
            provider.submit(act(seed, deployment),
                            subject="operator-1",
                            purpose="append-audit")
            from . import Intent
            return _from_call(lambda: provider(
                Intent("operator-1", "append", "audit/chain", 6,
                       "s1")))

    def replay():
        tmp, seed, deployment, provider = fixture()
        with tmp:
            signed = act(seed, deployment)
            provider.submit(signed, subject="operator-1",
                            purpose="append-audit")
            return _from_call(lambda: provider.submit(
                signed, subject="operator-1",
                purpose="append-audit"))

    def expired():
        tmp, seed, deployment, provider = fixture()
        with tmp:
            return _from_call(lambda: provider.submit(
                act(seed, deployment,
                    issued_at_ns=NOW_NS - 120 * 10 ** 9,
                    expires_at_ns=NOW_NS - 60 * 10 ** 9),
                subject="operator-1", purpose="append-audit"))

    def revoked():
        tmp, seed, deployment, provider = fixture()
        with tmp:
            signed = act(seed, deployment)
            deployment.enrollment_store.revoke(
                "svc-1", revoked_by="operator-1", reason="battery")
            return _from_call(lambda: provider.submit(
                signed, subject="operator-1",
                purpose="append-audit"))

    def absent():
        tmp, seed, deployment, provider = fixture()
        with tmp:
            from . import Intent
            return _from_call(lambda: provider(
                Intent("operator-1", "append", "audit/chain", 5,
                       "s1")))

    def stepup_missing():
        tmp, seed, deployment, provider = fixture(
            require_stepup=True)
        with tmp:
            return _from_call(lambda: provider.submit(
                act(seed, deployment), subject="operator-1",
                purpose="append-audit"))

    return [
        case("signed-act.positive-control",
             "presented act verifies, queues, signer lane reads "
             "wired in deployment health",
             PASS, positive, control=True),
        case("signed-act.wrong-subject",
             "caller naming a different subject than the signed "
             "subject refuses",
             REFUSED, wrong_subject),
        case("signed-act.purpose-mismatch",
             "purpose outside the signed purpose refuses",
             REFUSED, purpose_mismatch),
        case("signed-act.action-mismatch",
             "intent amount differing from the signed amount "
             "finds no act and denies UNKNOWN",
             UNKNOWN, action_mismatch),
        case("signed-act.replay",
             "same signed act presented twice refuses",
             REFUSED, replay),
        case("signed-act.expired",
             "expired signed act refuses",
             REFUSED, expired),
        case("signed-act.revoked-signer",
             "revoked signer presents no acts",
             REFUSED, revoked),
        case("signed-act.absent",
             "no presented act for the intent denies UNKNOWN, "
             "never silent allow",
             UNKNOWN, absent),
        case("signed-act.stepup-missing",
             "deployment requiring step-up with no enrolled "
             "operator reads UNKNOWN, never a silent skip",
             UNKNOWN, stepup_missing),
    ]


# ------------------------------------------------------- deployment_config

def _deployment_cases() -> list:
    from . import deployment as dep

    def case(case_id, description, expected, run, control=False):
        return ConformanceCase(case_id, "deployment_config",
                               description, expected, run,
                               control=control)

    def parse(data):
        return lambda: _from_call(
            lambda: dep.check_config(dep.parse_config(data)))

    def lane_without_provider():
        with tempfile.TemporaryDirectory() as tmp:
            config = dep.parse_config({
                "deployment": {"state_dir": tmp},
                "lanes": {"workspace": True}})
            health = dep.Deployment.build(config).health()
            state = health["lanes"]["workspace"]["state"]
            return (UNKNOWN if state == UNKNOWN else FAIL), \
                health["lanes"]["workspace"]["detail"]

    def defaults_safe():
        config = dep.parse_config({})
        on = [lane for lane in dep.LANES if config.lane(lane)]
        if on:
            return FAIL, f"empty config enabled lanes {on}"
        return PASS, "empty config: every lane off, portal off"

    return [
        case("deployment.positive-control",
             "valid config checks clean with boundaries stated",
             PASS, parse({"lanes": {"signer": True,
                                    "stepup": True}}),
             control=True),
        case("deployment.defaults-safe",
             "empty config enables nothing; widening is never a "
             "default",
             PASS, defaults_safe),
        case("deployment.unknown-key",
             "unknown config key refuses, field named",
             REFUSED, parse({"lanes": {"signer": True,
                                       "signerr": True}})),
        case("deployment.unknown-section",
             "unknown config section refuses",
             REFUSED, parse({"surprise": {"enabled": True}})),
        case("deployment.wildcard-portal",
             "portal lane with wildcard bind refuses",
             REFUSED, parse({"lanes": {"portal": True},
                             "portal": {"bind": "0.0.0.0"}})),
        case("deployment.portal-no-bind",
             "portal lane without a setup bind refuses",
             REFUSED, parse({"lanes": {"portal": True}})),
        case("deployment.wildcard-cc",
             "Control Center wildcard bind refuses",
             REFUSED, parse({"control_center":
                             {"bind": "0.0.0.0"}})),
        case("deployment.version-mismatch",
             "unsupported config_version reads UNKNOWN, state "
             "untouched",
             UNKNOWN, parse({"deployment":
                             {"config_version": 99}})),
        case("deployment.malformed-type",
             "lane flag that is not true/false refuses",
             REFUSED, parse({"lanes": {"signer": "yes"}})),
        case("deployment.out-of-range",
             "out-of-range port refuses with the range named",
             REFUSED, parse({"portal": {"port": 70000}})),
        case("deployment.lane-without-provider",
             "enabled lane without its component reads UNKNOWN "
             "and denies, never silent allow",
             UNKNOWN, lane_without_provider),
    ]
