"""GPU audit verification wiring: kernel injection, fallback, signer exclusion.

The GPU is an accelerator, never an authority. These tests pin the wiring
contract in ``GovernanceKernel.verify_audit()``:

- an injected verifier is used for unsigned chains (and only those);
- a signer-configured chain never enters the GPU path;
- a missing GPU or any GPU runtime failure falls back to the CPU report,
  which remains the authoritative verification and fails closed.

The real GPU helper's CPU-side linkage checks are exercised without
hardware by running ``verify_audit_gpu`` with its digest step replaced by
the CPU reference implementation. No test here needs PyTorch or a GPU.
"""

import sys
import unittest
from unittest.mock import patch

from pulpo import GovernanceKernel, Policy
from pulpo.audit_parallel import AuditVerificationEngine
from pulpo.gpu_acceleration import (
    GpuAuditVerifier,
    cpu_record_digests,
    cpu_record_hashes,
    verify_audit_gpu,
)
from pulpo.kernel import StateIntegrityError
from pulpo.state import AuditSigner, InMemoryKernelState, SQLiteKernelState

# TEST secret only: keys nothing real, exists so the suite is reproducible.
HMAC_SECRET = bytes.fromhex("33" * 32)


def _chain_state(count=3, *, signer=None):
    state = InMemoryKernelState(audit_signer=signer)
    for index in range(count):
        state.append("probe", {"v": index}, 1_000_000 + index)
    return state


def _delta_chain(*, bad_root=False):
    """A hash-consistent 3-record chain whose last record carries a delta.

    The record hash is computed over the body as given, so the hash chain
    itself is consistent either way; only the delta_root linkage differs.
    """
    import hashlib
    import json

    def canonical(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()

    records, previous, previous_delta_root = [], "0" * 64, "0" * 64
    for index in range(3):
        body = {
            "event": "probe",
            "payload": {"v": index},
            "previous_hash": previous,
            "timestamp_ns": 1_000_000 + index,
        }
        if index == 2:
            body["delta"] = "some-delta"
            body["previous_delta_root"] = previous_delta_root
            if bad_root:
                body["delta_root"] = "f" * 64
            else:
                body["delta_root"] = hashlib.sha256(
                    canonical(
                        {
                            "previous_delta_root": previous_delta_root,
                            "delta": "some-delta",
                        }
                    )
                ).hexdigest()
        digest = hashlib.sha256(canonical(body)).hexdigest()
        records.append({**body, "hash": digest})
        previous, previous_delta_root = digest, digest
    return records


def _kernel(state, **kwargs):
    return GovernanceKernel(Policy(frozenset({"read"}), 0), state=state, **kwargs)


def _cpu_record_digests(records, **_kwargs):
    """Adapter: the CPU reference digest, accepting the GPU helper's kwargs.

    ``verify_audit_gpu`` calls ``gpu_record_digests(records, device=...,
    implementation=...)``; the bare CPU reference takes only ``records``,
    so patching it in directly raised ``TypeError`` on every call and the
    kernel's fallback silently answered every "via GPU" test from the CPU
    report instead — the helper was never exercised. The adapter keeps the
    helper's call shape and the CPU's digests.
    """

    return cpu_record_digests(records)


class _ReferenceGpuVerifier:
    """Test double: the real GPU helper's checks, CPU-computed digests.

    Delegates to ``verify_audit_gpu`` with the digest step replaced by the
    CPU reference, so the helper's chain-linkage and hash-comparison logic
    is exercised exactly as the GPU path would exercise it — without a GPU.
    """

    def __init__(self, *, available=True, error=None):
        self._available = available
        self._error = error
        self.calls = []

    def available(self):
        return self._available

    def verify_records(self, records):
        self.calls.append(list(records))
        if self._error is not None:
            raise self._error
        with patch(
            "pulpo.gpu_acceleration.gpu_record_digests", _cpu_record_digests
        ):
            return verify_audit_gpu(records)


class _RefusingVerifier:
    """Test double: available, but refuses every chain it is given."""

    def available(self):
        return True

    def verify_records(self, records):
        return False


class GpuAuditVerifierUnitTests(unittest.TestCase):
    def test_invalid_device_and_implementation_rejected_at_construction(self):
        with self.assertRaises(ValueError):
            GpuAuditVerifier(device="metal")
        with self.assertRaises(ValueError):
            GpuAuditVerifier(implementation="opencl")

    def test_available_is_false_without_torch(self):
        # Simulate a machine without PyTorch, whatever this host has.
        with patch.dict(sys.modules, {"torch": None}):
            self.assertFalse(GpuAuditVerifier().available())

    def test_verify_records_raises_without_torch(self):
        state = _chain_state(2)
        with patch.dict(sys.modules, {"torch": None}):
            verifier = GpuAuditVerifier()
            self.assertFalse(verifier.available())
            with self.assertRaisesRegex(RuntimeError, "PyTorch"):
                verifier.verify_records(state.audit)

    def test_verify_records_empty_chain_needs_no_gpu(self):
        # The helper returns True for an empty chain before touching the GPU.
        with patch.dict(sys.modules, {"torch": None}):
            self.assertTrue(GpuAuditVerifier().verify_records([]))


class KernelGpuWiringTests(unittest.TestCase):
    def test_gpu_verifier_used_for_unsigned_chain(self):
        state = _chain_state(3)
        verifier = _ReferenceGpuVerifier()
        kernel = _kernel(state, gpu_audit_verifier=verifier)
        # Construction runs a boot verification; clear it so the count
        # below measures only the explicit verify_audit() call.
        verifier.calls.clear()
        self.assertTrue(kernel.verify_audit())
        self.assertEqual(1, len(verifier.calls))
        self.assertEqual(3, len(verifier.calls[0]))

    def test_reference_gpu_verifier_actually_runs_the_helper(self):
        # Regression: the double used to patch gpu_record_digests with the
        # bare CPU reference, whose signature lacks the device/implementation
        # kwargs verify_audit_gpu passes, so every call raised TypeError and
        # the kernel's fallback answered from the CPU report instead — the
        # helper was never exercised. A valid chain must return True here.
        state = _chain_state(3)
        verifier = _ReferenceGpuVerifier()
        self.assertTrue(verifier.verify_records(state.audit))

    def test_kernel_construction_refuses_chain_the_verifier_refuses(self):
        # The injected verifier's verdict decides, including at boot: a
        # verifier that refuses a valid chain makes construction fail
        # closed rather than falling back to the CPU report.
        state = _chain_state(3)
        with self.assertRaises(StateIntegrityError):
            _kernel(state, gpu_audit_verifier=_RefusingVerifier())

    def test_gpu_helper_rejects_bad_delta_root_that_hash_math_accepts(self):
        # The GPU helper checks delta-root linkage; the CPU report does
        # not (the delta-audit projection is not adopted, so state-built
        # chains never carry delta fields). A hash-consistent chain with
        # a wrong delta_root is therefore rejected by the helper while
        # the hash math alone accepts it. Fail-closed direction.
        bad = _delta_chain(bad_root=True)
        self.assertEqual(
            cpu_record_hashes(bad), [record["hash"] for record in bad]
        )
        with patch("pulpo.gpu_acceleration.gpu_record_digests", _cpu_record_digests):
            self.assertFalse(verify_audit_gpu(bad))
        good = _delta_chain(bad_root=False)
        with patch("pulpo.gpu_acceleration.gpu_record_digests", _cpu_record_digests):
            self.assertTrue(verify_audit_gpu(good))

    def test_tampered_stored_hash_rejected_via_gpu(self):
        state = _chain_state(3)
        verifier = _ReferenceGpuVerifier()
        kernel = _kernel(state, gpu_audit_verifier=verifier)
        verifier.calls.clear()
        kernel._state._audit[1]["hash"] = "f" * 64
        self.assertFalse(kernel.verify_audit())
        self.assertEqual(1, len(verifier.calls))

    def test_malformed_record_shape_refused_via_gpu(self):
        # A hash-consistent record whose payload is not a dict
        # recomputes consistently, so the GPU path used to accept it.
        # The record shape is part of what verification proves.
        state = _chain_state(3)
        verifier = _ReferenceGpuVerifier()
        kernel = _kernel(state, gpu_audit_verifier=verifier)
        state.append("probe", ["not", "a", "dict"], 1_000_003)
        self.assertFalse(kernel.verify_audit())

    def test_tampered_payload_rejected_via_gpu(self):
        state = _chain_state(3)
        verifier = _ReferenceGpuVerifier()
        kernel = _kernel(state, gpu_audit_verifier=verifier)
        kernel._state._audit[1]["payload"]["v"] = 999
        self.assertFalse(kernel.verify_audit())

    def test_broken_chain_link_rejected_via_gpu(self):
        state = _chain_state(3)
        verifier = _ReferenceGpuVerifier()
        kernel = _kernel(state, gpu_audit_verifier=verifier)
        kernel._state._audit[2]["previous_hash"] = "0" * 64
        self.assertFalse(kernel.verify_audit())

    def test_gpu_unavailable_falls_back_to_cpu_report(self):
        state = _chain_state(3)
        verifier = _ReferenceGpuVerifier(available=False)
        kernel = _kernel(state, gpu_audit_verifier=verifier)
        self.assertTrue(kernel.verify_audit())
        self.assertEqual([], verifier.calls)

    def test_gpu_runtime_error_falls_back_to_cpu_report(self):
        state = _chain_state(3)
        verifier = _ReferenceGpuVerifier(error=RuntimeError("no GPU here"))
        kernel = _kernel(state, gpu_audit_verifier=verifier)
        # The boot verification at construction already fell back to CPU;
        # clear it so the count below measures only the explicit call.
        verifier.calls.clear()
        self.assertTrue(kernel.verify_audit())
        self.assertEqual(1, len(verifier.calls))

    def test_gpu_error_on_tampered_chain_falls_back_to_cpu_verdict(self):
        state = _chain_state(3)
        verifier = _ReferenceGpuVerifier(error=RuntimeError("no GPU here"))
        kernel = _kernel(state, gpu_audit_verifier=verifier)
        kernel._state._audit[0]["hash"] = "f" * 64
        self.assertFalse(kernel.verify_audit())

    def test_default_kernel_verifies_on_cpu_without_verifier(self):
        state = _chain_state(3)
        kernel = _kernel(state)
        self.assertTrue(kernel.verify_audit())

    def test_signer_chain_never_enters_gpu_path(self):
        state = _chain_state(3, signer=AuditSigner(HMAC_SECRET))
        verifier = _ReferenceGpuVerifier()
        kernel = _kernel(state, gpu_audit_verifier=verifier)
        self.assertTrue(kernel.verify_audit())
        self.assertEqual([], verifier.calls)

    def test_engine_path_takes_precedence_over_gpu(self):
        state = SQLiteKernelState(":memory:")
        self.addCleanup(state._connection.close)
        state.append("probe", {"v": 1}, 1)
        verifier = _ReferenceGpuVerifier()
        with AuditVerificationEngine(workers=0, cache_size=0) as engine:
            kernel = _kernel(
                state,
                audit_verification_engine=engine,
                gpu_audit_verifier=verifier,
            )
            self.assertTrue(kernel.verify_audit())
        self.assertEqual([], verifier.calls)


if __name__ == "__main__":
    unittest.main()
