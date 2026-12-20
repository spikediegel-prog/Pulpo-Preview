"""Harvest of canonical #355/#358/#373/#371 (token/presenter generation).

Equivalence verdict: Preview already carried token authentication at
consume (explicit-secret kernels), signed expiry + store second layer,
presenter binding token v3 with literal-True verifiers, and the
service boundary. The gaps reproduced on main 0c0c97a and closed here
are the Codex fix rounds the original same-day ports predated:
payload detachment (#355 Repro C), policy pinning (#355 Repro D),
the 24h permit-TTL ceiling (#358), nonce retention / full-cache
refusal, artifact roots, and the socket frame deadline (#371).
"""

from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from pulpo.kernel import GovernanceKernel, Intent, MAX_PERMIT_TTL_NS, Policy, StateIntegrityError
from pulpo.service import KernelService, KernelServiceClient, ServiceRefusal, _recv_frame, loopback_transport
from pulpo.state import InMemoryKernelState

INTENT = Intent("agent", "read", "resource://x", 1)


def kernel(**kw):
    return GovernanceKernel(Policy(frozenset({"read"}), 10), secret=b"s" * 32, **kw)


class WriterCustodyTests(unittest.TestCase):
    def test_append_payload_detached(self):
        state = InMemoryKernelState()
        payload = {"x": {"y": 1}}
        state.append("e", payload, 1)
        payload["x"]["y"] = 99
        payload["z"] = 2
        self.assertEqual({"x": {"y": 1}}, state.audit[-1]["payload"])

    def test_append_unique_payload_detached(self):
        state = InMemoryKernelState()
        payload = {"id": "a", "v": 1}
        state.append_unique("e", "id", "a", payload, 1)
        payload["v"] = 99
        self.assertEqual(1, state.audit[-1]["payload"]["v"])

    def test_policy_reassignment_fails_closed(self):
        k = kernel()
        decision = k.evaluate(INTENT)
        self.assertEqual("allow", decision.outcome)
        k.policy = Policy(frozenset({"read", "write"}), 100)
        with self.assertRaises(StateIntegrityError):
            k.evaluate(Intent("agent", "write", "resource://x", 50))
        with self.assertRaises(StateIntegrityError):
            k.consume(decision.permit, INTENT)

    def test_equal_policy_replacement_is_not_drift(self):
        k = kernel()
        k.policy = Policy(frozenset({"read"}), 10)
        self.assertEqual("allow", k.evaluate(INTENT).outcome)

    def test_state_minted_permit_cannot_be_spent(self):
        k = kernel()
        digest = k.intent_hash(INTENT)
        k._state.issue_permit("forged-token", digest, "policy_satisfied", 1)
        self.assertFalse(k.consume("forged-token", INTENT))


class PermitTtlCeilingTests(unittest.TestCase):
    def test_ceiling_boundary(self):
        Policy(frozenset({"read"}), 1, permit_ttl_ns=MAX_PERMIT_TTL_NS)
        with self.assertRaises(ValueError):
            Policy(frozenset({"read"}), 1, permit_ttl_ns=MAX_PERMIT_TTL_NS + 1)


class ServiceCodexFixTests(unittest.TestCase):
    def _service(self, **kw):
        clock = [2_000_000]
        svc = KernelService(kernel(clock=lambda: clock[0]), b"svc-secret",
                            clock=lambda: clock[0], max_request_ttl_ns=500_000, **kw)
        client = KernelServiceClient(loopback_transport(svc), b"svc-secret",
                                     clock=lambda: clock[0], request_ttl_ns=400_000)
        return clock, svc, client

    def test_full_nonce_cache_refuses_instead_of_evicting(self):
        clock, _svc, client = self._service(nonce_cache_limit=2)
        client.evaluate(INTENT)
        client.evaluate(INTENT)
        with self.assertRaises(ServiceRefusal) as ctx:
            client.evaluate(INTENT)
        self.assertIn("request_nonce_cache_full", str(ctx.exception))
        # Once the live nonces expire, the cache prunes and serves again.
        clock[0] += 500_001
        client.evaluate(INTENT)

    def test_artifact_roots_confine_completion_verb(self):
        with tempfile.TemporaryDirectory() as root:
            _clock, svc, _client = self._service(artifact_roots=[root])
            seen = {}
            svc._kernel.record_target_completion = lambda **kw: seen.update(kw) or {"ok": True}
            args = dict(target_id="t", version=1, target_hash="h", intent_hash="i",
                        timestamp_ns=1)
            with self.assertRaises(ServiceRefusal):
                svc._verb_record_target_completion({**args, "artifact_path": "/etc/passwd"})
            svc._verb_record_target_completion(
                {**args, "artifact_path": str(Path(root) / "a.bin")})
            self.assertTrue(seen["artifact_path"].startswith(str(Path(root).resolve())))

    def test_frame_read_deadline(self):
        class FakeSock:
            def settimeout(self, _t):
                pass
            def recv(self, _n):
                raise AssertionError("recv must not run past the deadline")
        with self.assertRaises(ServiceRefusal) as ctx:
            _recv_frame(FakeSock(), deadline=time.monotonic() - 1)
        self.assertIn("transport_read_timeout", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
