import ast
import time
import unittest
from pathlib import Path

from pulpo import GovernanceKernel, Intent, Policy
from pulpo.grom_bank_canonical import CanonicalGromBankGate
from pulpo.kernel_wiring import WiringConfig
from pulpo.policy_bytecode import Program, compile_rules
from pulpo.revocation_wiring import CanonicalRevocationAuthority
from pulpo.service import KernelService, KernelServiceClient, loopback_transport
from pulpo.signer_adapters import Bounds as SignerBounds, SignedAct, SignerRegistry, cloud_kms_adapter
from pulpo.workspace_blocks import Bounds
from pulpo.workspace_canonical import CanonicalWorkspaceGate

POLICY = Policy(allowed_actions=frozenset({"pay"}), max_cost=1000)
INTENT = Intent("mike", "pay", "vendor/acme", 500, "s1")


def kernel(wiring=None):
    return GovernanceKernel(POLICY, wiring=wiring)


class KernelWiringTests(unittest.TestCase):
    def test_default_off_legacy_permit(self):
        d = kernel().evaluate(INTENT)
        self.assertIsNotNone(d.permit)
        d2 = kernel(WiringConfig()).evaluate(INTENT)
        self.assertIsNotNone(d2.permit)

    def test_enabled_missing_component_unknown_deny(self):
        d = kernel(WiringConfig(bytecode=True)).evaluate(INTENT)
        self.assertEqual((d.outcome, d.reason),
                         ("deny", "wiring_unknown_revocation_authority"))

    def test_bytecode_deny_and_require_approval_narrow_only(self):
        auth = CanonicalRevocationAuthority()
        prog = compile_rules([{"when": {"amount_gt": 100}, "then": "deny"}])
        d = kernel(WiringConfig(bytecode=True, authority=auth,
                                bytecode_program=prog)).evaluate(INTENT)
        self.assertEqual((d.outcome, d.permit), ("deny", None))
        prog2 = compile_rules([{"when": {"verb_in": ["pay"]},
                                "then": "require_approval"}])
        d2 = kernel(WiringConfig(bytecode=True, authority=auth,
                                 bytecode_program=prog2)).evaluate(INTENT)
        self.assertEqual(d2.outcome, "require_approval")
        self.assertIsNone(d2.permit)

    def test_malformed_bytecode_unknown_deny(self):
        auth = CanonicalRevocationAuthority()
        d = kernel(WiringConfig(bytecode=True, authority=auth,
                                bytecode_program=Program((), b"\x7f"))
                   ).evaluate(INTENT)
        self.assertEqual(d.reason, "wiring_unknown_bytecode")

    def test_revocation_unknown_after_shootdown_failure(self):
        auth = CanonicalRevocationAuthority()
        auth.register_consumer("x", lambda gen: False)
        self.assertIsNone(auth.bump())
        d = kernel(WiringConfig(revocation=True, authority=auth)).evaluate(INTENT)
        self.assertEqual(d.reason, "wiring_unknown_generation")

    def test_workspace_current_then_stale_after_bump(self):
        auth = CanonicalRevocationAuthority()
        base = kernel()
        gate = CanonicalWorkspaceGate(auth, policy_hash=base.policy_hash,
                                      policy_version=1)
        block = gate.allocate(principal="mike", session_id="s1",
                              intent_hash=base.intent_hash(INTENT),
                              bounds=Bounds(10, 5))
        cfg = WiringConfig(workspace=True, authority=auth,
                           workspace_gate=gate,
                           workspace_provider=lambda i, p: block)
        self.assertIsNotNone(kernel(cfg).evaluate(INTENT).permit)
        auth.bump()
        d = kernel(cfg).evaluate(INTENT)
        self.assertEqual(d.reason, "wiring_workspace_refused")

    def test_signer_valid_mismatch_and_revoked(self):
        auth = CanonicalRevocationAuthority()
        gen = auth.current()
        bounds = SignerBounds(("pay",), ("vendor/",), 1000.0, "env")
        reg = SignerRegistry()
        reg.register("svc", cloud_kms_adapter(
            provider="aws", key_id="k1", key_resource="arn",
            verifier=lambda p, s: True), bounds)
        now = time.time_ns()
        act = SignedAct({"verb": "pay", "target": "vendor/acme",
                         "amount": 500}, "svc", "cloud_kms", "k1", bounds,
                        now - 10, now + 10 ** 12, gen, "ab" * 32)
        cfg = WiringConfig(signer=True, authority=auth, signer_registry=reg,
                           signed_act_provider=lambda i, p: act)
        self.assertIsNotNone(kernel(cfg).evaluate(INTENT).permit)
        bad = SignedAct({"verb": "pay", "target": "vendor/other",
                         "amount": 500}, "svc", "cloud_kms", "k1", bounds,
                        now - 10, now + 10 ** 12, gen, "ab" * 32)
        cfg2 = WiringConfig(signer=True, authority=auth, signer_registry=reg,
                            signed_act_provider=lambda i, p: bad)
        self.assertEqual(kernel(cfg2).evaluate(INTENT).reason,
                         "wiring_signer_act_mismatch")
        auth.bump()
        self.assertEqual(kernel(cfg).evaluate(INTENT).reason,
                         "wiring_signer_refused")

    def test_grom_subject_current_and_revoked(self):
        auth = CanonicalRevocationAuthority()
        gate = CanonicalGromBankGate(auth)
        subject = ("bank", "a" * 64)
        cfg = WiringConfig(grom_bank=True, authority=auth,
                           grom_bank_gate=gate,
                           grom_subject_provider=lambda i, p: subject)
        self.assertIsNotNone(kernel(cfg).evaluate(INTENT).permit)
        gate.revoke(subject_kind="bank", subject_hash="a" * 64)
        self.assertEqual(kernel(cfg).evaluate(INTENT).reason,
                         "wiring_grom_bank_refused")

    def test_provider_exception_unknown(self):
        auth = CanonicalRevocationAuthority()
        def boom(i, p):
            raise RuntimeError("down")
        cfg = WiringConfig(workspace=True, authority=auth,
                           workspace_gate=object(), workspace_provider=boom)
        self.assertEqual(kernel(cfg).evaluate(INTENT).reason,
                         "wiring_unknown_workspace")

    def test_service_wiring_status_read_only(self):
        auth = CanonicalRevocationAuthority()
        k = kernel(WiringConfig(revocation=True, authority=auth))
        svc = KernelService(k, "test-secret")
        client = KernelServiceClient(loopback_transport(svc), "test-secret")
        status = client.wiring_status()
        self.assertTrue(status["flags"]["revocation"])
        self.assertEqual(status["authority_effect"], "narrow_only")
        self.assertTrue(auth.wired)

    def test_no_allow_or_consume_path_in_module(self):
        tree = ast.parse(Path("pulpo/kernel_wiring.py").read_text())
        names = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        self.assertNotIn("consume", names)
        src = Path("pulpo/kernel_wiring.py").read_text()
        self.assertNotIn("group_commit", src.replace(
            "never\n  group-commit", "").replace("never_group_commit", ""))


if __name__ == "__main__":
    unittest.main()
