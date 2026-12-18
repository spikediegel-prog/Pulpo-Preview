"""Deployment wiring: drop-in assembly layer (Mike, 2026-12-17).

One config, strict deserialize, assembled builder, per-lane
degradation to UNKNOWN, first-boot lifecycle through the deployment
(not hand-wired doubles), upgrade safety. Authentication establishes
identity; the permit remains the authority boundary.
"""
import base64
import json
import tempfile
import time
import unittest
from pathlib import Path

try:
    import cryptography  # noqa: F401
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

from pulpo.deployment import (
    Deployment, DeploymentError, check_config, example_config,
    load_config, parse_config)

ROOT = Path(__file__).resolve().parent.parent


def config_dict(tmp, **lanes):
    base = {"revocation": True, "signer": True, "stepup": True,
            "portal": True}
    base.update(lanes)
    return {
        "deployment": {"name": "Pulpo Test Box", "state_dir": tmp},
        "lanes": base,
        "portal": {"bind": "192.168.50.1"},
    }


class ConfigTests(unittest.TestCase):
    def test_defaults_safe(self):
        config = parse_config({})
        self.assertFalse(any(config.lane(lane) for lane in
                             ("revocation", "signer", "portal")))
        self.assertTrue(check_config(config)["verdict"].startswith("PASS"))

    def test_example_config_parses(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "deployment.toml"
            path.write_text(example_config())
            config = load_config(path)
            self.assertTrue(config.lane("signer"))
            self.assertFalse(config.lane("portal"))

    def test_unknown_key_and_section_refuse_named(self):
        with self.assertRaises(DeploymentError) as ctx:
            parse_config({"lanes": {"signerr": True}})
        self.assertIn("signerr", str(ctx.exception))
        with self.assertRaises(DeploymentError):
            parse_config({"surprise": {}})

    def test_wildcard_binds_refuse(self):
        with self.assertRaises(DeploymentError):
            parse_config({"lanes": {"portal": True},
                          "portal": {"bind": "0.0.0.0"}})
        with self.assertRaises(DeploymentError):
            parse_config({"lanes": {"portal": True}})
        with self.assertRaises(DeploymentError):
            parse_config({"control_center": {"bind": "*"}})

    def test_version_mismatch_unknown(self):
        with self.assertRaises(DeploymentError) as ctx:
            parse_config({"deployment": {"config_version": 99}})
        self.assertEqual(ctx.exception.verdict, "UNKNOWN")

    def test_malformed_and_range_refuse(self):
        with self.assertRaises(DeploymentError):
            parse_config({"lanes": {"signer": "yes"}})
        with self.assertRaises(DeploymentError):
            parse_config({"portal": {"port": 70000}})

    def test_ad_lane_without_source_unknown(self):
        report = check_config(parse_config(
            {"lanes": {"ad": True}}))
        self.assertEqual(report["verdict"], "UNKNOWN")
        self.assertEqual(
            report["sections"]["identity"]["verdict"], "UNKNOWN")


class BuilderTests(unittest.TestCase):
    def test_lane_without_provider_unknown_not_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = parse_config(config_dict(tmp, workspace=True))
            dep = Deployment.build(config)
            health = dep.health()
            self.assertEqual(health["lanes"]["workspace"]["state"],
                             "UNKNOWN")
            self.assertEqual(health["verdict"], "UNKNOWN")
            # Separable lanes still assembled.
            self.assertIsNotNone(dep.enrollment_store)
            self.assertIsNotNone(dep.portal)

    def test_health_reading_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            dep = Deployment.build(parse_config(config_dict(tmp)))
            health = dep.health()
            self.assertEqual(health["schema"], "pulpo.deployment.v1")
            self.assertIn("signer", health["lanes"])
            self.assertIn("authority boundary", health["boundary"])
            json.dumps(health)  # serializable, no secrets

    def test_state_survives_config_rebuild(self):
        with tempfile.TemporaryDirectory() as tmp:
            dep = Deployment.build(parse_config(config_dict(tmp)))
            enrolled = dep.stepup_store.enroll_totp(subject="mike")
            self.assertIn("manual_key", enrolled)
            # Rebuild from a fresh config object (upgrade shape):
            # state on disk is untouched and still readable.
            dep2 = Deployment.build(parse_config(config_dict(tmp)))
            reading = dep2.stepup_store.reading()
            self.assertIn("mike", reading["credentials"])


@unittest.skipUnless(HAVE_CRYPTO, "cryptography extra absent")
class FirstBootLifecycleTests(unittest.TestCase):
    def test_first_boot_through_deployment(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey)
        from pulpo import Intent, Policy
        from pulpo.authenticator_stepup import totp
        from pulpo.signer_adapters import Bounds, SignedAct

        with tempfile.TemporaryDirectory() as tmp:
            holder = {}

            def provider(intent, presenter):
                return holder["act"]

            dep = Deployment.build(
                parse_config(config_dict(tmp)),
                signed_act_provider=provider)
            # Portal bootstrap: code -> enroll-only session.
            dep.portal.enable()
            ceiling = Bounds(verbs=("append",),
                             target_prefixes=("audit/",),
                             max_amount=100.0, envelope_hash="")
            issued = dep.portal.issue_code(
                issued_by="mike", ceiling=ceiling)
            session = dep.portal.verify_code(
                issued["code"], client_id="test")[
                    "enrollment_session"]
            dep.portal.authorize(session, "enroll_x509",
                                 bounds=ceiling)
            with self.assertRaises(Exception):
                dep.portal.authorize(
                    session, "enroll_x509",
                    bounds=Bounds(verbs=("append", "delete"),
                                  target_prefixes=("audit/",),
                                  max_amount=100.0,
                                  envelope_hash=""))
            # Signer enrollment into the deployment store.
            key = Ed25519PrivateKey.generate()
            public = key.public_key().public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw)
            now = time.time_ns()
            bounds = Bounds(verbs=("append",),
                            target_prefixes=("audit/",),
                            max_amount=100.0, envelope_hash="")
            dep.enrollment_store.enroll_ed25519(
                signer_id="svc-1", public_key=public, bounds=bounds,
                validity={"not_before_ns": now - 10 ** 9,
                          "not_after_ns": now + 10 ** 15},
                generation=dep.authority.current(),
                enrolled_by="captive-portal-enrollment-session")
            dep.portal.complete_session(session)
            # Operator step-up enrollment + verify.
            enrolled = dep.stepup_store.enroll_totp(subject="mike")
            secret = base64.b32decode(
                enrolled["manual_key"]
                + "=" * (-len(enrolled["manual_key"]) % 8))
            dep.stepup_store.confirm_totp(
                subject="mike",
                code=totp(secret, at_seconds=time.time() - 30))
            minted = dep.stepup_store.verify_totp(
                subject="mike", code=totp(secret),
                purpose="cc-session",
                generation=dep.authority.current())
            self.assertIn("token", minted)
            # Permit through deployment-assembled kernel, consume once.
            unsigned = SignedAct(
                act={"verb": "append", "target": "audit/chain",
                     "amount": 5},
                signer_id="svc-1", adapter_kind="local_ed25519",
                key_id="svc-1", bounds=bounds,
                issued_at_ns=now - 10,
                expires_at_ns=now + 10 ** 12,
                generation=dep.authority.current(), signature="00")
            import dataclasses
            holder["act"] = dataclasses.replace(
                unsigned,
                signature=key.sign(unsigned.payload()).hex())
            kernel = dep.kernel(Policy(
                allowed_actions=frozenset({"append"}), max_cost=100))
            intent = Intent("mike", "append", "audit/chain", 5, "s1")
            decision = kernel.evaluate(intent)
            self.assertIsNotNone(decision.permit, decision.reason)
            self.assertTrue(kernel.consume(decision.permit, intent))
            self.assertFalse(kernel.consume(decision.permit, intent))
            # Revoke + generation bump denies new permits.
            dep.enrollment_store.revoke(
                "svc-1", revoked_by="mike", reason="lifecycle done")
            dep.authority.bump()
            denied = dep.kernel(Policy(
                allowed_actions=frozenset({"append"}),
                max_cost=100)).evaluate(intent)
            self.assertIsNone(denied.permit)
            health = dep.health()
            self.assertEqual(
                health["stores"]["signer_enrollment"]["signers"], 1)


class CliAndUnitsTests(unittest.TestCase):
    def test_cli_deploy_check_and_example(self):
        from pulpo.cli import main
        import io
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "deployment.toml"
            path.write_text(example_config())
            out = io.StringIO()
            import sys
            argv = sys.argv
            try:
                sys.argv = ["pulpo", "deploy", "check",
                            "--config", str(path)]
                with redirect_stdout(out):
                    code = main()
            finally:
                sys.argv = argv
            self.assertEqual(code, 0)
            self.assertIn("deployment config", out.getvalue())

    def test_systemd_units_hardened(self):
        units = ROOT / "installer" / "systemd"
        for name in ("pulpo-kernel.service",
                     "pulpo-control-center.service",
                     "pulpo-portal.service"):
            text = (units / name).read_text()
            self.assertIn("NoNewPrivileges=true", text, name)
            self.assertIn("ProtectSystem=strict", text, name)
        portal = (units / "pulpo-portal.service").read_text()
        self.assertIn("ConditionPathExists", portal)


if __name__ == "__main__":
    unittest.main()
