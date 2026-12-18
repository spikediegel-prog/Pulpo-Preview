"""Build45 installer assembly: firstboot provisioner + image shape.

Firstboot negatives that must hold: partial state refuses
UNKNOWN and writes nothing; complete state is idempotent
(byte-for-byte untouched); secrets distinct, 0600, never in the
result; portal never enabled; default policy is read/plan only.
Installer statics: cryptography pinned in build-iso, deployment
assembly step present with no baked secrets/portal, kernel unit
path, system CC state home, live-session inertness, remove-live
per-user CC cleanup.
"""

import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INSTALLER = ROOT / "installer"


def _read(path):
    return Path(path).read_text(encoding="utf-8")


class FirstbootTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.etc = Path(self.tmp.name) / "etc" / "pulpo"
        self.state = Path(self.tmp.name) / "var" / "lib" / "pulpo"

    def _provision(self):
        from pulpo.firstboot import provision_firstboot
        return provision_firstboot(etc_dir=self.etc,
                                   state_dir=self.state, owner=None)

    def test_fresh_provision_secrets_policy_no_portal(self):
        result = self._provision()
        self.assertEqual(result["verdict"], "PASS_WITH_BOUNDARIES")
        service = (self.etc / "service-secret").read_text().strip()
        kernel = (self.etc / "kernel-secret").read_text().strip()
        self.assertTrue(service)
        self.assertTrue(kernel)
        self.assertNotEqual(service, kernel)
        for name in ("service-secret", "kernel-secret", "policy.json"):
            mode = stat.S_IMODE((self.etc / name).stat().st_mode)
            self.assertEqual(mode, 0o600, name)
        policy = json.loads((self.etc / "policy.json").read_text())
        self.assertEqual(policy, {"allowed_actions": ["read", "plan"],
                                  "max_cost": 1})
        self.assertNotIn("write", policy["allowed_actions"])
        # No secret value leaks into the result.
        blob = json.dumps(result)
        self.assertNotIn(service, blob)
        self.assertNotIn(kernel, blob)
        # Portal never enabled by firstboot.
        self.assertFalse((self.etc / "portal-enabled").exists())
        self.assertFalse((self.etc / "portal.env").exists())
        self.assertFalse(result["portal_enabled"])
        # Config written from example, portal lane off.
        config = (self.etc / "deployment.toml").read_text()
        self.assertIn("portal = false", config)
        # State dirs 0700.
        for sub in ("", "control-center", "signer-enrollment",
                    "authenticator-stepup"):
            mode = stat.S_IMODE((self.state / sub).stat().st_mode)
            self.assertEqual(mode, 0o700, sub)

    def test_idempotent_second_run_untouched(self):
        self._provision()
        before = {name: (self.etc / name).read_bytes()
                  for name in ("service-secret", "kernel-secret",
                               "policy.json", "deployment.toml")}
        result = self._provision()
        self.assertEqual(result["verdict"], "PASS")
        for name, data in before.items():
            self.assertEqual((self.etc / name).read_bytes(), data, name)

    def test_partial_state_refuses_unknown_writes_nothing(self):
        from pulpo.firstboot import FirstbootError
        self.etc.mkdir(parents=True)
        (self.etc / "service-secret").write_text("only-one\n")
        with self.assertRaises(FirstbootError) as ctx:
            self._provision()
        self.assertEqual(ctx.exception.verdict, "UNKNOWN")
        self.assertIn("partial", ctx.exception.reason)
        self.assertFalse((self.etc / "policy.json").exists())
        self.assertFalse((self.etc / "kernel-secret").exists())
        self.assertFalse((self.etc / "deployment.toml").exists())

    def test_equal_secrets_refuse_unknown(self):
        from pulpo.firstboot import FirstbootError
        self.etc.mkdir(parents=True)
        for name in ("service-secret", "kernel-secret"):
            path = self.etc / name
            path.write_text("same-secret\n")
            os.chmod(path, 0o600)
        (self.etc / "policy.json").write_text(
            json.dumps({"allowed_actions": ["read"], "max_cost": 1}))
        with self.assertRaises(FirstbootError) as ctx:
            self._provision()
        self.assertEqual(ctx.exception.verdict, "UNKNOWN")

    def test_world_readable_secret_refuses_unknown(self):
        from pulpo.firstboot import FirstbootError
        self._provision()
        os.chmod(self.etc / "kernel-secret", 0o644)
        with self.assertRaises(FirstbootError) as ctx:
            self._provision()
        self.assertEqual(ctx.exception.verdict, "UNKNOWN")

    def test_existing_config_content_untouched(self):
        self.etc.mkdir(parents=True)
        custom = '[deployment]\nname = "Mine"\nconfig_version = 1\n'
        (self.etc / "deployment.toml").write_text(custom)
        self._provision()
        self.assertEqual((self.etc / "deployment.toml").read_text(),
                         custom)

    def test_cli_firstboot_json_no_secrets(self):
        from pulpo.cli import main
        import contextlib
        import io
        import sys
        from unittest import mock
        out = io.StringIO()
        argv = ["pulpo", "deploy", "firstboot",
                "--etc-dir", str(self.etc),
                "--state-dir", str(self.state),
                "--owner", "", "--json"]
        with mock.patch.object(sys, "argv", argv), \
                contextlib.redirect_stdout(out):
            rc = main()
        self.assertEqual(rc, 0)
        result = json.loads(out.getvalue())
        self.assertEqual(result["verdict"], "PASS_WITH_BOUNDARIES")
        service = (self.etc / "service-secret").read_text().strip()
        self.assertNotIn(service, out.getvalue())


class InstallerAssemblyStaticTests(unittest.TestCase):
    def test_build_iso_pins_cryptography_and_imports_rootfs(self):
        text = _read(INSTALLER / "build-iso.sh")
        self.assertIn('"cryptography==50.0.2"', text)
        self.assertIn("authority stack import failed in rootfs", text)
        self.assertIn("conformance-receipt.txt", text)

    def test_build_iso_step_4i_assembly_no_baked_secrets(self):
        text = _read(INSTALLER / "build-iso.sh")
        self.assertIn("[4i] deployment assembly", text)
        for unit in ("pulpo-firstboot", "pulpo-kernel",
                     "pulpo-control-center", "pulpo-portal"):
            self.assertIn(unit, text)
        self.assertIn("usr/lib/sysusers.d/pulpo.conf", text)
        self.assertIn("usr/lib/tmpfiles.d/pulpo.conf", text)
        self.assertIn("BUILD-PROVENANCE", text)
        self.assertIn("portal marker baked into image", text)
        self.assertIn("baked into image; firstboot generates it", text)
        # Portal not in the wants loop.
        wants = text.split("for u in pulpo-firstboot pulpo-kernel "
                           "pulpo-control-center; do")[1]
        self.assertNotIn("pulpo-portal", wants.split("done")[0])

    def test_kernel_unit_path_and_firstboot_ordering(self):
        text = _read(INSTALLER / "systemd" / "pulpo-kernel.service")
        self.assertIn("ExecStart=/usr/local/bin/pulpo serve", text)
        self.assertNotIn("ExecStart=/usr/bin/pulpo", text)
        self.assertIn("pulpo-firstboot.service", text)
        self.assertIn("ConditionKernelCommandLine=!boot=casper", text)

    def test_system_cc_state_home_unified(self):
        text = _read(INSTALLER / "systemd"
                     / "pulpo-control-center.service")
        self.assertIn(
            "Environment=PULPO_CC_HOME=/var/lib/pulpo/control-center",
            text)
        self.assertIn(
            "Environment=PULPO_SIGNER_STORE="
            "/var/lib/pulpo/signer-enrollment", text)
        self.assertIn("ConditionKernelCommandLine=!boot=casper", text)

    def test_firstboot_unit_shape(self):
        text = _read(INSTALLER / "systemd" / "pulpo-firstboot.service")
        self.assertIn("ExecStart=/usr/local/bin/pulpo deploy firstboot",
                      text)
        self.assertIn("ConditionPathExists=!/etc/pulpo/policy.json",
                      text)
        self.assertIn("ConditionKernelCommandLine=!boot=casper", text)
        self.assertIn("Before=pulpo-kernel.service "
                      "pulpo-control-center.service", text)
        self.assertNotIn("portal-enabled", text.split("ExecStart")[1])

    def test_portal_unit_still_marker_gated(self):
        text = _read(INSTALLER / "systemd" / "pulpo-portal.service")
        self.assertIn("ConditionPathExists=/etc/pulpo/portal-enabled",
                      text)

    def test_verify_clean_iso_deployment_checks(self):
        text = _read(INSTALLER / "verify-clean-iso.sh")
        self.assertIn("deployment assembly file missing", text)
        self.assertIn("cryptography (authority extra) missing", text)
        self.assertIn("baked secret/portal state present", text)
        self.assertIn("BUILD-PROVENANCE does not stamp", text)

    def test_remove_live_user_cc_wants(self):
        script = INSTALLER / "calamares" / "remove-live-packages.sh"
        text = _read(script)
        self.assertIn("remove_live_user_cc_wants", text)
        with tempfile.TemporaryDirectory() as tmp:
            wants = (Path(tmp) / "etc/systemd/user"
                     / "default.target.wants")
            wants.mkdir(parents=True)
            link = wants / "pulpo-control-center.service"
            link.symlink_to(
                "/usr/lib/systemd/user/pulpo-control-center.service")
            result = subprocess.run(
                ["bash", "-c",
                 f'source "{script}"; '
                 f'remove_live_user_cc_wants "{tmp}"'],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0,
                             result.stdout + result.stderr)
            self.assertFalse(link.exists() or link.is_symlink())
            # Idempotent when absent.
            result = subprocess.run(
                ["bash", "-c",
                 f'source "{script}"; '
                 f'remove_live_user_cc_wants "{tmp}"'],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
