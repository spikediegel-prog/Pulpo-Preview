"""Build45 dev-bundle regression tests (2026-12-18).

Fresh install failed: bundled libgfortran5 demanded an exact
gcc-14-base the frozen base did not carry. Covers the
satisfiability gate (exact-version unmet, satisfiable passes,
alternatives/provides) and _fetch_deb cache validation (stale
cached .deb pruned and re-downloaded, matching cache reused).

Build46 first run: gate then stopped the build on
control.tar.zst (current Ubuntu compression, unreadable by
stdlib tarfile). Covers zstd control via unzstd pipe and via
dpkg-deb -f fallback, and loud failure with neither tool.

Build46 fresh install then failed a second way: Depends-
satisfiable but not install-consistent (vim-runtime breaks
installed vim-tiny; systemd exact-deps on upgraded
libsystemd0). Covers final-state Breaks/reverse-dep checks,
the consistent bundle passing, and dpkg --no-act simulation.
"""
import io
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "installer"))
import dev_bundle_gate as gate  # noqa: E402


def make_deb(path, package, version, depends="", provides="",
             compression="gz", breaks="", conflicts="", arch="amd64"):
    control = f"Package: {package}\nVersion: {version}\nArchitecture: {arch}\n"
    control += "Maintainer: Test <test@example.invalid>\n"
    if depends:
        control += f"Depends: {depends}\n"
    if provides:
        control += f"Provides: {provides}\n"
    if breaks:
        control += f"Breaks: {breaks}\n"
    if conflicts:
        control += f"Conflicts: {conflicts}\n"
    buf = io.BytesIO()
    mode = "w:" if compression == "zst" else f"w:{compression}"
    with tarfile.open(fileobj=buf, mode=mode) as tf:
        data = control.encode()
        info = tarfile.TarInfo("./control")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    body = buf.getvalue()
    if compression == "zst":
        zstd = shutil.which("zstd")
        if not zstd:
            raise unittest.SkipTest("zstd binary required for zst fixture")
        body = subprocess.run([zstd, "-c", "-q"], input=body,
                              capture_output=True, check=True).stdout
    def member(name, payload):
        assert len(name) <= 16, name
        h = (name.ljust(16) + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6)
             + b"100644".ljust(8) + str(len(payload)).encode().ljust(10) + b"`\n")
        assert len(h) == 60
        return h + payload + (b"\n" if len(payload) % 2 else b"")
    # ar member names cap at 16 chars: control.tar.zst is exactly
    # 15, so the trailing slash real .debs carry still fits.
    name = f"control.tar.{compression}/".encode()
    data_buf = io.BytesIO()
    with tarfile.open(fileobj=data_buf, mode="w:gz"):
        pass
    Path(path).write_bytes(b"!<arch>\n" + member(b"debian-binary", b"2.0\n")
                           + member(name, body)
                           + member(b"data.tar.gz", data_buf.getvalue()))


class GateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.bundle = self.root / "bundle"
        self.bundle.mkdir()
        self.manifest = self.root / "filesystem.manifest"
        self.manifest.write_text(
            "gcc-14-base\t14.2.0-4ubuntu2~24.04.2\nlibc6\t2.39-0ubuntu8\n",
            encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_exact_version_unmet_names_pair(self):
        make_deb(self.bundle / "libgfortran5_14.3_amd64.deb", "libgfortran5",
                 "14.3.0-1", depends="gcc-14-base (= 14.3.0-1), libc6 (>= 2.34)")
        failures = gate.check_bundle(self.manifest, self.bundle)
        self.assertEqual(len(failures), 1)
        self.assertIn("libgfortran5", failures[0])
        self.assertIn("gcc-14-base (= 14.3.0-1)", failures[0])
        self.assertIn("14.2.0-4ubuntu2~24.04.2", failures[0])

    def test_satisfiable_bundle_passes(self):
        make_deb(self.bundle / "libgfortran5_14.2_amd64.deb", "libgfortran5",
                 "14.2.0-4ubuntu2~24.04.2",
                 depends="gcc-14-base (= 14.2.0-4ubuntu2~24.04.2)")
        make_deb(self.bundle / "vim_9_amd64.deb", "vim", "9.1",
                 depends="libgfortran5 (>= 14), absent-pkg | libc6")
        self.assertEqual(gate.check_bundle(self.manifest, self.bundle), [])

    def test_absent_dependency_fails(self):
        make_deb(self.bundle / "x_1_amd64.deb", "x", "1", depends="nope (>= 1)")
        self.assertEqual(len(gate.check_bundle(self.manifest, self.bundle)), 1)

    def test_zstd_control_bundle_read_and_checked(self):
        # Build46 shape: cdebconf-style control.tar.zst in bundle.
        make_deb(self.bundle / "cdebconf_0.271ubuntu3_amd64.deb",
                 "cdebconf", "0.271ubuntu3",
                 depends="libc6 (>= 2.34)", compression="zst")
        make_deb(self.bundle / "libgfortran5_14.3_amd64.deb",
                 "libgfortran5", "14.3.0-1",
                 depends="gcc-14-base (= 14.3.0-1)", compression="zst")
        failures = gate.check_bundle(self.manifest, self.bundle)
        self.assertEqual(len(failures), 1)
        self.assertIn("gcc-14-base (= 14.3.0-1)", failures[0])

    def test_zstd_control_dpkg_deb_fallback(self):
        if not shutil.which("dpkg-deb"):
            self.skipTest("dpkg-deb required for fallback test")
        deb = self.bundle / "cdebconf_0.271ubuntu3_amd64.deb"
        make_deb(deb, "cdebconf", "0.271ubuntu3",
                 depends="libc6 (>= 2.34)", compression="zst")
        real_which = gate.shutil.which
        gate.shutil.which = (
            lambda name: None if name in ("unzstd", "zstd")
            else real_which(name))
        try:
            fields = gate.read_control(deb)
        finally:
            gate.shutil.which = real_which
        self.assertEqual(fields["Package"], "cdebconf")
        self.assertEqual(fields["Version"], "0.271ubuntu3")
        self.assertIn("libc6", fields["Depends"])

    def test_zstd_control_no_tool_fails_loudly(self):
        deb = self.bundle / "cdebconf_0.271ubuntu3_amd64.deb"
        make_deb(deb, "cdebconf", "0.271ubuntu3", compression="zst")
        real_which = gate.shutil.which
        gate.shutil.which = lambda name: None
        try:
            with self.assertRaises(ValueError) as ctx:
                gate.read_control(deb)
        finally:
            gate.shutil.which = real_which
        self.assertIn("cannot read zstd control", str(ctx.exception))
        self.assertIn("cdebconf", str(ctx.exception))

    def test_base_provides_from_dpkg_status(self):
        # Build46 bundle shape: manifest carries libreadline8t64,
        # cdebconf Depends libreadline8, satisfied on target via
        # Provides the manifest cannot show.
        self.manifest.write_text(
            "libreadline8t64:amd64\t8.2-4build1\nlibc6\t2.39-0ubuntu8\n",
            encoding="utf-8")
        make_deb(self.bundle / "cdebconf_0.271ubuntu3_amd64.deb",
                 "cdebconf", "0.271ubuntu3",
                 depends="libreadline8 (>= 6.0)", compression="zst")
        failures = gate.check_bundle(self.manifest, self.bundle)
        self.assertEqual(len(failures), 1)
        self.assertIn("libreadline8=absent", failures[0])
        status = self.root / "status"
        status.write_text(
            "Package: libreadline8t64\n"
            "Status: install ok installed\n"
            "Version: 8.2-4build1\n"
            "Provides: libreadline8 (= 8.2-4build1)\n\n"
            "Package: removed-pkg\n"
            "Status: deinstall ok config-files\n"
            "Provides: libreadline8 (= 1.0)\n",
            encoding="utf-8")
        self.assertEqual(
            gate.check_bundle(self.manifest, self.bundle,
                              dpkg_status_path=status), [])

    def test_missing_dpkg_status_fails_loudly(self):
        make_deb(self.bundle / "x_1_amd64.deb", "x", "1")
        with self.assertRaises(OSError):
            gate.check_bundle(self.manifest, self.bundle,
                              dpkg_status_path=self.root / "nope")

    def test_version_compare(self):
        self.assertLess(gate.compare_versions("1.0~rc1", "1.0"), 0)
        self.assertGreater(gate.compare_versions("1:1.0", "2.0"), 0)
        self.assertEqual(gate.compare_versions("14.2.0-4ubuntu2~24.04.2",
                                               "14.2.0-4ubuntu2~24.04.2"), 0)

    def _status(self, paragraphs):
        status = self.root / "status"
        status.write_text("\n\n".join(paragraphs) + "\n", encoding="utf-8")
        return status

    def test_breaks_against_installed_fails_naming_pair(self):
        # Build46 shape: bundled vim-runtime .22 breaks installed
        # vim-tiny .20, which the bundle did not upgrade.
        self.manifest.write_text(
            "vim-tiny\t2:9.1.0016-1ubuntu7.20\nlibc6\t2.39-0ubuntu8\n",
            encoding="utf-8")
        status = self._status([
            "Package: vim-tiny\nStatus: install ok installed\n"
            "Version: 2:9.1.0016-1ubuntu7.20\n"
            "Depends: vim-common (= 2:9.1.0016-1ubuntu7.20)",
            "Package: vim-common\nStatus: install ok installed\n"
            "Version: 2:9.1.0016-1ubuntu7.20",
            "Package: libc6\nStatus: install ok installed\n"
            "Version: 2.39-0ubuntu8",
        ])
        make_deb(self.bundle / "vim-runtime_22_all.deb", "vim-runtime",
                 "2:9.1.0016-1ubuntu7.22",
                 breaks="vim-tiny (<< 2:9.1.0016-1ubuntu7.22)")
        failures = gate.check_bundle(self.manifest, self.bundle,
                                     dpkg_status_path=status)
        self.assertTrue(any("vim-runtime" in f and "Breaks" in f
                            and "vim-tiny" in f for f in failures),
                        failures)
        # Bundling the vim-tiny/vim-common upgrades (what the
        # resolver does) makes the same bundle consistent.
        make_deb(self.bundle / "vim-tiny_22_amd64.deb", "vim-tiny",
                 "2:9.1.0016-1ubuntu7.22",
                 depends="vim-common (= 2:9.1.0016-1ubuntu7.22)")
        make_deb(self.bundle / "vim-common_22_all.deb", "vim-common",
                 "2:9.1.0016-1ubuntu7.22")
        self.assertEqual(
            gate.check_bundle(self.manifest, self.bundle,
                              dpkg_status_path=status), [])

    def test_reverse_exact_dep_on_bundle_upgrade_fails(self):
        # Build46 shape: bundle upgrades libsystemd0 alone;
        # installed systemd exact-deps on the old version.
        self.manifest.write_text(
            "systemd\t255.4-1ubuntu8\nlibsystemd0\t255.4-1ubuntu8\n",
            encoding="utf-8")
        status = self._status([
            "Package: systemd\nStatus: install ok installed\n"
            "Version: 255.4-1ubuntu8\n"
            "Depends: libsystemd0 (= 255.4-1ubuntu8)",
            "Package: libsystemd0\nStatus: install ok installed\n"
            "Version: 255.4-1ubuntu8",
        ])
        make_deb(self.bundle / "libsystemd0_9_amd64.deb", "libsystemd0",
                 "255.4-1ubuntu8.9")
        failures = gate.check_bundle(self.manifest, self.bundle,
                                     dpkg_status_path=status)
        self.assertTrue(any("installed systemd" in f
                            and "libsystemd0 (= 255.4-1ubuntu8)" in f
                            for f in failures), failures)
        make_deb(self.bundle / "systemd_9_amd64.deb", "systemd",
                 "255.4-1ubuntu8.9",
                 depends="libsystemd0 (= 255.4-1ubuntu8.9)")
        self.assertEqual(
            gate.check_bundle(self.manifest, self.bundle,
                              dpkg_status_path=status), [])

    def test_conflicts_against_final_state_fails(self):
        self.manifest.write_text("oldpkg\t1.0\n", encoding="utf-8")
        status = self._status([
            "Package: oldpkg\nStatus: install ok installed\nVersion: 1.0",
        ])
        make_deb(self.bundle / "newpkg_1_amd64.deb", "newpkg", "1.0",
                 conflicts="oldpkg")
        failures = gate.check_bundle(self.manifest, self.bundle,
                                     dpkg_status_path=status)
        self.assertTrue(any("Conflicts" in f and "oldpkg" in f
                            for f in failures), failures)

    def test_dpkg_simulation_passes_consistent_bundle(self):
        if not shutil.which("dpkg"):
            self.skipTest("dpkg required for simulation test")
        self.manifest.write_text("libc6\t2.39-0ubuntu8\n", encoding="utf-8")
        status = self._status([
            "Package: libc6\nStatus: install ok installed\n"
            "Version: 2.39-0ubuntu8\nArchitecture: amd64",
        ])
        make_deb(self.bundle / "vim_9_amd64.deb", "vim", "9.1",
                 depends="libc6 (>= 2.34)")
        self.assertEqual(
            gate.check_bundle(self.manifest, self.bundle,
                              dpkg_status_path=status, simulate=True), [])

    def test_dpkg_simulation_fails_naming_dpkg_error(self):
        if not shutil.which("dpkg"):
            self.skipTest("dpkg required for simulation test")
        self.manifest.write_text("libc6\t2.39-0ubuntu8\n", encoding="utf-8")
        status = self._status([
            "Package: libc6\nStatus: install ok installed\n"
            "Version: 2.39-0ubuntu8\nArchitecture: amd64",
        ])
        # dpkg --no-act tolerates unmet Depends and ordinary
        # Breaks/Conflicts (static checks catch those, and
        # dev-setup's retry loop lands ordering); its hard
        # catch is a package dpkg itself refuses, e.g. wrong
        # architecture slipped into the bundle.
        make_deb(self.bundle / "vim_9_arm64.deb", "vim", "9.1",
                 arch="arm64")
        failures = gate.check_bundle(self.manifest, self.bundle,
                                     dpkg_status_path=status,
                                     simulate=True)
        self.assertTrue(any("dpkg --no-act simulation failed" in f
                            for f in failures), failures)

    def test_simulation_without_status_fails_loudly(self):
        make_deb(self.bundle / "x_1_amd64.deb", "x", "1")
        failures = gate.check_bundle(self.manifest, self.bundle,
                                     simulate=True)
        self.assertTrue(any("without --dpkg-status" in f
                            for f in failures), failures)


class FetchDebTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.extra = self.root / "extra-debs"
        self.extra.mkdir()
        text = (ROOT / "installer/build-iso.sh").read_text(encoding="utf-8")
        start = text.index("# _fetch_deb BEGIN")
        end = text.index("# _fetch_deb END") + len("# _fetch_deb END")
        self.fn = self.root / "fetch.sh"
        self.fn.write_text(text[start:end] + "\n", encoding="utf-8")
        self.cache_stub = self.root / "apt-cache"
        self.cache_stub.write_text(
            "#!/bin/bash\necho '  Candidate: 2.0-1'\n", encoding="utf-8")
        self.cache_stub.chmod(0o755)
        self.get_stub = self.root / "apt-get"
        self.get_stub.write_text(
            "#!/bin/bash\n# download <pkg>: create candidate .deb in cwd\n"
            "python3 - \"$2\" <<'PY'\n"
            "import sys; sys.path.insert(0, r'" + str(ROOT / "tests") + "')\n"
            "PY\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def _run_fetch(self, get_stub_body, fetch_args="libgfortran5"):
        get = self.root / "apt-get-stub"
        get.write_text(get_stub_body, encoding="utf-8")
        get.chmod(0o755)
        script = (
            f'source "{self.fn}"\n'
            f'EXTRA_DEBS="{self.extra}"\n'
            f'APT_CACHE="{self.cache_stub}"\n'
            f'APT_GET="{get}"\n'
            f'_fetch_deb {fetch_args}\n')
        return subprocess.run(["bash", "-c", script],
                              capture_output=True, text=True, timeout=60)

    def test_stale_cache_pruned_and_redownloaded(self):
        stale = self.extra / "libgfortran5_1.0-1_amd64.deb"
        make_deb(stale, "libgfortran5", "1.0-1")
        fresh_src = self.root / "fresh.deb"
        make_deb(fresh_src, "libgfortran5", "2.0-1")
        result = self._run_fetch(
            f'#!/bin/bash\ncp "{fresh_src}" ./libgfortran5_2.0-1_amd64.deb\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(stale.exists(), "stale cached .deb must be pruned")
        self.assertIn("libgfortran5_2.0-1_amd64.deb", result.stdout)
        self.assertIn("pruning stale", result.stderr)

    def test_exact_version_cache_reused_over_candidate(self):
        # Resolver chose 1.5-1 while apt candidate is 2.0-1:
        # the pinned version wins, cache and download alike.
        cached = self.extra / "libgfortran5_1.5-1_amd64.deb"
        make_deb(cached, "libgfortran5", "1.5-1")
        result = self._run_fetch("#!/bin/bash\nexit 99\n",
                                 fetch_args="libgfortran5 1.5-1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("libgfortran5_1.5-1_amd64.deb", result.stdout)

    def test_matching_cache_reused_without_download(self):
        cached = self.extra / "libgfortran5_2.0-1_amd64.deb"
        make_deb(cached, "libgfortran5", "2.0-1")
        result = self._run_fetch("#!/bin/bash\nexit 99\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("libgfortran5_2.0-1_amd64.deb", result.stdout)


if __name__ == "__main__":
    unittest.main()
