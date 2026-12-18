"""Build45 dev-bundle regression tests (2026-12-18).

Fresh install failed: bundled libgfortran5 demanded an exact
gcc-14-base the frozen base did not carry. Covers the
satisfiability gate (exact-version unmet, satisfiable passes,
alternatives/provides) and _fetch_deb cache validation (stale
cached .deb pruned and re-downloaded, matching cache reused).
"""
import io
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "installer"))
import dev_bundle_gate as gate  # noqa: E402


def make_deb(path, package, version, depends="", provides=""):
    control = f"Package: {package}\nVersion: {version}\nArchitecture: amd64\n"
    if depends:
        control += f"Depends: {depends}\n"
    if provides:
        control += f"Provides: {provides}\n"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        data = control.encode()
        info = tarfile.TarInfo("./control")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    body = buf.getvalue()
    name = b"control.tar.gz/ "
    header = (name.ljust(16) + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6)
              + b"100644".ljust(8) + str(len(body)).encode().ljust(10) + b"`\n")
    assert len(header) == 60
    def member(name, payload):
        h = (name.ljust(16) + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6)
             + b"100644".ljust(8) + str(len(payload)).encode().ljust(10) + b"`\n")
        return h + payload + (b"\n" if len(payload) % 2 else b"")
    Path(path).write_bytes(b"!<arch>\n" + member(b"debian-binary", b"2.0\n")
                           + header + body + (b"\n" if len(body) % 2 else b""))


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

    def test_version_compare(self):
        self.assertLess(gate.compare_versions("1.0~rc1", "1.0"), 0)
        self.assertGreater(gate.compare_versions("1:1.0", "2.0"), 0)
        self.assertEqual(gate.compare_versions("14.2.0-4ubuntu2~24.04.2",
                                               "14.2.0-4ubuntu2~24.04.2"), 0)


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

    def _run_fetch(self, get_stub_body):
        get = self.root / "apt-get-stub"
        get.write_text(get_stub_body, encoding="utf-8")
        get.chmod(0o755)
        script = (
            f'source "{self.fn}"\n'
            f'EXTRA_DEBS="{self.extra}"\n'
            f'APT_CACHE="{self.cache_stub}"\n'
            f'APT_GET="{get}"\n'
            '_fetch_deb libgfortran5\n')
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

    def test_matching_cache_reused_without_download(self):
        cached = self.extra / "libgfortran5_2.0-1_amd64.deb"
        make_deb(cached, "libgfortran5", "2.0-1")
        result = self._run_fetch("#!/bin/bash\nexit 99\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("libgfortran5_2.0-1_amd64.deb", result.stdout)


if __name__ == "__main__":
    unittest.main()
