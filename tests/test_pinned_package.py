"""Tests for scripts/pinned_package.py (Enigma pinned-package method port)."""
import hashlib
import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import pinned_package as pp


def make_tree(root):
    (root / "pkg").mkdir(parents=True)
    (root / "pkg" / "mod.py").write_text("VALUE = 1\n")
    (root / "README.md").write_text("# synthetic\n")
    (root / "pkg" / "__pycache__").mkdir()
    (root / "pkg" / "__pycache__" / "mod.pyc").write_bytes(b"\x00junk")


class PinnedPackageTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.base = Path(self.td.name)
        self.src = self.base / "src"
        make_tree(self.src)
        self.out = self.base / "out"

    def tearDown(self):
        self.td.cleanup()

    def build(self, **kw):
        return pp.build_package(
            self.src, self.out, name="pulpo-release", version="2027-01-01",
            corpus_identity="synthetic tree; no corpus in package",
            environment={"python": "3.12"},
            residuals=["thresholds unnamed"], **kw)

    def test_deterministic_two_builds_identical(self):
        a = self.build()
        b = pp.build_package(
            self.src, self.base / "out2", name="pulpo-release",
            version="2027-01-01",
            corpus_identity="synthetic tree; no corpus in package",
            environment={"python": "3.12"}, residuals=["thresholds unnamed"])
        self.assertEqual(a["sha256"], b["sha256"])

    def test_manifest_counts_exact_and_pycache_excluded(self):
        r = self.build()
        # README, pkg/mod.py, identity.json, RESIDUALS.md, MANIFEST.sha256
        self.assertEqual(r["file_count"], 5)
        self.assertEqual(r["manifest_listed"], 4)
        v = pp.verify_package(Path(r["archive"]))
        self.assertTrue(v["ok"])
        self.assertEqual(v["checked"], 4)

    def test_identity_signer_empty(self):
        r = self.build()
        with tarfile.open(r["archive"]) as tf:
            ident = json.loads(tf.extractfile(
                "pulpo-release-2027-01-01/identity.json").read())
        self.assertEqual(ident["signer"], "")
        self.assertEqual(ident["signed_digest"], "")
        self.assertEqual(ident["name"], "pulpo-release")
        self.assertIn("corpus_identity", ident)
        self.assertIn("environment", ident)

    def test_external_manifest_carries_digest_and_counts(self):
        r = self.build()
        ext = Path(r["external_manifest"]).read_text()
        self.assertIn(r["sha256"], ext)
        self.assertIn("files in package: 5", ext)
        self.assertIn("signer: (empty", ext)

    def test_residuals_template_in_package(self):
        r = self.build()
        with tarfile.open(r["archive"]) as tf:
            text = tf.extractfile(
                "pulpo-release-2027-01-01/RESIDUALS.md").read().decode()
        self.assertIn("thresholds unnamed", text)
        self.assertIn("PASS_WITH_BOUNDARIES", text)

    def test_reconciliation_missing_expected_refused(self):
        with self.assertRaises(pp.ReconciliationError):
            self.build(expected_files=["README.md", "pkg/mod.py", "gone.py"])

    def test_reconciliation_unnamed_extra_refused(self):
        with self.assertRaises(pp.ReconciliationError):
            self.build(expected_files=["README.md"])

    def test_reconciliation_exact_passes(self):
        r = self.build(expected_files=["README.md", "pkg/mod.py"])
        self.assertEqual(r["file_count"], 5)

    def test_verify_detects_tamper(self):
        r = self.build()
        # rebuild archive with one file altered but manifest untouched
        import gzip, io
        raw = io.BytesIO()
        with tarfile.open(r["archive"]) as tf, \
                tarfile.open(fileobj=raw, mode="w") as out:
            for m in tf.getmembers():
                data = tf.extractfile(m).read()
                if m.name.endswith("mod.py"):
                    data = b"VALUE = 2\n"
                ti = tarfile.TarInfo(m.name)
                ti.size = len(data)
                out.addfile(ti, io.BytesIO(data))
        bad = self.base / "bad.tar.gz"
        with open(bad, "wb") as fh:
            with gzip.GzipFile(filename="", mode="wb", fileobj=fh,
                               mtime=0) as gz:
                gz.write(raw.getvalue())
        v = pp.verify_package(bad)
        self.assertFalse(v["ok"])
        self.assertTrue(v["mismatched"])

    def test_empty_source_refused(self):
        empty = self.base / "empty"
        empty.mkdir()
        with self.assertRaises(ValueError):
            pp.build_package(empty, self.out, name="x", version="1")

    def test_symlink_refused(self):
        (self.src / "link.py").symlink_to(self.src / "pkg" / "mod.py")
        with self.assertRaises(ValueError):
            self.build()


if __name__ == "__main__":
    unittest.main()
