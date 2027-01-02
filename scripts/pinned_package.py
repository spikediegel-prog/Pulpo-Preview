#!/usr/bin/env python3
"""Pinned release packaging for Pulpo (ported from the Enigma examination
package method, 2027-01-01).

One deterministic archive per release: internal MANIFEST.sha256 listing
every file except itself, external manifest carrying the archive digest
and exact counts, identity tuple (name/version/corpus/environment) with
signer fields EMPTY — a human signs the exact digest; unsigned means not
released. Completeness reconciliation against an expected file set
refuses missing or unnamed files. Clean-extract verification re-checks
the internal manifest from a fresh extract, never from the source tree.

This tool packages and verifies only. It issues no permits, mutates no
canonical state, holds no signing credential, and cuts no release by
itself. Claim classification: Verified for manifest/digest mechanics
(tests), Proposed for release-process adoption.
"""
import argparse
import gzip
import hashlib
import io
import json
import re
import tarfile
import tempfile
from pathlib import Path

FIXED_MTIME = 1767225600  # deterministic member timestamps
EXCLUDED_PARTS = {"__pycache__", ".git"}
GENERATED = {"identity.json", "RESIDUALS.md", "MANIFEST.sha256"}


class ReconciliationError(ValueError):
    """Expected file set and actual file set disagree."""


def _sha_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _collect(source):
    files = {}
    for p in sorted(Path(source).rglob("*")):
        rel = p.relative_to(source)
        if any(part in EXCLUDED_PARTS for part in rel.parts):
            continue
        if p.is_symlink():
            raise ValueError(f"symlink refused in package source: {rel}")
        if p.is_file():
            files[rel.as_posix()] = p.read_bytes()
    return files


def _residuals_text(name, version, residuals):
    lines = [f"# {name} {version} — residuals",
             "",
             "Verdict: PASS_WITH_BOUNDARIES (tested, not closed) until "
             "each residual below is closed by independent reproduction, "
             "not builder tests alone.",
             "",
             "## Residuals / UNKNOWN",
             ""]
    lines += [f"- {r}" for r in residuals] or ["- (none named — name them)"]
    lines += ["", "## Signing", "",
              "Signer fields in identity.json are empty. A human signs the "
              "exact archive SHA-256 in the external manifest; unsigned "
              "means not released.", ""]
    return "\n".join(lines)


def build_package(source, output_dir, *, name, version,
                  corpus_identity="", environment=None, residuals=(),
                  expected_files=None):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", name):
        raise ValueError("bounded package name required")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", version):
        raise ValueError("bounded version required")
    files = _collect(source)
    if not files:
        raise ValueError("empty package source refused")
    clash = GENERATED & set(files)
    if clash:
        raise ValueError(f"source already contains generated files: {clash}")
    if expected_files is not None:
        expected, actual = set(expected_files), set(files)
        if expected != actual:
            raise ReconciliationError(
                f"missing={sorted(expected - actual)} "
                f"unnamed={sorted(actual - expected)}")
    identity = {
        "name": name, "version": version,
        "corpus_identity": corpus_identity,
        "environment": environment or {},
        "file_count": len(files) + len(GENERATED),
        "manifest_listed": len(files) + len(GENERATED) - 1,
        "verdict": "PASS_WITH_BOUNDARIES (tested, not closed)",
        "signer": "", "signed_digest": "",
        "signing_instruction": "A human signs the exact archive SHA-256 "
                               "in the external manifest; unsigned = not "
                               "released",
    }
    files["identity.json"] = (json.dumps(identity, indent=1,
                                         sort_keys=True) + "\n").encode()
    files["RESIDUALS.md"] = _residuals_text(name, version,
                                            list(residuals)).encode()
    manifest = "".join(f"{_sha_bytes(files[f])}  {f}\n"
                       for f in sorted(files))
    files["MANIFEST.sha256"] = manifest.encode()

    pkg = f"{name}-{version}"
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w",
                      format=tarfile.PAX_FORMAT) as tf:
        for f in sorted(files):
            ti = tarfile.TarInfo(f"{pkg}/{f}")
            ti.size = len(files[f])
            ti.mtime = FIXED_MTIME
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = ""
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(files[f]))
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    archive = out / f"{pkg}.tar.gz"
    with open(archive, "wb") as fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=fh,
                           mtime=0) as gz:
            gz.write(raw.getvalue())
    digest = _sha_bytes(archive.read_bytes())
    external = out / f"{pkg}.external-manifest.txt"
    external.write_text(
        f"{digest}  {pkg}.tar.gz\n"
        f"# files in package: {len(files)} "
        f"(internal MANIFEST.sha256 lists {len(files) - 1})\n"
        f"# signer: (empty — a human signs this exact digest)\n")
    result = {"archive": str(archive), "sha256": digest,
              "file_count": len(files),
              "manifest_listed": len(files) - 1,
              "external_manifest": str(external)}
    check = verify_package(archive)
    if not check["ok"]:
        raise RuntimeError(f"clean-extract verification failed: {check}")
    return result


def verify_package(archive):
    """Clean-extract check: internal manifest vs extracted bytes."""
    with tempfile.TemporaryDirectory() as td:
        with tarfile.open(archive) as tf:
            tf.extractall(td, filter="data")
        roots = [p for p in Path(td).iterdir() if p.is_dir()]
        if len(roots) != 1:
            return {"ok": False, "checked": 0,
                    "mismatched": ["package root not singular"]}
        root = roots[0]
        manifest_path = root / "MANIFEST.sha256"
        if not manifest_path.is_file():
            return {"ok": False, "checked": 0,
                    "mismatched": ["MANIFEST.sha256 missing"]}
        listed = {}
        for line in manifest_path.read_text().splitlines():
            digest, _, rel = line.partition("  ")
            listed[rel] = digest
        actual = {p.relative_to(root).as_posix()
                  for p in root.rglob("*") if p.is_file()}
        mismatched = []
        for rel, digest in sorted(listed.items()):
            p = root / rel
            if not p.is_file() or _sha_bytes(p.read_bytes()) != digest:
                mismatched.append(rel)
        unnamed = sorted(actual - set(listed) - {"MANIFEST.sha256"})
        mismatched += [f"unnamed:{u}" for u in unnamed]
        return {"ok": not mismatched, "checked": len(listed),
                "mismatched": mismatched}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--source", type=Path, required=True)
    b.add_argument("--output-dir", type=Path, required=True)
    b.add_argument("--name", required=True)
    b.add_argument("--version", required=True)
    b.add_argument("--corpus-identity", default="")
    b.add_argument("--residual", action="append", default=[])
    v = sub.add_parser("verify")
    v.add_argument("archive", type=Path)
    args = ap.parse_args(argv)
    if args.cmd == "build":
        print(json.dumps(build_package(
            args.source, args.output_dir, name=args.name,
            version=args.version, corpus_identity=args.corpus_identity,
            residuals=args.residual), indent=1))
    else:
        result = verify_package(args.archive)
        print(json.dumps(result, indent=1))
        return 0 if result["ok"] else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
