#!/usr/bin/env python3
"""Dev-bundle install-consistency gate (build45/46 fixes, 2026-12-18).

Build45's dev ISO failed fresh install: bundled libgfortran5
demanded an exact gcc-14-base version the frozen base image did
not carry, and dpkg --configure -a cascaded. The bundle is
assembled from the live archive while the base is frozen, so
before an ISO ships, every bundled .deb's Depends/Pre-Depends
must be satisfiable by base-manifest union bundle versions.
This gate parses the .deb control files directly (stdlib only,
no python-zstandard dependency) and fails loudly naming each
unmet pair. Alternatives (|) pass when any branch is met;
Provides satisfies unversioned (and versioned, when declared)
deps.

Build46 then failed fresh install a second way: the bundle was
Depends-satisfiable but not install-consistent. The closure
excluded Breaks/Conflicts and bundled every package whose apt
candidate had moved past the frozen base (46 of 78 were base
upgrades), so bundled vim-runtime broke installed vim-tiny and
12 installed packages held exact-version Depends on upgraded
libraries (systemd on libsystemd0, ...). With --dpkg-status
the gate therefore also checks the FINAL state (base installed
overridden by bundle): bundled Breaks/Conflicts against it,
and reverse Depends of installed packages the bundle changes.
With --dpkg-simulate it additionally runs dpkg --no-act
--auto-deconfigure against a copy of the base status and
fails naming dpkg's own error. Auto-deconfigure in the
simulation only proves no hard conflict beyond ordering:
dev-setup.sh re-runs dpkg -i + --configure -a until every
bundle package is installed, which is what lets a Breaks
resolved by a same-bundle upgrade (vim-tiny) land; the
final-state checks above prove nothing is left broken.

Current Ubuntu .debs compress control.tar with zstd, which
stdlib tarfile cannot read. For control.tar.zst the gate pipes
the member through unzstd (or zstd -d) when present and falls
back to `dpkg-deb -f`; with neither tool it fails loudly
naming the package rather than passing blind.
"""
import argparse
import io
import re
import shutil
import tempfile
import subprocess
import sys
import tarfile
from pathlib import Path


def _ver_parts(v):
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e) if e.isdigit() else 0
    if "-" in v:
        upstream, revision = v.rsplit("-", 1)
    else:
        upstream, revision = v, "0"
    return epoch, upstream, revision


def _order(ch):
    if ch == "~":
        return -1
    if ch.isalpha():
        return ord(ch)
    if ch.isdigit():
        return 0
    if ch:
        return ord(ch) + 256
    return 0


def _cmp_fragment(a, b):
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            oa = _order(a[i]) if i < len(a) else 0
            ob = _order(b[j]) if j < len(b) else 0
            if oa != ob:
                return -1 if oa < ob else 1
            if i < len(a):
                i += 1
            if j < len(b):
                j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        first_diff = 0
        while i < len(a) and j < len(b) and a[i].isdigit() and b[j].isdigit():
            if not first_diff:
                first_diff = (ord(a[i]) > ord(b[j])) - (ord(a[i]) < ord(b[j]))
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def compare_versions(a, b):
    ea, ua, ra = _ver_parts(a)
    eb, ub, rb = _ver_parts(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = _cmp_fragment(ua, ub)
    return c if c else _cmp_fragment(ra, rb)


def _satisfies(have, relation, want):
    if have is None:
        # Unversioned Provides: satisfies an unversioned dep,
        # never a versioned Depends/Breaks (perl-base Breaks
        # perl-modules (<< 5.38.2~) vs a virtual perl-modules
        # provided without a version is not a break).
        return relation is None
    if relation is None:
        return True
    c = compare_versions(have, want)
    return {"<<": c < 0, "<=": c <= 0, "=": c == 0,
            ">=": c >= 0, ">>": c > 0,
            "<": c <= 0, ">": c >= 0}[relation]


def _parse_control_text(text):
    fields, key = {}, None
    for line in text.splitlines():
        if line[:1] in (" ", "\t") and key:
            fields[key] += " " + line.strip()
        elif ":" in line:
            key, _, val = line.partition(":")
            fields[key.strip()] = val.strip()
    return fields


def _control_from_tar(body, mode, deb_path):
    with tarfile.open(fileobj=io.BytesIO(body), mode=mode) as tf:
        for member in tf.getmembers():
            if member.name.lstrip("./") == "control":
                text = tf.extractfile(member).read().decode("utf-8", "replace")
                return _parse_control_text(text)
    raise ValueError(f"no control file in {deb_path}")


def _read_control_zstd(body, deb_path):
    """control.tar.zst: unzstd pipe first, dpkg-deb -f fallback.

    Neither tool (or a tool failure) is a loud ValueError: the
    gate must never pass a bundle it could not read.
    """
    errors = []
    for argv in (["unzstd", "-c"], ["zstd", "-d", "-c"]):
        exe = shutil.which(argv[0])
        if not exe:
            continue
        try:
            proc = subprocess.run([exe] + argv[1:], input=body,
                                  capture_output=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as exc:
            errors.append(f"{argv[0]}: {exc}")
            continue
        if proc.returncode == 0 and proc.stdout:
            return _control_from_tar(proc.stdout, "r:", deb_path)
        errors.append(
            f"{argv[0]} exited {proc.returncode}: "
            + proc.stderr.decode("utf-8", "replace").strip()[:200])
    exe = shutil.which("dpkg-deb")
    if exe:
        try:
            proc = subprocess.run([exe, "-f", str(deb_path)],
                                  capture_output=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as exc:
            errors.append(f"dpkg-deb: {exc}")
        else:
            if proc.returncode == 0 and proc.stdout:
                return _parse_control_text(
                    proc.stdout.decode("utf-8", "replace"))
            errors.append(
                f"dpkg-deb exited {proc.returncode}: "
                + proc.stderr.decode("utf-8", "replace").strip()[:200])
    detail = "; ".join(errors) if errors else "no unzstd/zstd/dpkg-deb on PATH"
    raise ValueError(
        f"cannot read zstd control in {deb_path}: {detail}")


def read_control(deb_path):
    data = Path(deb_path).read_bytes()
    if not data.startswith(b"!<arch>\n"):
        raise ValueError(f"not a .deb: {deb_path}")
    off = 8
    while off + 60 <= len(data):
        header = data[off:off + 60]
        name = header[0:16].decode("ascii", "replace").strip()
        size = int(header[48:58].decode("ascii", "replace").strip() or 0)
        body = data[off + 60:off + 60 + size]
        if name.startswith("control.tar"):
            member = name.rstrip("/")
            if member == "control.tar.zst":
                return _read_control_zstd(body, deb_path)
            mode = {"control.tar": "r:", "control.tar.gz": "r:gz",
                    "control.tar.xz": "r:xz",
                    "control.tar.bz2": "r:bz2"}.get(member)
            if mode is None:
                raise ValueError(f"unsupported control compression in {deb_path}: {name}")
            return _control_from_tar(body, mode, deb_path)
        off += 60 + size + (size % 2)
    raise ValueError(f"no control.tar in {deb_path}")


_DEP_RE = re.compile(
    r"^\s*([a-z0-9][a-z0-9+.-]*)(?::[a-z0-9-]+)?"
    r"(?:\s*\(\s*(<<|<=|=|>=|>>|<|>)\s*([^)]+?)\s*\))?"
    r"(?:\s*\[[^\]]*\])?\s*$")


def parse_depends(value):
    groups = []
    for group in value.split(","):
        alts = []
        for alt in group.split("|"):
            m = _DEP_RE.match(alt)
            if m:
                alts.append((m.group(1), m.group(2), m.group(3)))
        if alts:
            groups.append(alts)
    return groups


def _add_provides(available, fields):
    for prov in parse_depends(fields.get("Provides", "")):
        for pkg, rel, ver in prov:
            if rel == "=" and ver:
                available.setdefault(pkg, ver)
            else:
                available.setdefault(pkg, None)


def _installed_from_status(text):
    installed = {}
    for paragraph in text.split("\n\n"):
        fields = _parse_control_text(paragraph)
        if fields.get("Status") == "install ok installed" and "Package" in fields:
            installed[fields["Package"].split(":")[0]] = fields
    return installed


def _own_provides(fields):
    return {pkg for prov in parse_depends(fields.get("Provides", ""))
            for pkg, _rel, _ver in prov}


def _dpkg_simulate(debs, dpkg_status_path):
    """dpkg --no-act against a copy of the base status.

    --auto-deconfigure: unpack ordering inside one dpkg -i batch
    can hit a Breaks that a same-bundle upgrade resolves
    (vim-runtime unpacks before vim-tiny); dev-setup's retry
    loop lands that in the target. The simulation proves there
    is no harder conflict; final-state checks prove the result
    is consistent. Missing dpkg is a loud failure, never a
    silent pass.
    """
    exe = shutil.which("dpkg")
    if not exe:
        return ["dpkg simulation not run: dpkg not on PATH"]
    with tempfile.TemporaryDirectory() as tmp:
        admindir = Path(tmp) / "var" / "lib" / "dpkg"
        (admindir / "info").mkdir(parents=True)
        shutil.copyfile(dpkg_status_path, admindir / "status")
        env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
               "DEBIAN_FRONTEND": "noninteractive"}
        try:
            proc = subprocess.run(
                [exe, f"--root={tmp}", f"--admindir={admindir}",
                 "--no-act", "--auto-deconfigure", "-i"]
                + [str(d) for d in debs],
                capture_output=True, timeout=300, env=env)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return [f"dpkg simulation could not run: {exc}"]
    if proc.returncode == 0:
        return []
    lines = [ln.strip() for ln in
             (proc.stdout + proc.stderr).decode("utf-8", "replace").splitlines()
             if "files list file" not in ln
             and ("dpkg: error" in ln or "breaks" in ln
                  or "depends on" in ln or "conflicts" in ln
                  or "Errors were encountered" in ln)]
    detail = "; ".join(lines[:6]) or f"dpkg exited {proc.returncode}"
    return [f"dpkg --no-act simulation failed: {detail}"]


def check_bundle(manifest_path, bundle_dir, dpkg_status_path=None,
                 simulate=False):
    available = {}
    for line in Path(manifest_path).read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split("\t")
        if len(parts) >= 2:
            available[parts[0].split(":")[0].strip()] = parts[1].strip()
    installed = {}
    if dpkg_status_path:
        # The manifest names packages but carries no Provides, so
        # t64 renames read as absent (base libreadline8t64
        # Provides libreadline8, which cdebconf Depends on; dpkg
        # on the target satisfies it, the manifest alone cannot
        # show that). Rootfs dpkg status is the base's own record,
        # and the installed set the final-state checks need.
        text = Path(dpkg_status_path).read_text(
            encoding="utf-8", errors="replace")
        installed = _installed_from_status(text)
        for fields in installed.values():
            _add_provides(available, fields)
    debs = sorted(Path(bundle_dir).glob("*.deb"))
    if not debs:
        return [f"dev bundle holds no .debs: {bundle_dir}"]
    controls = []
    for deb in debs:
        fields = read_control(deb)
        controls.append((deb.name, fields))
        available[fields["Package"]] = fields["Version"]
    bundle_pkgs = {fields["Package"] for _name, fields in controls}
    bundle_provides = set()
    for _name, fields in controls:
        _add_provides(available, fields)
        bundle_provides |= _own_provides(fields)
    changed = bundle_pkgs | bundle_provides
    failures = []

    def dep_failures(owner, fields, only_changed=False):
        out = []
        for field in ("Pre-Depends", "Depends"):
            for alts in parse_depends(fields.get(field, "")):
                if only_changed and not any(p in changed for p, _r, _v in alts):
                    continue
                def met(alt):
                    pkg, rel, ver = alt
                    return pkg in available and _satisfies(available[pkg], rel, ver)
                if not any(met(a) for a in alts):
                    want = " | ".join(
                        p + (f" ({r} {v})" if r else "") for p, r, v in alts)
                    have = ", ".join(
                        f"{p}={available.get(p) or 'absent'}"
                        for p, _r, _v in alts)
                    out.append(
                        f"{owner} {field}: {want} -- final state: {have}")
        return out

    def break_failures(owner, fields, only_changed=False):
        out = []
        own = _own_provides(fields)
        for field in ("Breaks", "Conflicts"):
            for alts in parse_depends(fields.get(field, "")):
                for pkg, rel, ver in alts:
                    if pkg == fields.get("Package") or pkg in own:
                        continue  # t64 self-Provides shape, not a break
                    if only_changed and pkg not in changed:
                        continue
                    if pkg in available and _satisfies(available[pkg], rel, ver):
                        want = f"{pkg} ({rel} {ver})" if rel else pkg
                        out.append(
                            f"{owner} {field}: {want} -- final state: "
                            f"{pkg}={available[pkg]}")
        return out

    for name, fields in controls:
        owner = f"{fields['Package']} {fields['Version']} ({name})"
        failures += dep_failures(owner, fields)
        if installed:
            failures += break_failures(owner, fields)
    if installed:
        # Reverse consistency: installed packages the bundle does
        # not replace must still configure against the final
        # state (build46: systemd Depends libsystemd0 (= old)
        # while the bundle upgraded libsystemd0 alone).
        for pkg, fields in sorted(installed.items()):
            if pkg in bundle_pkgs:
                continue
            owner = f"installed {pkg} {fields.get('Version', '?')}"
            failures += dep_failures(owner, fields, only_changed=True)
            failures += break_failures(owner, fields, only_changed=True)
    if simulate:
        if not dpkg_status_path:
            failures.append(
                "dpkg simulation requested without --dpkg-status")
        else:
            failures += _dpkg_simulate(debs, dpkg_status_path)
    return failures


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--bundle-dir", required=True)
    ap.add_argument("--dpkg-status", default=None,
                    help="rootfs var/lib/dpkg/status: base Provides "
                         "(t64 renames) and the installed set for "
                         "final-state Breaks/reverse-dep checks")
    ap.add_argument("--dpkg-simulate", action="store_true",
                    help="also run dpkg --no-act against a copy of "
                         "the base status (requires --dpkg-status)")
    args = ap.parse_args(argv)
    try:
        failures = check_bundle(args.manifest, args.bundle_dir,
                                dpkg_status_path=args.dpkg_status,
                                simulate=args.dpkg_simulate)
    except (OSError, ValueError, KeyError) as exc:
        print(f"dev-bundle gate: FAIL: {exc}", file=sys.stderr)
        return 1
    if failures:
        for f in failures:
            print(f"dev-bundle gate: UNMET: {f}", file=sys.stderr)
        print(f"dev-bundle gate: FAIL ({len(failures)} unmet)", file=sys.stderr)
        return 1
    print("dev-bundle gate: PASS (bundle install-consistent against base)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
