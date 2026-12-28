"""Pulpo command-line entry point."""

from __future__ import annotations

import argparse
import json
import os
import sys
import stat
import time
from dataclasses import replace
from pathlib import Path

from .setup import run_setup


def _verify_command(args: argparse.Namespace) -> int:
    from .verifier import run_verification
    from .verifier.evidence import write_report
    from .verifier.external_integrity import check_external_integrity
    from .verifier.report import build_report

    report = run_verification()
    integrity_options = (
        args.integrity_manifest_url,
        args.integrity_public_key,
        args.integrity_key_sha256,
    )
    if any(integrity_options) and not all(integrity_options):
        raise ValueError(
            "--integrity-manifest-url, --integrity-public-key, and --integrity-key-sha256 must be used together"
        )
    if all(integrity_options):
        check = check_external_integrity(
            manifest_url=args.integrity_manifest_url,
            public_key_path=args.integrity_public_key,
            pinned_key_sha256=args.integrity_key_sha256,
            max_age_seconds=args.integrity_max_age_seconds,
        )
        report = build_report((*report.checks, check))
        report = replace(
            report,
            scope={
                **report.scope,
                "external_integrity": (
                    "challenge-bound HTTPS manifest signature and verifier file digests checked "
                    "against an independently provisioned key pin"
                ),
                "external_integrity_boundary": (
                    "does not attest the running process, loaded memory, host, or independence of the "
                    "local trust-pin provisioning"
                ),
            },
        )
    destination = write_report(report, args.report)
    print("PULPO VERIFIER")
    print()
    for check in report.checks:
        print(f"{check.status.value:13} {check.check_id}: {check.summary}")
    counts = report.check_counts
    score = report.governance_score
    print()
    print(f'Governance score .......... {score["passed"]}/{score["total"]} ({score["percentage"]}%)')
    print(
        f'Checks .................... {counts["pass"]} PASS, {counts["fail"]} FAIL, '
        f'{counts["unverifiable"]} UNVERIFIABLE'
    )
    print(f"Report .................... {destination}")
    print(f"Overall ................... {report.status.value}")
    return 0 if report.status.value == "PASS" else 1


def _setup_command(args: argparse.Namespace) -> int:
    evidence_settings = None
    if args.evidence_install is not None:
        from .evidence_tuning import EvidenceSettings, recommended
        if args.evidence_install == "custom":
            if args.evidence_workers is None:
                raise ValueError("Custom evidence setup requires --evidence-workers")
            evidence_settings = EvidenceSettings(args.evidence_workers).validate()
        else:
            if args.evidence_workers is not None:
                raise ValueError("--evidence-workers requires --evidence-install custom")
            evidence_settings = recommended()
    elif args.evidence_workers is not None or args.evidence_profile is not None:
        raise ValueError("Evidence options require --evidence-install recommended or custom")
    report = run_setup(
        profile_path=args.profile,
        benchmark_path=args.benchmark,
        calibrate_if_needed=not args.no_calibrate,
        calibration_sizes=tuple(args.calibration_sizes),
        calibration_batches=tuple(args.batch_sizes),
        calibration_repeats=args.repeats,
    )
    if evidence_settings is not None:
        from .evidence_tuning import save_settings
        if not report["ready_for_test_use"]:
            raise ValueError("Setup verification failed; evidence settings were not applied")
        destination = save_settings(evidence_settings, args.evidence_profile)
        report["evidence_performance"] = {"mode": "serial" if evidence_settings.workers <= 1 else "threads", "workers": evidence_settings.workers,
            "profile_path": str(destination), "correctness": "PASS", "authority_effect": "none"}

    if args.json_report:
        destination = Path(args.json_report)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    env = report["environment"]
    profile = report["profile"]
    verification = report["audit_verification"]

    print("PULPO SETUP")
    print()
    print(f'Environment .............. {env["status"]}')
    print(f'Performance profile ...... {profile["status"]}')
    print(f'Audit verification ....... {verification["status"]}')
    print("Authority changes ........ NONE")
    if "evidence_performance" in report:
        print(f'Evidence threads ......... {report["evidence_performance"]["workers"]}')
    print()
    fingerprint = env["fingerprint"]
    print(f'Platform ................. {fingerprint["platform"]}')
    print(f'Python ................... {fingerprint["python"]}')
    print(f'Logical CPUs ............. {fingerprint["cpu_count"]}')
    print()
    for item in profile["profiles"]:
        print(
            f'<= {item["max_records"]:7d} records  '
            f'workers={item["workers"]}  batch={item["batch_size"]}  '
            f'source={item["source"]}'
        )
    print()
    if report["ready_for_test_use"]:
        print("PULPO READY FOR TEST USE")
        print("This setup report does not claim production readiness.")
        return 0
    print("PULPO SETUP FAILED")
    return 1


def _tune_command(args: argparse.Namespace) -> int:
    from .evidence_tuning import EvidenceSettings, default_profile_path, load_settings, recommended, save_settings, refresh_settings
    if args.show:
        path = Path(args.profile) if args.profile else default_profile_path()
        resolved = load_settings(path)
        print(json.dumps({"mode": "serial" if resolved.workers <= 1 else "threads", "workers": resolved.workers,
                          "profile_path": str(path),
                          "authority_effect": "none", "process_runtime_enabled": False}, indent=2))
    elif args.refresh:
        print(f"Revalidated upgrade settings: {refresh_settings(args.profile)}")
    elif args.gui_check:
        from .tuning_app import check_gui
        check_gui()
        print("PASS bundled Tkinter window construction")
    elif args.recommended or args.workers is not None:
        settings = recommended() if args.recommended else EvidenceSettings(args.workers).validate()
        destination = save_settings(settings, args.profile)
        print(f"Saved {settings.workers} evidence workers after fresh correctness checks: {destination}")
    else:
        from .tuning_app import launch
        launch(args.profile)
    return 0


DEFAULT_INCIDENT_REPORT = "evidence/incident_report.json"


def _parse_incident_instant(value, flag):
    """Parse an ISO 8601 datetime flag into nanoseconds since the epoch."""
    if value is None:
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        from datetime import datetime, timezone
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise ValueError(
            f"{flag} must be an ISO 8601 datetime, e.g. 2026-11-11T00:00:00Z"
        ) from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return int(parsed.timestamp()) * 1_000_000_000 + parsed.microsecond * 1000


def _format_incident_time(timestamp_ns):
    return time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(timestamp_ns / 1e9))


def _load_incident_report(report):
    """Load a frozen incident report; the path is resolved against the cwd."""
    from .incident_channel import load_incident_report
    destination = Path(report).expanduser().resolve()
    try:
        return load_incident_report(destination)
    except (ValueError, OSError) as exc:
        raise ValueError(f"incident report unavailable or invalid: {destination}") from exc


def _filter_incident_records(report, args):
    """Apply the CLI filters; the time window applies to first_seen_ns."""
    since_ns = _parse_incident_instant(args.since, "--since")
    until_ns = _parse_incident_instant(args.until, "--until")
    if since_ns is not None and until_ns is not None and since_ns > until_ns:
        raise ValueError("--since must not be after --until")
    source = getattr(args, "source", None)
    return tuple(
        record for record in report.records
        if (args.kind is None or record.kind == args.kind)
        and (args.resolution is None or record.resolution == args.resolution)
        and (args.lifecycle is None or record.lifecycle == args.lifecycle)
        and (source is None or record.source == source)
        and (since_ns is None or record.first_seen_ns >= since_ns)
        and (until_ns is None or record.first_seen_ns <= until_ns)
    )


def _incidents_list_command(args):
    report = _load_incident_report(args.report)
    records = _filter_incident_records(report, args)
    print("PULPO INCIDENTS")
    print()
    print(f"Report .................... {Path(args.report).expanduser().resolve()}")
    print(f"Incidents ................. {report.incidents} · Near-misses: {report.near_misses} "
          f"· Unresolved: {report.unresolved}")
    print(f"Matching .................. {len(records)}")
    print()
    if not records:
        print("No incidents match.")
        return 0
    for record in records:
        print(f"{record.record_id} · {record.kind} · {record.resolution} · {record.lifecycle} · "
              f"{_format_incident_time(record.first_seen_ns)}")
    return 0


def _incidents_show_command(args):
    report = _load_incident_report(args.report)
    record = next((item for item in report.records if item.record_id == args.record_id), None)
    if record is None:
        raise ValueError(f"incident_record_not_found: {args.record_id}")
    print("PULPO INCIDENT")
    print()
    print(f"Record .................... {record.record_id}")
    print(f"Kind ...................... {record.kind}")
    print(f"Source .................... {record.source} · {record.source_detail}")
    if record.source == "human_report":
        print(f"Reporter .................. {record.reporter}")
        print(f"Claimed ................... {_format_incident_time(record.claimed_at_ns)} (as reported, not verified)")
    print(f"Reason .................... {record.reason}")
    print(f"Resolution ................ {record.resolution}")
    print(f"Lifecycle ................. {record.lifecycle} · "
          f"{_format_incident_time(record.lifecycle_at_ns)} · {record.lifecycle_actor or '—'}")
    print(f"First seen ................ {_format_incident_time(record.first_seen_ns)}")
    print(f"Last seen ................. {_format_incident_time(record.last_seen_ns)}")
    print(f"Anchor hash ............... {record.anchor_hash}")
    print("Anchors ...................")
    for name, value in record.anchors:
        print(f"  {name}: {value}")
    return 0


def _incidents_summary_command(args):
    report = _load_incident_report(args.report)
    print("PULPO INCIDENT SUMMARY")
    print()
    print(f"Report .................... {Path(args.report).expanduser().resolve()}")
    print(f"Observed ................... {_format_incident_time(report.observed_at_ns)}")
    print(f"Audit valid ............... {'yes' if report.audit_valid else 'no'}")
    print(f"Audit records ............. {report.audit_records}")
    print(f"Incidents ................. {report.incidents}")
    print(f"Near-misses ............... {report.near_misses}")
    print(f"Unresolved ................ {report.unresolved}")
    print(f"Resolved cleanly .......... {report.resolved_cleanly}")
    print(f"Confirmed wrong ........... {report.confirmed_wrong}")
    return 0


def _incidents_report_command(args):
    """File a human incident report into the canonical audit.

    This is the channel's first write surface: unlike list/show/summary,
    it opens the state file the operator points at and appends a
    `human_incident_report` audit event. The state path has no default --
    there is no canonical deployment layout to guess at -- and a missing
    file is refused, never created. The kernel is constructed with the
    same throwaway read-only policy the tests use: filing appends through
    the direct state seam (as `transition_incident` does), not through a
    governed action, so the policy is not consulted; the audit chain hash
    is unkeyed SHA-256, so the constructed kernel appends validly. The
    reporter is recorded as given, not authenticated.
    """
    from . import GovernanceKernel, Policy, PulpoOrchestrator, SQLiteKernelState
    from .incident_channel import file_human_incident_report
    state_path = Path(args.state).expanduser().resolve()
    if not state_path.is_file():
        raise ValueError(f"incident state file not found: {state_path}")
    if not _state_file_has_audit(state_path):
        raise ValueError(f"incident state file is not a Pulpo kernel state: {state_path}")
    claimed_at_ns = _parse_incident_instant(args.claimed_at, "--claimed-at")
    if claimed_at_ns is None or claimed_at_ns <= 0:
        raise ValueError("--claimed-at must be an ISO 8601 datetime")
    backend = SQLiteKernelState(state_path)
    try:
        kernel = GovernanceKernel(Policy(frozenset({"read"}), 0), state=backend)
        owner = PulpoOrchestrator(kernel)
        record = file_human_incident_report(
            owner,
            kind=args.kind,
            reporter=args.reporter,
            description=args.description,
            claimed_at_ns=claimed_at_ns,
            related_record_ids=tuple(args.related or ()),
        )
    finally:
        backend.close()
    print("PULPO INCIDENT FILED")
    print()
    print(f"Record .................... {record.record_id}")
    print(f"Kind ...................... {record.kind}")
    print(f"Reporter .................. {record.reporter}")
    print(f"Lifecycle ................. {record.lifecycle}")
    print(f"State ..................... {state_path}")
    return 0


def _state_file_has_audit(state_path):
    """True when the file is a Pulpo kernel state: it has an audit table.

    Opening a non-state file with SQLiteKernelState would create the
    tables in it, so the CLI checks first and refuses instead.
    """
    import sqlite3
    try:
        connection = sqlite3.connect(state_path.as_uri() + "?mode=ro", uri=True)
    except sqlite3.Error:
        return False
    try:
        row = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'audit'"
        ).fetchone()
        return row is not None
    except sqlite3.Error:
        return False
    finally:
        connection.close()


def _read_serve_secret(file_arg, env_name, label):
    """Read one launcher secret from a file or an environment variable.

    The file wins when both are given. A secret file must not be
    group- or world-readable (the 0600 convention of the customer
    config); an empty secret is refused. The value is returned as
    bytes and is never printed or logged anywhere in this file.
    """
    if file_arg is not None:
        path = Path(file_arg).expanduser().resolve()
        if not path.is_file():
            raise ValueError(f"{label} secret file not found: {path}")
        mode = stat.S_IMODE(os.stat(path).st_mode)
        if mode & 0o077:
            raise ValueError(
                f"{label} secret file must not be group- or world-readable: {path} "
                f"(mode {mode:03o}; use 0600)"
            )
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ValueError(f"{label} secret file unreadable: {path}") from exc
        secret = text.strip().encode("utf-8")
        if not secret:
            raise ValueError(f"{label} secret file is empty: {path}")
        return secret
    value = os.environ.get(env_name)
    if value is None:
        raise ValueError(
            f"{label} secret required: pass --{label}-secret-file or set {env_name}"
        )
    secret = value.strip().encode("utf-8")
    if not secret:
        raise ValueError(f"{label} secret from {env_name} is empty")
    return secret


def _load_serve_policy(path):
    """Load the operator-supplied serve policy from a JSON file.

    Only ``allowed_actions`` and ``max_cost`` are accepted. Anything
    else — including ``approval_actions`` or ``authority_trust`` — is
    rejected: this launcher constructs no verifiers, so an
    approval-gated policy must never be silently served as unapproved.
    There is no default policy; the operator states the authority.
    """
    from .kernel import Policy

    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"policy file unreadable: {path}") from exc
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise ValueError(f"policy file is not valid JSON: {path}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"policy file must contain a JSON object: {path}")
    unknown = sorted(set(data) - {"allowed_actions", "max_cost"})
    if unknown:
        raise ValueError(
            f"policy file rejects unknown keys: {', '.join(unknown)} "
            "(only allowed_actions and max_cost are accepted; "
            "approval-gated policies are out of scope for this launcher)"
        )
    if "allowed_actions" not in data or "max_cost" not in data:
        raise ValueError(
            f"policy file must set allowed_actions and max_cost: {path}"
        )
    allowed = data["allowed_actions"]
    if (
        not isinstance(allowed, list)
        or not allowed
        or any(not isinstance(item, str) or not item for item in allowed)
    ):
        raise ValueError("policy allowed_actions must be a non-empty list of action names")
    max_cost = data["max_cost"]
    if isinstance(max_cost, bool) or not isinstance(max_cost, int) or max_cost <= 0:
        raise ValueError("policy max_cost must be a positive integer")
    return Policy(frozenset(allowed), max_cost)


def _serve_command(args: argparse.Namespace) -> int:
    """Serve the governance kernel on a Unix domain socket.

    The launcher only constructs and serves what already exists: it
    builds a GovernanceKernel from the operator-supplied policy and
    state file, wraps it in a KernelService, and serves it with
    ``serve_unix_socket``. It grants no authority of its own — the
    policy is the operator's, stated in the policy file, and every
    decision still comes from the kernel. Any failure before serving
    (missing or malformed policy, missing or empty secret, a secret
    file that is group- or world-readable, an unusable state or
    socket path) raises before anything is served.
    """
    from . import GovernanceKernel, SQLiteKernelState
    from .service import KernelService, serve_unix_socket

    policy_path = Path(args.policy).expanduser().resolve()
    if not policy_path.is_file():
        raise ValueError(f"policy file not found: {policy_path}")
    policy = _load_serve_policy(policy_path)
    service_secret = _read_serve_secret(
        args.service_secret_file, "PULPO_SERVICE_SECRET", "service"
    )
    kernel_secret = _read_serve_secret(
        args.kernel_secret_file, "PULPO_KERNEL_SECRET", "kernel"
    )
    if service_secret == kernel_secret:
        raise ValueError(
            "service secret and kernel secret must differ "
            "(the service secret is domain-separated from the kernel secret)"
        )
    socket_path = Path(args.socket).expanduser().resolve()
    if not socket_path.parent.is_dir():
        raise ValueError(f"socket directory does not exist: {socket_path.parent}")
    state_path = Path(args.state).expanduser().resolve()
    if not state_path.parent.is_dir():
        raise ValueError(f"state directory does not exist: {state_path.parent}")
    if state_path.exists() and not state_path.is_file():
        raise ValueError(f"state path is not a file: {state_path}")
    if state_path.is_file() and not _state_file_has_audit(state_path):
        raise ValueError(f"state file exists but is not a Pulpo kernel state: {state_path}")
    backend = SQLiteKernelState(state_path)
    try:
        kernel = GovernanceKernel(policy, kernel_secret, state=backend)
        service = KernelService(kernel, service_secret, artifact_roots=args.artifact_root)
        print("PULPO SERVE", flush=True)
        print(flush=True)
        print(f"Socket .................... {socket_path}", flush=True)
        print(f"State ..................... {state_path}", flush=True)
        print(f"Allowed actions ........... {', '.join(sorted(policy.allowed_actions))}", flush=True)
        print(f"Max cost .................. {policy.max_cost}", flush=True)
        print(flush=True)
        print("Serving until interrupted; no authority is granted by this launcher.", flush=True)
        try:
            serve_unix_socket(service, str(socket_path))
        except KeyboardInterrupt:
            print("PULPO SERVE STOPPED", flush=True)
            return 130
    finally:
        backend.close()
    return 0


def _patches_command(args: argparse.Namespace) -> int:
    """Query the patch-ledger store (snapshot, not live GitHub data)."""
    from . import patches as patches_mod

    store = patches_mod.load_store(args.store)
    command = args.patches_command
    if command == "summary":
        text = patches_mod.summary_text(store)
        data = patches_mod.summary_data(store)
    elif command == "open":
        text = patches_mod.open_text(store, args.bucket)
        data = patches_mod.open_data(store, args.bucket)
    elif command == "blocked":
        text = patches_mod.blocked_text(store)
        data = patches_mod.blocked_data(store)
    elif command == "cves":
        text = patches_mod.cves_text(store)
        data = patches_mod.cves_data(store)
    elif command == "show":
        pr = int(args.pr.lstrip("#"))
        text = patches_mod.show_text(store, pr)
        data = patches_mod.show_data(store, pr)
    else:
        raise ValueError(f"unknown patches command: {command}")
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print(text)
    return 0



def _signer_store(args):
    from .signer_enrollment import (
        SignerEnrollmentStore, default_store_directory)
    return SignerEnrollmentStore(args.store or default_store_directory())


def _signers_command(args) -> int:
    """Durable signer enrollment: operator surface, grants nothing.

    Enrollment pins public material + bounds under a named human.
    The signer lane stays flag-off until deployment enables it; the
    four checks and permit gate decide every act.
    """
    from .signer_adapters import Bounds
    from .signer_enrollment import (
        EnrollmentStoreError, SignerEnrollmentStore,
        default_store_directory)
    store_dir = args.store or default_store_directory()
    try:
        if args.signers_command == "verify-store":
            reading = SignerEnrollmentStore.inspect(store_dir)
            if args.json:
                print(json.dumps(reading, indent=2))
            else:
                print(f"{reading['verdict']}: signer enrollment store "
                      f"at {store_dir}")
                if reading.get("detail"):
                    print(reading["detail"])
                print(f"signers: {len(reading.get('signers') or {})}")
            return 0 if reading["verdict"].startswith("PASS") else 1
        store = _signer_store(args)
        if args.signers_command == "list":
            reading = store.load().reading()
            if args.json:
                print(json.dumps(reading, indent=2))
            else:
                print(f"{reading['verdict']}: "
                      f"{len(reading['signers'])} enrolled signer(s), "
                      f"{reading['entry_count']} ledger entries")
                for signer in reading["signers"].values():
                    print(f"- {signer['signer_id']} [{signer['kind']}] "
                          f"{signer['status']} "
                          f"fp={signer['fingerprint_short']} "
                          f"identity={signer['identity']} "
                          f"verbs={','.join(signer['bounds']['verbs'])} "
                          f"generation={signer['generation']}")
                    for boundary in signer["boundaries"]:
                        print(f"  boundary: {boundary}")
            return 0
        if args.signers_command == "enroll-x509":
            def read_capped(path, what):
                data = Path(path).read_bytes()
                if len(data) > 262144:
                    raise ValueError(f"{what} file too large")
                return data
            if args.revocation_mode in ("ocsp", "crl_or_ocsp"):
                print("UNKNOWN: OCSP needs a deployment callback and "
                      "cannot enroll durably from the CLI; use --crl "
                      "with --revocation-mode crl, or explicit "
                      "none_explicit")
                return 1
            now_ns = time.time_ns()
            record = store.enroll_x509(
                signer_id=args.signer_id,
                leaf_certificate=read_capped(args.leaf, "leaf"),
                trust_anchors=[read_capped(a, "trust anchor")
                               for a in args.ca],
                intermediates=[read_capped(c, "intermediate")
                               for c in args.intermediate],
                expected_identities=args.identity,
                bounds=Bounds(
                    verbs=tuple(args.verb),
                    target_prefixes=tuple(args.target_prefix),
                    max_amount=args.max_amount,
                    envelope_hash=args.envelope_hash),
                validity={
                    "not_before_ns": now_ns,
                    "not_after_ns": now_ns + int(
                        args.validity_days * 86400 * 1_000_000_000),
                },
                revocation_mode=args.revocation_mode,
                crls=[read_capped(c, "CRL") for c in args.crl],
                allow_cn_identity=args.allow_cn_identity,
                generation=args.generation,
                enrolled_by=args.enrolled_by,
            )
            print(f"PASS: enrolled {record['signer_id']} "
                  f"fp={record['fingerprint_short']} "
                  f"identity={record['identity']}")
            for boundary in record["boundaries"]:
                print(f"boundary: {boundary}")
            print("Enrollment grants nothing by itself; the signer "
                  "lane stays flag-off until deployment enables it.")
            return 0
        if args.signers_command == "conformance":
            from .signer_conformance import render_report, run_all
            report = run_all(classes=args.conformance_class or None)
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                print(render_report(report))
            return 0 if report["verdict"].startswith("PASS") else 1
        if args.signers_command == "enroll-webauthn":
            print("UNKNOWN: WebAuthn enrollment runs as a browser "
                  "ceremony in the Control Center Signers page "
                  "(trusted origin, user verification on device). "
                  "The CLI does not accept attestation files or "
                  "private material.")
            return 1
        if args.signers_command == "refresh-crl":
            data = Path(args.crl).read_bytes()
            if len(data) > 1048576:
                print("UNKNOWN: CRL file too large; previous pin "
                      "retained")
                return 1
            result = store.refresh_crl(
                args.signer_id, data,
                refreshed_by=args.refreshed_by,
                source=args.source or args.crl)
            print(f"{result['verdict']}: CRL refresh "
                  f"{result['signer_id']} issuer={result['issuer']} "
                  f"number={result['crl_number']} "
                  f"changed={result['changed']} "
                  f"chain_revoked={result['chain_revoked']}")
            print(result["detail"])
            if result["generation_bump_required"]:
                if args.revocation_db:
                    from .revocation_wiring import (
                        CanonicalRevocationAuthority)
                    generation = CanonicalRevocationAuthority(
                        args.revocation_db).bump(
                        "crl-refresh: certificate revoked")
                    if generation is None:
                        print("UNKNOWN: revocation authority "
                              "generation bump failed; pending "
                              "acts/permits may not drop until "
                              "reconciled")
                        return 1
                    print(f"revocation generation bumped to "
                          f"{generation}; pending acts/permits "
                          "bound to the old generation drop")
                else:
                    print("boundary: signer generation bumped in "
                          "the enrollment ledger, but no "
                          "--revocation-db was given, so the "
                          "revocation authority generation was NOT "
                          "bumped here; deployment refresh or "
                          "--revocation-db must bump it so pending "
                          "acts/permits drop")
            return 0
        if args.signers_command == "revoke":
            record = store.revoke(
                args.signer_id, revoked_by=args.revoked_by,
                reason=args.reason)
            print(f"PASS: revoked {record['signer_id']} "
                  f"({args.reason})")
            return 0
    except EnrollmentStoreError as exc:
        print(f"{exc.verdict}: {exc.reason}")
        return 1
    raise ValueError(f"unknown signers command: {args.signers_command}")


def _ad_reader(args):
    """AD reader from a labelled snapshot export (phase 1 CLI).

    Live LDAPS transport is deployment-supplied via the library
    callback seam; the CLI reads a JSON snapshot and says so.
    No credential is accepted on argv or read here.
    """
    from .ad_identity import AdIdentityReader, SnapshotTransport
    if args.snapshot:
        data = json.loads(Path(args.snapshot).read_text())
        if not isinstance(data, dict) or not isinstance(
                data.get("entries"), list):
            raise ValueError(
                "snapshot must be JSON {base_dn, entries: [...]}")
        return AdIdentityReader(
            SnapshotTransport(data["entries"], label="snapshot"),
            base_dn=data.get("base_dn", ""),
            bind_identity_class="snapshot export (no bind)",
            source_label="snapshot", live=False)
    from .ad_identity import mock_reader
    return mock_reader()


def _ad_command(args) -> int:
    """AD phase 1: read-only identity, grants nothing."""
    from .ad_identity import AdIdentityError, check_template
    reader = _ad_reader(args)
    try:
        if args.ad_command == "status":
            reading = reader.reading()
            if args.json:
                print(json.dumps(reading, indent=2))
            else:
                print(f"{reading['verdict']}: AD identity source "
                      f"({reading['source']}, "
                      f"live={reading['live']})")
                if reading.get("detail"):
                    print(reading["detail"])
                for key, count in (reading.get("counts")
                                   or {}).items():
                    print(f"- {key}: {count}")
                for name, verdict in (reading.get(
                        "template_verdicts") or {}).items():
                    print(f"- template {name}: {verdict}")
                for boundary in reading["boundaries"]:
                    print(f"boundary: {boundary}")
            return 0 if reading["verdict"].startswith("PASS") else 1
        if args.ad_command == "template-check":
            check = check_template(reader.template(args.template))
            if args.json:
                print(json.dumps(check, indent=2))
            else:
                print(f"{check['verdict']}: template "
                      f"{check['template']}")
                for finding in check["findings"]:
                    print(f"- [{finding['verdict']}] "
                          f"{finding['item']}: {finding['detail']}")
                print(check["note"])
            return 0 if check["verdict"].startswith("PASS") else 1
        if args.ad_command == "resolve":
            resolved = reader.resolve_identity(args.identity)
            if args.json:
                print(json.dumps(resolved, indent=2))
            else:
                print(f"{resolved['verdict']}: {args.identity} -> "
                      f"{resolved['kind']} {resolved['dn']}")
                print(f"groups: {', '.join(resolved['groups']) or 'none'}")
                for boundary in resolved["boundaries"]:
                    print(f"boundary: {boundary}")
                print(resolved["note"])
            return 0
    except AdIdentityError as exc:
        print(f"{exc.verdict}: {exc.reason}")
        return 1
    raise ValueError(f"unknown ad command: {args.ad_command}")


def _stepup_command(args) -> int:
    """Authenticator step-up: necessary-not-sufficient, never a signer.

    Codes are read from stdin, never argv. Secrets/URIs/recovery
    codes print once at enrollment and are never stored in plaintext.
    """
    from .authenticator_stepup import (
        AuthenticatorStepUpStore, PURPOSES, StepUpError,
        default_stepup_directory)
    store = AuthenticatorStepUpStore(
        args.store or default_stepup_directory())
    try:
        if args.stepup_command == "status":
            reading = store.reading()
            if args.json:
                print(json.dumps(reading, indent=2))
            else:
                print(f"{reading['verdict']}: authenticator step-up "
                      f"store, {len(reading['credentials'])} credential(s)")
                for cred in reading["credentials"].values():
                    print(f"- {cred['subject']} [{cred['method']}] "
                          f"{cred['status']}"
                          + (" LOCKED" if cred["locked"] else "")
                          + f" recovery={cred['recovery_codes_remaining']}")
                print("Step-up only: never authority alone; signature, "
                      "four checks, and permit gate still decide.")
            return 0 if reading["verdict"].startswith("PASS") else 1
        if args.stepup_command == "enroll":
            result = store.enroll_totp(
                subject=args.subject, account=args.account,
                issuer=args.issuer, digits=args.digits,
                algorithm=args.algorithm)
            print("PASS_WITH_BOUNDARIES: authenticator enrollment "
                  "started — shown ONCE, save it now")
            print(f"otpauth URI: {result['otpauth_uri']}")
            print(f"manual key: {result['manual_key']}")
            print("recovery codes (single-use, save offline):")
            for code in result["recovery_codes"]:
                print(f"  {code}")
            print("Add it to Microsoft or Google Authenticator, then "
                  "confirm: pulpo stepup confirm --subject "
                  f"{args.subject}  (code read from stdin)")
            print("Step-up only: this never signs an act.")
            return 0
        if args.stepup_command in ("confirm", "verify"):
            code = sys.stdin.read().strip().splitlines()
            code = code[0].strip() if code else ""
            if args.stepup_command == "confirm":
                result = store.confirm_totp(
                    subject=args.subject, code=code)
                print(f"PASS: authenticator confirmed for "
                      f"{result['subject']}")
                return 0
            result = store.verify_totp(
                subject=args.subject, code=code, purpose=args.purpose,
                action_hash=args.action_hash,
                generation=args.generation)
            print(f"PASS: step-up satisfied for {args.purpose}; "
                  "token (single-use, short-lived):")
            print(result["token"])
            print("Necessary-not-sufficient: signature, four checks, "
                  "and permit gate still decide.")
            return 0
        if args.stepup_command == "revoke":
            store.revoke(subject=args.subject,
                         revoked_by=args.revoked_by, reason=args.reason)
            print(f"PASS: authenticator revoked for {args.subject}")
            return 0
    except StepUpError as exc:
        print(f"{exc.verdict}: {exc.reason}")
        return 1
    raise ValueError(f"unknown stepup command: {args.stepup_command}")


def _deploy_command(args) -> int:
    """Deployment wiring: check config, show health, print example.

    Read-only: check/status construct stores for health readings and
    grant nothing. Enabling lanes is the config file's named choice.
    """
    from .deployment import (Deployment, DeploymentError, check_config,
                             default_config_path, example_config,
                             load_config)
    if args.deploy_command == "firstboot":
        from .firstboot import FirstbootError, provision_firstboot
        try:
            result = provision_firstboot(
                etc_dir=args.etc_dir, state_dir=args.state_dir,
                owner=args.owner)
        except FirstbootError as exc:
            print(f"{exc.verdict}: {exc.reason}")
            return 1
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print(f"{result['verdict']}: first-boot provisioning "
                  f"({result['etc_dir']})")
            for action in result["actions"]:
                print(f"- {action}")
            print(f"boundary: {result['boundary']}")
        return 0
    if args.deploy_command == "example":
        print(example_config(), end="")
        return 0
    path = args.config or default_config_path()
    try:
        config = load_config(path)
    except DeploymentError as exc:
        print(f"{exc.verdict}: {exc.reason}")
        return 1
    if args.deploy_command == "check":
        report = check_config(config)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(f"{report['verdict']}: deployment config "
                  f"({report['source']})")
            for name, section in report["sections"].items():
                print(f"- {name}: {section['verdict']} -- "
                      f"{section['detail']}")
            print(f"boundary: {report['boundary']}")
        return 0 if report["verdict"].startswith("PASS") else 1
    if args.deploy_command == "status":
        health = Deployment.build(
            config, crl_refresh_background=False).health()
        if args.json:
            print(json.dumps(health, indent=2))
        else:
            print(f"{health['verdict']}: deployment "
                  f"{health['deployment']} "
                  f"(generation {health['generation']})")
            for lane, state in health["lanes"].items():
                print(f"- lane {lane}: {state['state']} -- "
                      f"{state['detail']}")
            for store, state in health["stores"].items():
                print(f"- store {store}: {state['verdict']}")
            print(f"boundary: {health['boundary']}")
        return 0 if health["verdict"].startswith("PASS") else 1
    if args.deploy_command == "refresh-crl":
        deployment = Deployment.build(
            config, crl_refresh_background=False)
        state = deployment.refresh_crls()
        if args.json:
            print(json.dumps(state, indent=2))
        else:
            print(f"{state['verdict']}: CRL refresh "
                  f"({len(state.get('distribution_points') or [])} "
                  "distribution point(s), interval "
                  f"{state.get('refresh_interval_seconds')}s)")
            for result in state.get("results") or []:
                print(f"- {result['verdict']}: "
                      f"{result.get('signer_id', '-')} "
                      f"{result.get('issuer', '-')} -- "
                      f"{result.get('detail', '')}")
            if state.get("generation") is not None:
                print(f"revocation generation bumped to "
                      f"{state['generation']}; dropped pending "
                      f"{state.get('dropped_pending', 0)}")
            print(f"boundary: {state.get('detail', '')}")
        return 0 if state["verdict"].startswith("PASS") else 1
    raise ValueError(f"unknown deploy command: {args.deploy_command}")


EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_UNKNOWN = 3


def _verdict_exit(verdict: str) -> int:
    """Exit-code contract for scripting/monitoring: 0 PASS or
    PASS_WITH_BOUNDARIES, 1 FAIL, 3 UNKNOWN (never a silent pass)."""
    if verdict.startswith("PASS"):
        return EXIT_PASS
    if verdict == "FAIL":
        return EXIT_FAIL
    return EXIT_UNKNOWN


def _cc_home() -> Path:
    return Path(os.environ.get(
        "PULPO_CC_HOME",
        Path.home() / ".config" / "pulpo-control-center-html"))


def _evidence_paths(args) -> tuple[Path, Path]:
    frames = Path(args.frames or os.environ.get(
        "PULPO_AUDIT_FRAMES", "/var/lib/pulpo/evidence/audit.frames"))
    checkpoint = Path(args.checkpoint or os.environ.get(
        "PULPO_AUDIT_CHECKPOINT",
        "/var/lib/pulpo/evidence/audit.checkpoint"))
    return frames, checkpoint


def _evidence_reading(args) -> dict:
    from .audit_frames import verify_from_checkpoint

    frames, checkpoint = _evidence_paths(args)
    if not frames.exists() or not checkpoint.exists():
        return {"verdict": "UNKNOWN", "records_checked": 0,
                "boundary": "record checking is not set up on "
                            "this machine yet"}
    result = verify_from_checkpoint(str(frames), str(checkpoint))
    total = (result.get("checkpoint_records", 0)
             + result.get("records_checked", 0))
    if result["verdict"].startswith("PASS") and total == 0:
        # An empty chain verifies trivially; absence is UNKNOWN,
        # never a pass.
        return {"verdict": "UNKNOWN", "records_checked": 0,
                "head": result.get("head"),
                "boundary": "no audit records on this machine yet"}
    result["records_total"] = total
    return result


def _status_command(args: argparse.Namespace) -> int:
    """One-shot plain-words health. Read-only; grants nothing."""
    evidence = _evidence_reading(args)
    proposals_path = _cc_home() / "gate-proposals.json"
    try:
        entries = json.loads(proposals_path.read_text(encoding="utf-8"))
        waiting = sum(1 for e in entries if isinstance(e, dict)
                      and e.get("status") == "pending_gate_approval")
    except (OSError, ValueError):
        waiting = None
    verdict = evidence.get("verdict", "UNKNOWN")
    if args.json:
        print(json.dumps({
            "verdict": verdict,
            "evidence": evidence,
            "waiting_proposals": waiting,
        }, indent=2, sort_keys=True))
    else:
        print(f"Pulpo status: {verdict}")
        print(f"  evidence records checked: "
              f"{evidence.get('records_checked', 'unknown')}")
        print(f"  evidence head: {evidence.get('head', 'unknown')}")
        if evidence.get("boundary"):
            print(f"  boundary: {evidence['boundary']}")
        print("  waiting gate proposals: "
              + ("unknown (no proposals file readable)"
                 if waiting is None else str(waiting)))
        print("  watching only: this command changes nothing")
    return _verdict_exit(verdict)


def _proposals_command(args: argparse.Namespace) -> int:
    """List waiting gate proposals. Read-only: approval is a governed
    act with signer + step-up, never a CLI shortcut."""
    path = Path(args.file) if args.file else _cc_home() / "gate-proposals.json"
    try:
        entries = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        entries = []
    waiting = [e for e in entries if isinstance(e, dict)
               and e.get("status") == "pending_gate_approval"]
    if args.json:
        print(json.dumps(waiting, indent=2, sort_keys=True))
    elif not waiting:
        print("No waiting gate proposals.")
    else:
        for e in waiting:
            changes = ", ".join(
                f"{k}={v!r}" for k, v in e.get("changes", {}).items())
            print(f"{e.get('receipt_id', '?')}  "
                  f"recorded {e.get('recorded_at', '?')}  {changes}")
        print("Approval needs the gate (signer + step-up); "
              "this list grants nothing.")
    return EXIT_PASS


def _evidence_command(args: argparse.Namespace) -> int:
    reading = _evidence_reading(args)
    verdict = reading.get("verdict", "UNKNOWN")
    if args.json:
        print(json.dumps(reading, indent=2, sort_keys=True))
    else:
        print(f"Evidence: {verdict}")
        print(f"  records checked: {reading.get('records_checked', 'unknown')}")
        print(f"  head: {reading.get('head', 'unknown')}")
        if reading.get("boundary"):
            print(f"  boundary: {reading['boundary']}")
    return _verdict_exit(verdict)


def build_parser() -> argparse.ArgumentParser:
    from . import __version__

    parser = argparse.ArgumentParser(prog="pulpo")
    parser.add_argument("--version", action="version",
                        version=f"pulpo {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    status = subparsers.add_parser(
        "status",
        help="one-shot plain-words health (read-only; exit 0 pass, "
             "1 fail, 3 unknown)",
    )
    status.add_argument("--frames", help="evidence frames path "
                        "(default: $PULPO_AUDIT_FRAMES or "
                        "/var/lib/pulpo/evidence/audit.frames)")
    status.add_argument("--checkpoint", help="evidence checkpoint path")
    status.add_argument("--json", action="store_true")
    status.set_defaults(func=_status_command)

    proposals = subparsers.add_parser(
        "proposals",
        help="waiting gate proposals (read-only; approval is governed)",
    )
    proposals_sub = proposals.add_subparsers(
        dest="proposals_command", required=True)
    proposals_list = proposals_sub.add_parser(
        "list", help="list proposals waiting for gate approval")
    proposals_list.add_argument("--file", help="gate-proposals.json path "
                                "(default: $PULPO_CC_HOME/gate-proposals.json)")
    proposals_list.add_argument("--json", action="store_true")
    proposals_list.set_defaults(func=_proposals_command)

    evidence = subparsers.add_parser(
        "evidence", help="evidence chain checks (read-only)")
    evidence_sub = evidence.add_subparsers(
        dest="evidence_command", required=True)
    evidence_verify = evidence_sub.add_parser(
        "verify", help="verify the evidence chain on this machine")
    evidence_verify.add_argument("--frames", help="evidence frames path")
    evidence_verify.add_argument("--checkpoint",
                                 help="evidence checkpoint path")
    evidence_verify.add_argument("--json", action="store_true")
    evidence_verify.set_defaults(func=_evidence_command)

    verify = subparsers.add_parser(
        "verify",
        help="run isolated governance probes and write a scoped verification report",
    )
    verify.add_argument(
        "--report",
        default="evidence/verifier_report.json",
        help="verifier report path (default: evidence/verifier_report.json)",
    )
    verify.add_argument(
        "--integrity-manifest-url",
        help="optional HTTPS endpoint for a fresh signed verifier-integrity manifest",
    )
    verify.add_argument(
        "--integrity-public-key",
        help="path to the independently provisioned Ed25519 public key (raw 32 bytes or PEM)",
    )
    verify.add_argument(
        "--integrity-key-sha256",
        help="out-of-band pinned SHA-256 fingerprint of the raw Ed25519 public key",
    )
    verify.add_argument(
        "--integrity-max-age-seconds",
        type=int,
        default=300,
        help="maximum signed-manifest age (1-604800 seconds; default: 300)",
    )
    verify.set_defaults(func=_verify_command)

    setup = subparsers.add_parser(
        "setup",
        help="detect the machine, resolve a bounded performance profile, and self-test audit verification",
    )
    setup.add_argument(
        "--profile",
        default=".pulpo/audit-performance-profile.json",
        help="machine-bound performance profile path",
    )
    setup.add_argument("--benchmark", help="existing v2 memory-scaling benchmark JSON")
    setup.add_argument(
        "--no-calibrate",
        action="store_true",
        help="use conservative fallback instead of calibrating when no valid profile is available",
    )
    setup.add_argument(
        "--calibration-sizes",
        nargs="+",
        type=int,
        default=[10000, 50000, 100000],
    )
    setup.add_argument(
        "--batch-sizes",
        nargs="+",
        type=int,
        default=[256, 1024, 4096],
    )
    setup.add_argument("--repeats", type=int, default=1)
    setup.add_argument("--json-report", help="optional setup report JSON path")
    setup.add_argument("--evidence-install", choices=["recommended", "custom"],
                       help="opt in to bounded evidence thread settings")
    setup.add_argument("--evidence-workers", type=int, help="custom thread count; 0/1=serial")
    setup.add_argument("--evidence-profile", help="optional evidence performance profile path")
    setup.set_defaults(func=_setup_command)
    tune = subparsers.add_parser("tune", help="open the performance tuning window")
    tune.add_argument("--profile", help="optional evidence performance profile path")
    actions = tune.add_mutually_exclusive_group()
    actions.add_argument("--show", action="store_true", help="show resolved settings")
    actions.add_argument("--recommended", action="store_true", help="check and save recommended threads")
    actions.add_argument("--workers", type=int, help="check and save custom thread count")
    actions.add_argument("--refresh", action="store_true", help="revalidate saved settings after an upgrade")
    actions.add_argument("--gui-check", action="store_true", help=argparse.SUPPRESS)
    tune.set_defaults(func=_tune_command)
    incidents = subparsers.add_parser(
        "incidents",
        help="incident reports: list/show/summary read a frozen report; report files a human claim",
    )
    incidents_sub = incidents.add_subparsers(dest="incidents_command", required=True)
    incidents_list = incidents_sub.add_parser("list", help="list incidents in a frozen report")
    incidents_list.add_argument(
        "--report",
        default=DEFAULT_INCIDENT_REPORT,
        help="frozen incident report path (default: evidence/incident_report.json)",
    )
    incidents_list.add_argument("--kind", choices=["incident", "near_miss"])
    incidents_list.add_argument(
        "--resolution",
        choices=["unresolved", "resolved_cleanly", "confirmed_wrong", "not_applicable"],
    )
    incidents_list.add_argument(
        "--lifecycle",
        choices=["open", "acknowledged", "resolved", "closed", "not_applicable"],
    )
    incidents_list.add_argument(
        "--source",
        choices=["canonical_audit", "custody_store", "human_report"],
        help="only records from this feed",
    )
    incidents_list.add_argument(
        "--since", help="ISO 8601 lower bound on first seen, e.g. 2026-11-11T00:00:00Z"
    )
    incidents_list.add_argument("--until", help="ISO 8601 upper bound on first seen")
    incidents_list.set_defaults(func=_incidents_list_command)
    incidents_show = incidents_sub.add_parser("show", help="show one incident record")
    incidents_show.add_argument(
        "--report",
        default=DEFAULT_INCIDENT_REPORT,
        help="frozen incident report path (default: evidence/incident_report.json)",
    )
    incidents_show.add_argument("record_id", help="incident or near-miss record id")
    incidents_show.set_defaults(func=_incidents_show_command)
    incidents_summary = incidents_sub.add_parser(
        "summary", help="counts from a frozen incident report"
    )
    incidents_summary.add_argument(
        "--report",
        default=DEFAULT_INCIDENT_REPORT,
        help="frozen incident report path (default: evidence/incident_report.json)",
    )
    incidents_summary.set_defaults(func=_incidents_summary_command)
    incidents_report = incidents_sub.add_parser(
        "report", help="file a human incident report into the canonical audit"
    )
    incidents_report.add_argument(
        "--state",
        required=True,
        help="canonical kernel state file to file into (must already exist)",
    )
    incidents_report.add_argument("--kind", choices=["incident", "near_miss"], required=True)
    incidents_report.add_argument(
        "--reporter", required=True,
        help="reporter identity, recorded as given, e.g. operator:alice",
    )
    incidents_report.add_argument(
        "--description", required=True,
        help="what happened, in the reporter's words",
    )
    incidents_report.add_argument(
        "--claimed-at", required=True,
        help="ISO 8601 time the reporter says it happened, e.g. 2026-11-10T14:30:00Z",
    )
    incidents_report.add_argument(
        "--related", nargs="*", default=[],
        help="record ids this report relates to",
    )
    incidents_report.set_defaults(func=_incidents_report_command)

    patches = subparsers.add_parser(
        "patches",
        help="query the Pulpo Patch Ledger store (snapshot as of the last "
        "verification pass, not live GitHub data)",
    )
    patches_sub = patches.add_subparsers(dest="patches_command", required=True)
    patches_summary = patches_sub.add_parser("summary", help="ledger totals and snapshot date")
    patches_summary.add_argument("--store", help="patch store JSON path (default: the shipped store)")
    patches_summary.add_argument("--json", action="store_true", help="machine-readable output")
    patches_summary.set_defaults(func=_patches_command)
    patches_open = patches_sub.add_parser("open", help="list open watchlist PRs")
    patches_open.add_argument("--bucket", choices=["a", "b"], help="only bucket (a) fixes or (b) replays")
    patches_open.add_argument("--store", help="patch store JSON path (default: the shipped store)")
    patches_open.add_argument("--json", action="store_true", help="machine-readable output")
    patches_open.set_defaults(func=_patches_command)
    patches_blocked = patches_sub.add_parser("blocked", help="list the blocked replays and the blocker")
    patches_blocked.add_argument("--store", help="patch store JSON path (default: the shipped store)")
    patches_blocked.add_argument("--json", action="store_true", help="machine-readable output")
    patches_blocked.set_defaults(func=_patches_command)
    patches_cves = patches_sub.add_parser("cves", help="list open and merged CVEs")
    patches_cves.add_argument("--store", help="patch store JSON path (default: the shipped store)")
    patches_cves.add_argument("--json", action="store_true", help="machine-readable output")
    patches_cves.set_defaults(func=_patches_command)
    patches_show = patches_sub.add_parser("show", help="show one PR from the store")
    patches_show.add_argument("pr", help="PR number, with or without a leading #")
    patches_show.add_argument("--store", help="patch store JSON path (default: the shipped store)")
    patches_show.add_argument("--json", action="store_true", help="machine-readable output")
    patches_show.set_defaults(func=_patches_command)


    signers = subparsers.add_parser(
        "signers",
        help="durable signer enrollment (operator surface; pins public "
        "material + bounds, grants nothing by itself)",
    )
    signers_sub = signers.add_subparsers(
        dest="signers_command", required=True)
    for name, help_text in (
            ("list", "list enrolled signers and store health"),
            ("verify-store", "verify ledger chain + manifest pin")):
        cmd = signers_sub.add_parser(name, help=help_text)
        cmd.add_argument("--store", help="enrollment store directory")
        cmd.add_argument("--json", action="store_true",
                         help="machine-readable output")
        cmd.set_defaults(func=_signers_command)
    enroll_x509 = signers_sub.add_parser(
        "enroll-x509",
        help="enroll an X.509 leaf under a pinned customer CA "
        "(public material only; private keys refused)")
    enroll_x509.add_argument("--store", help="enrollment store directory")
    enroll_x509.add_argument("--signer-id", required=True)
    enroll_x509.add_argument("--leaf", required=True,
                             help="leaf certificate PEM/DER file")
    enroll_x509.add_argument("--ca", action="append", required=True,
                             help="pinned trust anchor PEM/DER (repeatable)")
    enroll_x509.add_argument("--intermediate", action="append", default=[])
    enroll_x509.add_argument("--crl", action="append", default=[])
    enroll_x509.add_argument("--identity", action="append", required=True,
                             help="expected SAN identity (repeatable)")
    enroll_x509.add_argument("--verb", action="append", required=True,
                             help="allowed verb bound (repeatable)")
    enroll_x509.add_argument("--target-prefix", action="append", default=[])
    enroll_x509.add_argument("--max-amount", type=float, default=None)
    enroll_x509.add_argument("--envelope-hash", default="")
    enroll_x509.add_argument("--validity-days", type=float, default=365)
    enroll_x509.add_argument("--generation", type=int, default=0)
    enroll_x509.add_argument(
        "--revocation-mode", default="crl",
        choices=["crl", "ocsp", "crl_or_ocsp", "none_explicit"],
        help="ocsp needs a deployment callback; CLI enrolls crl or "
        "explicit none")
    enroll_x509.add_argument("--allow-cn-identity", action="store_true")
    enroll_x509.add_argument("--enrolled-by", required=True,
                             help="named human enrolling this signer")
    enroll_x509.set_defaults(func=_signers_command)
    conformance = signers_sub.add_parser(
        "conformance",
        help="run the signer conformance harness: negative-case "
        "battery per adapter class, plain verdict table")
    conformance.add_argument("--store",
                             help="unused; harness fixtures are "
                             "ephemeral")
    conformance.add_argument(
        "--class", dest="conformance_class", action="append",
        default=[], metavar="CLASS",
        help="limit to one adapter class (repeatable)")
    conformance.add_argument("--json", action="store_true",
                             help="machine-readable output")
    conformance.set_defaults(func=_signers_command)
    enroll_webauthn = signers_sub.add_parser(
        "enroll-webauthn",
        help="WebAuthn enrollment runs in the Control Center browser "
        "ceremony; this explains the path")
    enroll_webauthn.add_argument("--store")
    enroll_webauthn.set_defaults(func=_signers_command)
    refresh_crl = signers_sub.add_parser(
        "refresh-crl",
        help="pin a newer CRL for an enrolled x509 signer "
        "(monotonic per issuer, narrow-only; revoked serials latch)")
    refresh_crl.add_argument("--store",
                             help="enrollment store directory")
    refresh_crl.add_argument("signer_id")
    refresh_crl.add_argument("--crl", required=True,
                             help="CRL PEM/DER file from the CA "
                             "distribution point")
    refresh_crl.add_argument("--refreshed-by", required=True,
                             help="named human/operator refreshing")
    refresh_crl.add_argument("--source",
                             help="distribution point label recorded "
                             "in the ledger (default: CRL path)")
    refresh_crl.add_argument(
        "--revocation-db",
        help="revocation authority DB to bump when the refresh "
        "newly revokes a chain certificate")
    refresh_crl.set_defaults(func=_signers_command)
    revoke = signers_sub.add_parser(
        "revoke", help="revoke an enrolled signer (append-only)")
    revoke.add_argument("--store", help="enrollment store directory")
    revoke.add_argument("signer_id")
    revoke.add_argument("--revoked-by", required=True,
                        help="named human revoking this signer")
    revoke.add_argument("--reason", required=True)
    revoke.set_defaults(func=_signers_command)


    stepup = subparsers.add_parser(
        "stepup",
        help="authenticator step-up (Microsoft/Google Authenticator "
        "TOTP + IdP MFA; step-up only, never a signer)")
    stepup_sub = stepup.add_subparsers(dest="stepup_command",
                                       required=True)
    su_status = stepup_sub.add_parser("status", help="step-up status")
    su_status.add_argument("--store", help="step-up store directory")
    su_status.add_argument("--json", action="store_true")
    su_status.set_defaults(func=_stepup_command)
    su_enroll = stepup_sub.add_parser(
        "enroll", help="begin TOTP enrollment (URI/key shown once)")
    su_enroll.add_argument("--store")
    su_enroll.add_argument("--subject", required=True)
    su_enroll.add_argument("--account")
    su_enroll.add_argument("--issuer", default="Pulpo")
    su_enroll.add_argument("--digits", type=int, default=6,
                           choices=[6, 7, 8])
    su_enroll.add_argument("--algorithm", default="SHA1",
                           choices=["SHA1", "SHA256", "SHA512"])
    su_enroll.set_defaults(func=_stepup_command)
    su_confirm = stepup_sub.add_parser(
        "confirm", help="confirm enrollment (code read from stdin)")
    su_confirm.add_argument("--store")
    su_confirm.add_argument("--subject", required=True)
    su_confirm.set_defaults(func=_stepup_command)
    su_verify = stepup_sub.add_parser(
        "verify", help="verify code from stdin, mint step-up token")
    su_verify.add_argument("--store")
    su_verify.add_argument("--subject", required=True)
    su_verify.add_argument("--purpose", required=True)
    su_verify.add_argument("--action-hash")
    su_verify.add_argument("--generation", type=int, default=0)
    su_verify.set_defaults(func=_stepup_command)
    su_revoke = stepup_sub.add_parser("revoke", help="revoke authenticator")
    su_revoke.add_argument("--store")
    su_revoke.add_argument("--subject", required=True)
    su_revoke.add_argument("--revoked-by", required=True)
    su_revoke.add_argument("--reason", required=True)
    su_revoke.set_defaults(func=_stepup_command)

    ad = subparsers.add_parser(
        "ad",
        help="AD phase 1 read-only identity (snapshot export; live "
        "LDAPS is deployment-supplied, membership never grants)")
    ad_sub = ad.add_subparsers(dest="ad_command", required=True)
    for name, help_text in (
            ("status", "directory health, counts, template verdicts"),
            ("template-check", "check a template against Pulpo spec"),
            ("resolve", "resolve a UPN/DNS identity to directory object")):
        cmd = ad_sub.add_parser(name, help=help_text)
        cmd.add_argument(
            "--snapshot",
            help="JSON directory snapshot {base_dn, entries}; "
            "omit for the labelled synthetic mock")
        cmd.add_argument("--json", action="store_true",
                         help="machine-readable output")
        if name == "template-check":
            cmd.add_argument("template")
        if name == "resolve":
            cmd.add_argument("identity")
        cmd.set_defaults(func=_ad_command)

    deploy = subparsers.add_parser(
        "deploy",
        help="deployment wiring: check the one config file, show "
        "assembled health, print the example config")
    deploy_sub = deploy.add_subparsers(dest="deploy_command",
                                       required=True)
    for name, help_text in (
            ("check", "validate deployment config, per-section "
                      "verdicts, read-only"),
            ("status", "assembled deployment health: lanes, "
                       "stores, portal, generation"),
            ("example", "print the example deployment config"),
            ("refresh-crl", "run one CRL refresh cycle over the "
                            "configured distribution points")):
        cmd = deploy_sub.add_parser(name, help=help_text)
        cmd.add_argument("--config",
                         help="deployment config TOML path "
                         "(default /etc/pulpo/deployment.toml or "
                         "$PULPO_DEPLOYMENT_CONFIG)")
        cmd.add_argument("--json", action="store_true",
                         help="machine-readable output")
        cmd.set_defaults(func=_deploy_command)
    firstboot = deploy_sub.add_parser(
        "firstboot",
        help="provision first-boot secrets + stated default "
        "policy on the installed box (idempotent; partial state "
        "refuses UNKNOWN; portal stays disabled)")
    firstboot.add_argument("--etc-dir", default="/etc/pulpo",
                           help="provisioning directory "
                           "(default /etc/pulpo)")
    firstboot.add_argument("--state-dir", default="/var/lib/pulpo",
                           help="deployment state directory "
                           "(default /var/lib/pulpo)")
    firstboot.add_argument("--owner", default="pulpo",
                           help="system user to own provisioned "
                           "files when run as root (default pulpo)")
    firstboot.add_argument("--json", action="store_true",
                           help="machine-readable output")
    firstboot.set_defaults(func=_deploy_command)

    serve = subparsers.add_parser(
        "serve",
        help="serve the governance kernel on a Unix domain socket (fail-closed: no default policy, no default secret)",
    )
    serve.add_argument(
        "--socket",
        default="/run/pulpo/kernel.sock",
        help="Unix socket path to serve on (default: /run/pulpo/kernel.sock)",
    )
    serve.add_argument(
        "--state",
        default="/var/lib/pulpo/kernel-state.db",
        help="canonical kernel state file (default: /var/lib/pulpo/kernel-state.db; "
        "created as a fresh empty state on first start, refused if it exists "
        "but is not a Pulpo kernel state)",
    )
    serve.add_argument(
        "--policy",
        required=True,
        help="operator-supplied policy JSON file: {\"allowed_actions\": [...], \"max_cost\": N}; "
        "no default policy exists",
    )
    serve.add_argument(
        "--service-secret-file",
        help="file holding the service secret (0600; required unless PULPO_SERVICE_SECRET is set)",
    )
    serve.add_argument(
        "--artifact-root",
        action="append",
        default=[],
        help="directory artifact observations are confined to (repeatable; "
        "unset keeps the legacy unconfined shape)",
    )
    serve.add_argument(
        "--kernel-secret-file",
        help="file holding the kernel secret (0600; required unless PULPO_KERNEL_SECRET is set; "
        "must differ from the service secret)",
    )
    serve.set_defaults(func=_serve_command)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        return int(args.func(args))
    except (ValueError, OSError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
