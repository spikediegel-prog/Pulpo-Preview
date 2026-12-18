# Kernel service launcher — `pulpo serve`

**Status: Proposed.** The launcher is new in this commit. It has not been
served end to end, the systemd unit has not been started on a live
system, and the test suite did not run here (pytest is installed on
neither this host nor the Dev VM; the tests run in CI). Until CI runs,
treat the launcher as **Unknown**, not Verified.

## What it is

Before this launcher, `pulpo/service.py` had everything needed to serve
the kernel — `KernelService`, `KernelServiceClient`, `loopback_transport`,
`UnixSocketTransport`, `serve_unix_socket` — and nothing in production
called any of it. The only caller was `tests/test_service_boundary.py`,
which spawns `serve_unix_socket` as a test fixture. The CLI had no serve
command and the repo had no systemd unit. A deployed kernel had no
launcher.

`pulpo serve` closes that gap. It only constructs and serves what already
exists: it builds a `GovernanceKernel` from an operator-supplied policy
and state file, wraps it in a `KernelService`, and serves it on a Unix
domain socket with `serve_unix_socket`. It changes no permit, decision,
or kernel code.

## What it is not

- It grants no authority. The policy is the operator's, stated in the
  policy file. There is no default policy in code: a hardcoded
  `write` / `max_cost 100` policy would be the launcher granting
  authority the operator never made, which `AGENTS.md` forbids.
- It constructs no verifiers. Approval-gated actions are out of scope
  for this version: a policy file that declares `approval_actions` or
  `authority_trust` (or any other key) is rejected, fail-closed, rather
  than silently served as unapproved.
- It is not a second router, executor, ledger, or authority plane. One
  kernel, one service, one socket.

## Running it — CLI

```
pulpo serve --policy /etc/pulpo/policy.json \
  --service-secret-file /etc/pulpo/service-secret \
  --kernel-secret-file /etc/pulpo/kernel-secret
```

| Flag | Default | Notes |
| --- | --- | --- |
| `--socket` | `/run/pulpo/kernel.sock` | Unix socket path. Its parent directory must already exist. |
| `--state` | `/var/lib/pulpo/kernel-state.db` | Canonical kernel state file. Its parent directory must already exist. A missing file is created as a fresh empty state on first start. A file that exists but is not a Pulpo kernel state is refused, never migrated or overwritten. |
| `--policy` | (required, no default) | Operator-supplied policy JSON file. |
| `--service-secret-file` | (required unless `PULPO_SERVICE_SECRET` is set) | File holding the service secret. |
| `--kernel-secret-file` | (required unless `PULPO_KERNEL_SECRET` is set) | File holding the kernel secret. Must differ from the service secret. |

The policy file is strict JSON with exactly two keys:

```json
{"allowed_actions": ["write"], "max_cost": 100}
```

`allowed_actions` must be a non-empty list of action names;
`max_cost` must be a positive integer. Unknown keys are rejected.

The two secrets are separate on purpose: `service.py` states the
service secret is domain-separated from the kernel secret. Reusing one
secret for both would violate that design, so the launcher refuses
when the two values are equal.

Secret files must be mode `0600` — not group- or world-readable — the
same convention as `/etc/pulpo/customer-config.json`, and the Control
Center already refuses group- or world-readable private files. A secret
file given on the command line takes precedence over the environment
variable. Secrets are read once at startup, never logged, never printed,
and no secret literal exists anywhere in the repo. Secret values are
stripped of surrounding whitespace when read (a trailing newline in a
provisioned file is not part of the secret).

## Running it — systemd

Unit: `installer/systemd/pulpo-kernel.service`. There was no unit
convention in `installer/` before this file; it creates one.

```ini
User=pulpo
Group=pulpo
RuntimeDirectory=pulpo
StateDirectory=pulpo
ExecStart=/usr/local/bin/pulpo serve --socket /run/pulpo/kernel.sock \
  --state /var/lib/pulpo/kernel-state.db --policy /etc/pulpo/policy.json \
  --service-secret-file /etc/pulpo/service-secret \
  --kernel-secret-file /etc/pulpo/kernel-secret
Restart=on-failure
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
```

`RuntimeDirectory` creates `/run/pulpo`; `StateDirectory` creates
`/var/lib/pulpo`. `UMask=0077` keeps the socket and the state file
owner-only. `/usr/local/bin/pulpo` is the installed console script
(`pulpo = "pulpo.cli:main"` in `pyproject.toml`); the unit assumes the
system-wide install location.

Provisioning is an operator / installer step, explicitly out of scope
for the launcher: before first start, create the files below at `0600`
owned by `pulpo:pulpo`, and create the `pulpo` system user if the image
build has not (`useradd --system --gid pulpo --home-dir /nonexistent
--shell /usr/sbin/nologin pulpo`, as in
`authority-service/Dockerfile.service`):

- `/etc/pulpo/policy.json` — the policy file above.
- `/etc/pulpo/service-secret` — the service secret.
- `/etc/pulpo/kernel-secret` — the kernel secret, different from the
  service secret.

Then `systemctl enable --now pulpo-kernel`.

## Fail-closed behaviour

All of these exit non-zero and serve nothing:

- policy file missing, unreadable, not valid JSON, not a JSON object,
  missing a key, or carrying an unknown key;
- `allowed_actions` empty or not a list of action names, `max_cost`
  missing, zero, negative, or not an integer;
- a secret missing (no file and no environment variable), empty, or
  read from a file that is group- or world-readable;
- the two secrets equal;
- the socket directory or the state directory missing;
- the state path existing but not a file, or a file that is not a
  Pulpo kernel state (no audit table).

`serve_unix_socket` itself unlinks a stale socket file at the path on
startup, binds, listens, and serves one request per connection
sequentially. It has no signal handling and no shutdown path; it runs
until interrupted. `Ctrl-C` stops the CLI run with exit code 130 and
closes the state backend.

## Boundaries — what this does not prove

- The unit has not been started on a live system and the service has
  not been served end to end here. The socket path, the state path,
  and the unit directives were checked by reading only.
- A missing state file becomes a fresh empty kernel state on first
  start. That is the documented `SQLiteKernelState` default, not a
  recovery: a restored state must go through `SQLiteKernelState.recover`
  against a separately retained checkpoint pin, never through this
  launcher.
- The launcher does not check that the policy file matches any
  previously served policy. Changing the policy file between restarts
  changes what the kernel will permit; the audit chain records what
  the kernel did, not what the operator meant to allow.
