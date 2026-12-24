# Install

Status: DRAFT. Every installation path below is **fresh-install only**. The full
persistent workflow is still pending qualification
([linux-user-workflow](../runbooks/linux-user-workflow.md)). Production deployment
needs its own authorization. The [beta policy](../supported-versions.md#beta-release-policy) ships the control plane and node agent together in one signed Linux amd64 archive.

## 1. Verify the signed release

Source: [signed release archives](../signed-release-archives.md),
`scripts/release/verify-bootstrap-v4.py`, `cmd/shapebox/release.go`, `internal/release`.

1. Get the publisher's Ed25519 public key (PEM) through a separate authenticated
   channel. A key downloaded next to the archive cannot establish its own trust.
   **Only disposable test keys have signed builds so far.** Offline custody is
   agreed. Production key provisioning and public-key distribution remain open.
   Use [canonical absolute paths](../signed-release-archives.md#independent-verifier-bootstrap-helper)
   without symlinks for all release inputs and the extraction destination.
   Each input must be a singly linked regular file. Only root or the current
   user may own these files and their parent directories, and none may be
   writable by group or others.
2. Authenticate the standalone companion `shapebox-<version>-linux-amd64.shapebox`
   **before you run it**. Use `verify-bootstrap-v4.py` from an independently trusted
   checkout and a trusted OpenSSL that supports Ed25519 `pkeyutl -rawin`. The helper
   checks the signature over the domain-prefixed manifest (format 4 only, domain
   `shapebox/release-manifest/v1`), then checks the size and hash of `bin/shapebox`
   against the companion. It never runs the companion.
3. If the authenticated companion lacks execute permission, use
   `chmod u+x` on your verified copy in the protected directory.
   Run the authenticated companion:
   `shapebox release verify` and then `shapebox release extract … --destination /PROTECTED/new-release`.
   Both require `--manifest --signature --archive --trusted-key --version --os linux --arch amd64`.
   The destination must be new and its protected parent must already exist.
4. Review `LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES` and `sbom/*.spdx.json`. All are
   signed-manifest entries, and the verifier requires them.

The archive holds five binaries (`bin/control-plane`, `bin/control-plane-recovery`,
`bin/guest-agent`, `bin/node-agent`, `bin/shapebox`), one SBOM per binary, the
licence files and notices, and four reviewed text files under `share/`: the
control-plane unit, the scheduled-backup service and timer, and the optional
`sysusers.d` account file, plus `share/shapebox/compat.json` when the build had one. Extraction installs nothing.

Releases built before the rename (manifest formats 1 to 3: `agents-cloud-*` files,
`bin/vmctl`, the `.vmctl` companion) are not accepted by this release's `shapebox
release verify` or by `verify-bootstrap-v4.py`. Verify one with
`verify-bootstrap-v3.py` and the `vmctl` companion it ships
([format 4](../signed-release-archives.md#format-4-the-shapebox-release)). The
rename release is a fresh install ([rename plan](../design/rename-shapebox.md) Q3).

The verifier has no freshness or automatic anti-rollback check. It accepts any
validly signed version that you name explicitly. If you know the security epoch
of the newest release that has run in this installation, add
`--min-security-epoch N`: a release with a lower epoch is refused with
`release_below_security_floor`, and one without `share/shapebox/compat.json`
counts as epoch 0 ([REL-05](../security/findings-register.md#rel-05)). Keep the
manifest and verification output as provenance.

## 2. Control plane

Source: [control-plane setup](../control-plane-local-setup.md),
[node issuer setup](../node-enrollment-setup.md),
`cmd/control-plane/main.go`, `cmd/shapebox/main.go`, `cmd/shapebox/nodeca.go`,
`cmd/shapebox/execution_key.go`, `packaging/systemd/`, `packaging/sysusers.d/`.

- Write a strict JSON configuration. Unknown fields are rejected. Put the
  PostgreSQL URL in a separate owner-only `database_url_file`. TLS mode needs
  `tls_cert_file` and `tls_key_file`, and an HTTPS `external_origin`.
  Request rate limits apply by default. Behind a reverse proxy, list it in
  `trusted_proxies`, otherwise forwarded requests are refused
  ([request limits](request-limits.md)).
- Create the node issuer with
  `shapebox node-ca-init --directory /ABSOLUTE/PRIVATE/node-ca`.
  Specify a new directory under an existing private parent.
  The CA is valid three years (`--validity-years 1|2|3` to choose); record its
  `NotAfter` and watch the [expiry alerts](../runbooks/alerts.md#shapeboxnodecaexpiring).
  Configure `node_ca_cert_file` and `node_ca_key_file`. Runtime-enabled
  installations also need `execution_signing_key_file`: a distinct Ed25519 PKCS8
  PEM private key ([M3 preparation](../runbooks/m3-persistent-workflow-preparation.md)).
  Create it with `shapebox execution-key-init` ([below](#execution-signing-key)).
- With the database role split below, migrate before bootstrap or startup.
  Issue the [first administrator token](authentication-policy.md#first-administrator-with-local-sign-in) with
  `shapebox bootstrap --config FILE --token-file /ABSOLUTE/PRIVATE/bootstrap.token --ttl 15m`.
  Start `control-plane --config FILE` and open `/setup` on your dashboard origin.
- Without the split, both bootstrap and startup apply embedded migrations.
  See [upgrade](upgrade.md#control-plane) for later releases. The persistent
  workflow also passes `--terminal-relay --desktop-relay --file-stream-relay`.
- Recommended: the **database role split** (SEC-07,
  [audit log](audit.md#database-role-split)). An owner role owns the database
  and applies the migrations with `shapebox db migrate --config FILE`, run as
  `root` (or another account the control plane is not) with the owner's URL in
  a root-owned `migration_database_url_file`. The control plane logs in as a
  separate runtime role (`database_runtime_role`) that can only append audit
  events; with the split it does not migrate at start, and `shapebox bootstrap`
  does not either, so run `shapebox db migrate` before both. The run also revokes
  `TEMPORARY` on the database from `PUBLIC`
  ([SEC-91](../security/findings-register.md#sec-91)), which needs the owner
  role to own the database. Without the split
  every control-plane start logs `audit_role_split: off:`.

### Execution signing key

```sh
shapebox execution-key-init --key-file /ABSOLUTE/PRIVATE/execution.key
shapebox execution-key-public --key-file /ABSOLUTE/PRIVATE/execution.key
```

`execution-key-init` writes a new Ed25519 PKCS#8 PEM private key, the exact
format `execution_signing_key_file` loads. The file is created with
`O_CREAT|O_EXCL|O_NOFOLLOW` and mode `0600`, and is never replaced. The command
refuses a relative or unclean path, a parent that is a symlink, group- or
world-writable, or owned by anyone other than you or root, and any location
inside a Git work tree (lexical or resolved ancestry). It prints only
`{"public_key":…,"key_id":…}`. `public_key` is the canonical unpadded base64url
value for each node's runtime trust document
([trust bootstrap](#trust-bootstrap-for-a-node)). `key_id` is the SHA-256 of the
raw public key, the `key_id` every grant signed by this key carries.

The control plane reads the key with `config.ReadSecret`, which requires the
**effective user to own the file**. Run `execution-key-init` as the service
account (for example `sudo -u shapebox-cp shapebox execution-key-init …` into a
directory that account owns), or run it as root and `chown` the file to the
service account afterwards. `execution-key-public` re-derives the identity of an
existing key under the same ownership and permission checks. Never reuse the TLS
or node-CA key: the control plane refuses an execution key equal to the node-CA
key. Key rotation is still a gap ([known gaps](known-gaps.md#trust-and-keys)).

### Control-plane service unit

The signed archive ships a reviewed unit,
`share/systemd/shapebox-control-plane.service`, and an optional account
file, `share/sysusers.d/shapebox-control-plane.conf`. Nothing installs,
enables or starts either one, and nothing creates an account for you. To use them:

1. Optional, explicit account creation. Review the file, then as root:
   `systemd-sysusers /ABSOLUTE/RELEASE/share/sysusers.d/shapebox-control-plane.conf`.
   Give the **absolute** path of the extracted file: `systemd-sysusers` looks a
   relative argument up in the system `sysusers.d` directories, prints `Failed to
   open …, ignoring`, exits 1 and creates nothing (systemd 255, [R8 drill](../reports/r8-fresh-install-drill-2026-12-10.md)). It
   creates the system user and group `shapebox-cp` (UID/GID 61003 when free,
   matching development Compose; otherwise another system ID), home
   `/nonexistent`, shell `/usr/sbin/nologin`. Check the result with
   `id shapebox-cp`. You can create the same account with your own tooling
   instead.
2. Copy the verified `bin/control-plane` to `/opt/shapebox/bin/control-plane`
   (root-owned, `0755`) and write the configuration to
   `/etc/shapebox/control-plane.json`, readable by `shapebox-cp`. Every
   protected file the configuration names (database URL, TLS and node-CA keys,
   execution key, OIDC client secret, recovery receipt) must be owned by
   `shapebox-cp` with no group or other access: the control plane checks
   ownership against its effective user.
3. Copy the unit to `/etc/systemd/system/`, run `systemd-analyze verify` on it,
   then `systemctl daemon-reload` and `systemctl enable --now
   shapebox-control-plane.service` in your change window.

The unit runs as `shapebox-cp` with no capabilities, `NoNewPrivileges=yes`,
`ProtectSystem=strict`, `ReadOnlyPaths=/run` and no `ReadWritePaths=`: the
control plane writes nothing to disk (logs go to the journal, state to
PostgreSQL). `ReadOnlyPaths=/run` is needed because `ProtectKernelTunables=`
and `ProtectControlGroups=` otherwise leave `/run` writable
([INS-45](../security/findings-register.md#ins-45)); a local PostgreSQL socket
below `/run` still connects. It also sets
`ProtectHome`, `PrivateTmp`, `PrivateDevices`, `PrivateIPC`, kernel, clock,
hostname and control-group protection, `RestrictNamespaces`,
`MemoryDenyWriteExecute`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, a
`@system-service` system-call filter without `@privileged`, and hides the node
installer's configuration and state paths. `ExecStart` passes
`--terminal-relay --desktop-relay --file-stream-relay` as in the
[persistent workflow](../runbooks/linux-user-workflow.md). Because no
capability is granted, `listen`, `metrics.listen` and `preview.listen` must use
ports 1024 or higher. Change paths, flags or `SHAPEBOX_LOG_FORMAT` only
with a reviewed drop-in (`systemctl edit`); a port below 1024 needs both
`CapabilityBoundingSet=CAP_NET_BIND_SERVICE` and
`AmbientCapabilities=CAP_NET_BIND_SERVICE` there. Do not loosen the sandbox in
the shipped file. There is no upgrade procedure for the binary
([upgrade](upgrade.md#control-plane)).

The unit orders only after `network-online.target`, not after PostgreSQL,
because the database may be remote. At start the control plane waits up to 30 s
for the database while the connection is refused, times out or the server
answers "starting up" (SQLSTATE `57P03`), and logs `database not reachable yet`
once. Any other server answer, such as a wrong password, a missing database or
a server certificate that fails verification, fails at once with
`database initialization failed`. A host name that does not resolve yet is
retried. After the wait, systemd's
`Restart=on-failure` retries every 10 s. With PostgreSQL on the same host you
may add a reviewed drop-in with `After=postgresql.service` (and the cluster's
own unit, such as `postgresql@16-main.service`), but it is not needed
([INS-41](../security/findings-register.md#ins-41)).

[Development Compose](../control-plane-compose.md) is an alternative for
development only. Its initializer creates random credentials, the node CA, the
execution signing key and a 30-day development TLS certificate. It refuses
non-empty volumes, so it cannot rotate keys or renew certificates.

## 3. Node: preflight, plan, apply

Source: [preflight](../node-installer-preflight.md),
[split-service installation](../runbooks/service-install.md),
[runtime installation](../runtime-installation.md), `internal/installer`,
`internal/serviceinstall`, `cmd/shapebox/install.go`, `cmd/shapebox/services.go`.

There is one installer front end, the split services. It runs as root, writes a
new owner-only plan file that never overwrites an existing one, and applies only a
reviewed plan:

| Path | Commands | Installs |
| --- | --- | --- |
| Split services | `shapebox node service-plan --config FILE --output NEWFILE`, then `shapebox node service-apply --plan FILE` | `shapebox-helper.service` (root) and `shapebox-node.service` (UID/GID 61002), plus `shapebox-network.service` when managed forwarding is configured |

`shapebox node install --preflight` and `--plan` (informational version 1) only
observe the host and write a proposal ([preflight and plan](../node-installer-preflight.md)).
The earlier root inventory-agent front end, `shapebox node install --plan-for-apply`
and `--apply-plan`, is removed ([INS-44](../security/findings-register.md#ins-44)):
both flags fail with an error that names `service-plan` and `service-apply`. An
existing inventory-agent installation is not migrated. Remove it by hand, then
install with the split services ([removed inventory-agent workflow](../node-installer-apply.md)).

### Preflight statuses

`installer.Observe` (`internal/installer/preflight.go`) reports one overall status:

- `PreflightPassed`: every observation meets the configuration. This does not
  mean installed or Ready.
- `Blocked`: at least one finding is blocking. Examples: OS not Ubuntu 24.04,
  architecture not amd64/arm64, KVM not openable, cgroup v2 controllers missing,
  data directory not on an existing writable XFS filesystem or not root-owned
  with mode exactly 0700 (`storage.data_boundary`), memory or disk below
  the configured floor, systemd missing, clock not synchronized, or an artifact
  digest mismatch. A reboot marker lookup error other than a missing file
  also blocks installation (`kernel.reboot_unverified`).
- `NeedsReboot`: `/var/run/reboot-required` exists. The tool **never reboots**.
  Reboot the host through your own change process, then plan again.

Only the informational `shapebox node install --plan` (version 1) records a
`Blocked` or `NeedsReboot` observation. Applicable plans refuse to be written
unless preflight passed (`installer.PinNodeInputs`, which `service-plan` uses).
Only findings with status `Observed` can accompany a pass. A pending
reboot or unverified marker blocks a pass even if the finding was
mislabeled as informational.
Apply observes the host again. It refuses unless that
observation is `PreflightPassed` and matches the plan's machine, data
directory, data filesystem UUID, device and inode, and, in the boot the plan
was made in, its mount ID (`sameHost` in `internal/serviceinstall/apply.go`).
A mount ID can change across a reboot, so after one the UUID, device and inode
decide; a replay of an interrupted install after a power loss is not refused
for the reboot alone ([host identity across a reboot](node-teardown-plan.md#host-identity-across-a-reboot)).
Preflight records the boot ID and the XFS UUID (`XFS_IOC_FSGEOMETRY`, present on
Ubuntu 24.04's 6.8 kernel) and is `Blocked` (`identity.boot`, `storage.uuid`) when
it cannot read them. Preflight accepts arm64 hosts, but signed releases are built for
linux/amd64 only.

Preflight and apply never format, mount or partition storage. They never install
packages and never change the firewall or routes. The managed forwarding unit is
the one exception: it changes IPv4 forwarding sysctls and can be rolled back
([managed forwarding](../architecture/managed-ipv4-forwarding.md)). Provision
these yourself before planning: the `shapebox` account (UID/GID 61002, home
`/nonexistent`, shell `/usr/sbin/nologin`) and the XFS data directory. The
product checks the account but does not create or delete it.

### Trust bootstrap for a node

- Pin `server_ca_file` (control-plane TLS) and `node_ca_file` (node issuer
  public certificate) through a trusted path. The node never fetches them.
- Put the enrollment ticket in a protected file. Plans and receipts never contain
  the ticket or its hash.
- For a runtime-enabled node, set `expected_node_id` to the ticket's
  `reserved_node_id`. Supply a root `0600` runtime trust document with the same
  `node_id`. Its `public_key` is the control plane's execution-signing public key
  as canonical unpadded base64url: the `public_key` printed by
  `shapebox execution-key-init` or `shapebox execution-key-public`. The installer refuses a missing or mismatched
  expected ID ([runtime installation](../runtime-installation.md)).

### What apply does

If `DATA/service-install` already exists, `serviceinstall.Apply` does not
install: it replays or refuses (see [replay](#replay-and-interruption)).
Otherwise it refuses when any of these already exists:
`/etc/shapebox-services`, `/opt/shapebox-services`,
`DATA/service-agent`, `/var/lib/shapebox-node`,
`/run/shapebox-helper`, the node or helper unit file, or the paths of the
removed inventory-agent installer (`DATA/install-journal`, `DATA/node-agent`,
`/opt/shapebox-node`, `/etc/shapebox-node`) (`existing installation path
requires explicit reconciliation`). A loaded or enabled node or helper unit, or any drop-in, is
refused as `foreign service or drop-ins exist`. With managed forwarding, an
existing network unit or `DATA/service-network` is refused too. Otherwise it
does the following:

1. Writes `DATA/service-install/intent.json`.
2. Creates the owned directories and files.
3. Runs `systemd-analyze verify` and `daemon-reload`.
4. Optionally runs `enable`. `enable_service: false` still starts the services.
5. Starts the helper, then the node.
6. Checks health and writes `complete.json`.

On any error after the intent is written, apply keeps the intent and every owned
resource. It does not roll back.

Service installation and replay take exclusive locks on `DATA` and then
`/etc/systemd/system`. A competing installer, teardown writer or stopped
rollback review can cause an immediate refusal even with another DATA
directory. Wait for the other operation to finish and recheck the host
before retrying. Keep direct service changes out of this window.

### Replay and interruption

If `DATA/service-upgrade` exists, stop and preserve both journals.
The installer checks the entry under both locks before fresh apply or
replay. A directory, even an empty one, returns `ErrUpgradedInstallation`.
This error also matches `ErrRecoveryRequired`. A file, link or failed
lookup other than absence requires recovery. The directory alone cannot
prove a successful upgrade. The planned `upgrade-verify` command is
unavailable. Never remove the entry to force replay.

For an installation without upgrade history, run `service-apply` again
with the **same** plan file. A completed journal whose
plan digest matches is re-verified and replayed: file identity, modes, owners,
mount target and live unit health. The result has `"replayed": true`. A journal
with only `intent.json`, or with a different plan digest, returns
`ErrRecoveryRequired`. Do not delete the journal to force a fresh run. Replay
needs the original pinned source files, so keep them until verification is done.

Preserve `intent.json` byte for byte. Replay and teardown review both
compare it with the installer's exact encoding. Reformatting it, adding
a newline or repeating a field requires recovery even if a JSON reader
shows the expected plan digest.

After apply, check enrollment, heartbeat identity and helper observations
separately. A running service is not proof of enrollment, qualification or Ready.
