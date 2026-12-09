# Install

Status: DRAFT. Every installation path below is **fresh-install only**. The full
persistent workflow is still pending qualification
([linux-user-workflow](../runbooks/linux-user-workflow.md)). Production deployment
needs its own authorization.

## 1. Verify the signed release

Source: [signed release archives](../signed-release-archives.md),
`scripts/release/verify-bootstrap-v3.py`, `cmd/shapebox/release.go`, `internal/release`.

1. Get the publisher's Ed25519 public key (PEM) through a separate authenticated
   channel. A key downloaded next to the archive cannot establish its own trust.
   **The only signing key used so far is a disposable test key.** Production key
   custody and distribution are open (D-03/D-04).
2. Authenticate the standalone `shapebox` companion **before you run it**. Use
   `verify-bootstrap-v3.py` from an independently trusted checkout and a trusted
   OpenSSL that supports Ed25519 `pkeyutl -rawin`. The helper checks the signature
   over the domain-prefixed manifest (formats 1, 2 and 3), then checks the size and hash of
   `bin/vmctl` against the companion. It never runs the companion. The older `verify-bootstrap.py` accepts only format 1 and refuses current default (format 3) releases.
3. Run the authenticated companion:
   `shapebox release verify` and then `shapebox release extract … --destination NEW_DIRECTORY`.
   Both require `--manifest --signature --archive --trusted-key --version --os linux --arch amd64`.
   The destination must not exist.
4. Review `THIRD_PARTY_NOTICES` and `sbom/*.spdx.json`. Both are signed-manifest
   entries. The verifier requires them (and `LICENSE`, `NOTICE`) for a format-3 manifest, the default, and the SBOMs for format 2;
   for a format-1 release it does not, so check the authenticated manifest for them if your policy needs them.

The archive holds five binaries (`bin/control-plane`, `bin/control-plane-recovery`,
`bin/guest-agent`, `bin/node-agent`, `bin/vmctl`), one SBOM per binary, the
notices, and two reviewed text files under `share/`: the control-plane unit and
its optional `sysusers.d` account file. Extraction installs nothing.

The `shapebox` command is the archive's `bin/vmctl` (SBOM `sbom/vmctl.spdx.json`,
companion `<base>.vmctl`). Those archive names are part of the signed layout that
`verify-bootstrap-v3.py` selects by path; they become `shapebox` only with release
format 4 ([rename plan](../design/rename-shapebox.md) §4.3.2, slice R5). The binary
does not depend on its file name; this guide calls it `shapebox`.

The verifier has no freshness or automatic anti-rollback check. It accepts any
validly signed version that you name explicitly. If you know the security epoch
of the newest release that has run in this installation, add
`--min-security-epoch N`: a release with a lower epoch is refused with
`release_below_security_floor`, and one without `share/agents-cloud/compat.json`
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
- Create the node issuer with `shapebox node-ca-init --directory NEW_PRIVATE_DIR`.
  The CA is valid three years (`--validity-years 1|2|3` to choose); record its
  `NotAfter` and watch the [expiry alerts](../runbooks/alerts.md#agentscloudnodecaexpiring).
  Configure `node_ca_cert_file` and `node_ca_key_file`. Runtime-enabled
  installations also need `execution_signing_key_file`: a distinct Ed25519 PKCS8
  PEM private key ([M3 preparation](../runbooks/m3-persistent-workflow-preparation.md)).
  Create it with `shapebox execution-key-init` ([below](#execution-signing-key)).
- Issue the single-use administrator bootstrap token with
  `shapebox bootstrap --config FILE --token-file NEW_FILE [--ttl 15m]`. This command
  applies the embedded migrations. Start `control-plane --config FILE`. The
  persistent workflow also passes `--terminal-relay --desktop-relay --file-stream-relay`.
- The control plane applies the embedded, checksum-verified migrations at startup
  (`migrations.Apply`). See [upgrade](upgrade.md#control-plane) for what that
  means for later releases.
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
account (for example `sudo -u agents-cloud-cp shapebox execution-key-init …` into a
directory that account owns), or run it as root and `chown` the file to the
service account afterwards. `execution-key-public` re-derives the identity of an
existing key under the same ownership and permission checks. Never reuse the TLS
or node-CA key: the control plane refuses an execution key equal to the node-CA
key. Key rotation is still a gap ([known gaps](known-gaps.md#trust-and-keys)).

### Control-plane service unit

The signed archive ships a reviewed unit,
`share/systemd/agents-cloud-control-plane.service`, and an optional account
file, `share/sysusers.d/agents-cloud-control-plane.conf`. Nothing installs,
enables or starts either one, and nothing creates an account for you. To use them:

1. Optional, explicit account creation. Review the file, then as root:
   `systemd-sysusers ./share/sysusers.d/agents-cloud-control-plane.conf`. It
   creates the system user and group `agents-cloud-cp` (UID/GID 61003 when free,
   matching development Compose; otherwise another system ID), home
   `/nonexistent`, shell `/usr/sbin/nologin`. Check the result with
   `id agents-cloud-cp`. You can create the same account with your own tooling
   instead.
2. Copy the verified `bin/control-plane` to `/opt/agents-cloud/bin/control-plane`
   (root-owned, `0755`) and write the configuration to
   `/etc/agents-cloud/control-plane.json`, readable by `agents-cloud-cp`. Every
   protected file the configuration names (database URL, TLS and node-CA keys,
   execution key, OIDC client secret, recovery receipt) must be owned by
   `agents-cloud-cp` with no group or other access: the control plane checks
   ownership against its effective user.
3. Copy the unit to `/etc/systemd/system/`, run `systemd-analyze verify` on it,
   then `systemctl daemon-reload` and `systemctl enable --now
   agents-cloud-control-plane.service` in your change window.

The unit runs as `agents-cloud-cp` with no capabilities, `NoNewPrivileges=yes`,
`ProtectSystem=strict` and no `ReadWritePaths=`: the control plane writes nothing
to disk (logs go to the journal, state to PostgreSQL). It also sets
`ProtectHome`, `PrivateTmp`, `PrivateDevices`, `PrivateIPC`, kernel, clock,
hostname and control-group protection, `RestrictNamespaces`,
`MemoryDenyWriteExecute`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, a
`@system-service` system-call filter without `@privileged`, and hides the node
installer's configuration and state paths. `ExecStart` passes
`--terminal-relay --desktop-relay --file-stream-relay` as in the
[persistent workflow](../runbooks/linux-user-workflow.md). Because no
capability is granted, `listen`, `metrics.listen` and `preview.listen` must use
ports 1024 or higher. Change paths, flags or `AGENTS_CLOUD_LOG_FORMAT` only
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

There are two installer front ends. Both run as root, write a new owner-only plan
file that never overwrites an existing one, and apply only a reviewed plan:

| Path | Commands | Installs |
| --- | --- | --- |
| Split services (current) | `shapebox node service-plan --config FILE --output NEWFILE`, then `shapebox node service-apply --plan FILE` | `agents-cloud-helper.service` (root) and `agents-cloud-node.service` (UID/GID 61002), plus `agents-cloud-network.service` when managed forwarding is configured |
| Inventory agent only (earlier) | `shapebox node install --preflight`, `--plan` (informational v1), `--plan-for-apply --output NEWFILE`, then `--apply-plan FILE` | `agents-cloud-node.service` running the inventory agent with no capabilities |

### Preflight statuses

`installer.Observe` (`internal/installer/preflight.go`) reports one overall status:

- `PreflightPassed`: every observation meets the configuration. This does not
  mean installed or Ready.
- `Blocked`: at least one finding is blocking. Examples: OS not Ubuntu 24.04,
  architecture not amd64/arm64, KVM not openable, cgroup v2 controllers missing,
  data directory not on an existing writable XFS filesystem, memory or disk below
  the configured floor, systemd missing, clock not synchronized, or an artifact
  digest mismatch.
- `NeedsReboot`: `/var/run/reboot-required` exists. The tool **never reboots**.
  Reboot the host through your own change process, then plan again.

Only the informational `shapebox node install --plan` (version 1) records a
`Blocked` or `NeedsReboot` observation. Applicable plans refuse to be written
unless preflight passed (`installer.BuildApplyPlan`): that covers `service-plan`
and `--plan-for-apply`. Apply observes the host again. It refuses unless that
observation is `PreflightPassed` and matches the plan's machine, data
directory, device, inode and mount identity (`sameHost` in
`internal/serviceinstall/apply.go`). Preflight accepts arm64 hosts, but signed
releases are built for linux/amd64 only.

Preflight and apply never format, mount or partition storage. They never install
packages and never change the firewall or routes. The managed forwarding unit is
the one exception: it changes IPv4 forwarding sysctls and can be rolled back
([managed forwarding](../architecture/managed-ipv4-forwarding.md)). Provision
these yourself before planning: the `agents-cloud` account (UID/GID 61002, home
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
`/etc/agents-cloud-services`, `/opt/agents-cloud-services`,
`DATA/service-agent`, `/var/lib/agents-cloud-node`,
`/run/agents-cloud-helper`, the node or helper unit file, or the earlier
inventory-agent paths (`existing installation path requires explicit
reconciliation`). A loaded or enabled node or helper unit, or any drop-in, is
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

### Replay and interruption

Run `service-apply` again with the **same** plan file. A completed journal whose
plan digest matches is re-verified and replayed: file identity, modes, owners,
mount target and live unit health. The result has `"replayed": true`. A journal
with only `intent.json`, or with a different plan digest, returns
`ErrRecoveryRequired`. Do not delete the journal to force a fresh run. Replay
needs the original pinned source files, so keep them until verification is done.

After apply, check enrollment, heartbeat identity and helper observations
separately. A running service is not proof of enrollment, qualification or Ready.
