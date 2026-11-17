# Install

Status: DRAFT. Every installation path below is **fresh-install only**. The full
persistent workflow is still pending qualification
([linux-user-workflow](../runbooks/linux-user-workflow.md)). Production deployment
needs its own authorization.

## 1. Verify the signed release

Source: [signed release archives](../signed-release-archives.md),
`scripts/release/verify-bootstrap.py`, `cmd/vmctl/release.go`, `internal/release`.

1. Get the publisher's Ed25519 public key (PEM) through a separate authenticated
   channel. A key downloaded next to the archive cannot establish its own trust.
   **The only signing key used so far is a disposable test key.** Production key
   custody and distribution are open (D-03/D-04).
2. Authenticate the standalone `vmctl` companion **before you run it**. Use
   `verify-bootstrap.py` from an independently trusted checkout and a trusted
   OpenSSL that supports Ed25519 `pkeyutl -rawin`. The helper checks the signature
   over the domain-prefixed manifest, then checks the size and hash of
   `bin/vmctl` against the companion. It never runs the companion.
3. Run the authenticated companion:
   `vmctl release verify` and then `vmctl release extract … --destination NEW_DIRECTORY`.
   Both require `--manifest --signature --archive --trusted-key --version --os linux --arch amd64`.
   The destination must not exist.
4. Review `THIRD_PARTY_NOTICES` and `sbom/*.spdx.json`. Both are signed-manifest
   entries. The verifier does not *require* them to be present, so check the
   authenticated manifest for them if your policy needs them.

The verifier has no freshness or anti-rollback check. It accepts any validly
signed version that you name explicitly. Keep the manifest and verification
output as provenance.

## 2. Control plane

Source: [control-plane setup](../control-plane-local-setup.md),
[node issuer setup](../node-enrollment-setup.md),
`cmd/control-plane/main.go`, `cmd/vmctl/main.go`, `cmd/vmctl/nodeca.go`.

- Write a strict JSON configuration. Unknown fields are rejected. Put the
  PostgreSQL URL in a separate owner-only `database_url_file`. TLS mode needs
  `tls_cert_file` and `tls_key_file`, and an HTTPS `external_origin`.
- Create the node issuer with `vmctl node-ca-init --directory NEW_PRIVATE_DIR`.
  Configure `node_ca_cert_file` and `node_ca_key_file`. Runtime-enabled
  installations also need `execution_signing_key_file`: a distinct Ed25519 PKCS8
  PEM private key ([M3 preparation](../runbooks/m3-persistent-workflow-preparation.md)).
  No product command generates this key outside development Compose; see
  [known gaps](known-gaps.md#trust-and-keys).
- Issue the single-use administrator bootstrap token with
  `vmctl bootstrap --config FILE --token-file NEW_FILE [--ttl 15m]`. This command
  applies the embedded migrations. Start `control-plane --config FILE`. The
  persistent workflow also passes `--terminal-relay --desktop-relay --file-stream-relay`.
- The control plane applies the embedded, checksum-verified migrations at startup
  (`migrations.Apply`). See [upgrade](upgrade.md#control-plane) for what that
  means for later releases.

[Development Compose](../control-plane-compose.md) is an alternative for
development only. Its initializer creates random credentials, the node CA, the
execution signing key and a 30-day development TLS certificate. It refuses
non-empty volumes, so it cannot rotate keys or renew certificates.

## 3. Node: preflight, plan, apply

Source: [preflight](../node-installer-preflight.md),
[split-service installation](../runbooks/service-install.md),
[runtime installation](../runtime-installation.md), `internal/installer`,
`internal/serviceinstall`, `cmd/vmctl/install.go`, `cmd/vmctl/services.go`.

There are two installer front ends. Both run as root, write a new owner-only plan
file that never overwrites an existing one, and apply only a reviewed plan:

| Path | Commands | Installs |
| --- | --- | --- |
| Split services (current) | `vmctl node service-plan --config FILE --output NEWFILE`, then `vmctl node service-apply --plan FILE` | `agents-cloud-helper.service` (root) and `agents-cloud-node.service` (UID/GID 61002), plus `agents-cloud-network.service` when managed forwarding is configured |
| Inventory agent only (earlier) | `vmctl node install --preflight`, `--plan` (informational v1), `--plan-for-apply --output NEWFILE`, then `--apply-plan FILE` | `agents-cloud-node.service` running the inventory agent with no capabilities |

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

Only the informational `vmctl node install --plan` (version 1) records a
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
  as canonical unpadded base64url. The installer refuses a missing or mismatched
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
