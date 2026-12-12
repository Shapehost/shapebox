# Retained node transient recovery process

Status: source-reviewed execution plan with a bounded read-only mapping probe;
**not certificate or checkpoint recovery acceptance**.
Use only after target, backups, protected inputs and exact executable are verified.
Keep the original `agents-cloud-node.service` stopped and unchanged. Do not run
its ordinary `run --ensure-enrolled` command or introduce dependencies that start it.

The installed node configuration refers to credentials below
`/run/credentials/agents-cloud-node.service` and state at
`/var/lib/agents-cloud-node`. A newly named transient unit must map its own loaded
credentials to that old path in its private mount namespace and bind the existing
state directory. Loading the original configuration unchanged is insufficient if
these paths are absent. Never copy the identity to a new writable directory.

## Required metadata probe

Before any node command, run a separately named, short-lived metadata-only unit
with the same properties below. Verify UID/GID 61002, exact config/CA file hashes,
readability without printing contents, expected node ID, original state-directory
device/inode and 0700 ownership, and the helper socket's expected path and peer
access. Check the original node service remains stopped. The probe must not call
node-client `Open`, create an identity, acquire or remove journals, or contact the
control plane. Preserve its unit status, exit code and sanitized result. Failure
requires diagnosis; do not weaken file permissions or edit original config.

The coordinator's first live probe passed using exclusive unit
`agents-cloud-recovery-map-47e6dd8da7.service`, Type=exec, UID/GID 61002,
NoNewPrivileges, PrivateTmp, ProtectSystem=strict, ProtectHome and a 30-second
runtime bound. Both credential and state mounts were read-only. It checked the
expected node/configured state path, credential readability and mapped state
device/inode; identity SHA remained unchanged. It did not open the node client or
make network requests. This establishes the observed read-only mapping, not the
additional proposed CA-hash comparisons or a writable journal/recovery execution.
[Sanitized receipt](../reports/evidence/recovery-8136090/mapping-probe-sanitized.txt).

## Transient property template

Use an exclusive name such as `ac13345-cert-prepare-UNIQUE.service`. Substitute
that exact unit name in the credential bind source; use literal paths to avoid
shell expansion and unit-specifier ambiguity. Supply properties as separate
`systemd-run --property=...` arguments, followed by an exact executable argv.
The following is a template, not a command to execute without the metadata probe:

```ini
Type=exec
User=61002
Group=61002
Restart=no
UMask=0077
LoadCredential=node.json:/etc/agents-cloud-services/node.json
LoadCredential=ticket:/etc/agents-cloud-services/ticket
LoadCredential=server-ca.pem:/etc/agents-cloud-services/server-ca.pem
LoadCredential=node-ca.pem:/etc/agents-cloud-services/node-ca.pem
BindReadOnlyPaths=/run/credentials/ac13345-cert-prepare-UNIQUE.service:/run/credentials/agents-cloud-node.service
BindPaths=/var/lib/agents-cloud/service-agent:/var/lib/agents-cloud-node
ReadWritePaths=/var/lib/agents-cloud-node
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=
AmbientCapabilities=
TimeoutStopSec=30s
RuntimeMaxSec=780s
```

The template deliberately omits `RestrictSUIDSGID=yes`, which the installed
unit of that release still carries: systemd's filter for it fails every
`openat2` with `ENOSYS`, and a node-agent with SEC-86 (`2cc4145a1`) or later
opens its state only with `openat2`, so the transient unit would fail
([INS-42](../security/findings-register.md#ins-42)).
Preserve the installed resource-policy bounds as additional properties. Do not
copy `Requires=agents-cloud-helper.service`, enable a service, or use automatic
restart. Capture output in exclusive root-owned 0600 files in the protected
recovery directory. Record the actual transient unit name and process handle;
poll that handle rather than relaunching after an observation timeout. Retain
terminal status before removing only the new transient unit's runtime metadata.

The preparation executable argv is exactly:

```text
/path/to/pinned/recovery/node-agent certificate-recovery-prepare --config /run/credentials/agents-cloud-node.service/node.json
```

For a binary reachable only through the unit's private bind mount, use
`/usr/bin/env` as the executable passed to `systemd-run`, followed by the absolute
private path and the exact arguments above. Otherwise `systemd-run` can reject
the private path before entering the service namespace. For example, with an
exclusive read-only bind of the verified staged `bin` directory to
`/run/EXACT-UNIT.service.bin`, the executable argv is:

```text
/usr/bin/env /run/EXACT-UNIT.service.bin/node-agent certificate-recovery-prepare --config /run/credentials/agents-cloud-node.service/node.json
```

This is direct argv execution, not a shell command. Verify traversal permissions
on the new staging source and private target; do not change original installation
parents. The coordinator's [actual preparation report](../reports/retained-13345-certificate-preparation-2026-11-16.md)
records the earlier permission and path-resolution failures separately from the
successful execution. That success establishes preparation only, not redemption.

Preparation writes its durable recovery journal in the original state directory;
it is not a read-only probe. Redeem with a new exclusive unit using the same
mapping and an explicit owner-private ticket file in the original state directory,
such as `--ticket-file /var/lib/agents-cloud-node/recovery-ticket-EXACT-ID.json`.
Create only that new file, exclusively, with effective node UID ownership and
mode 0600; do not change ownership of existing state or use a recursive chmod.
The ticket reader requires an absolute, regular, non-symlink file owned by the
effective user with no group/other access and rechecks identity after opening.
Credential readability alone is insufficient. The earlier `LoadCredential`
ticket attempt failed this protected-read boundary; do not assume a credential
mount satisfies this separate owner check. Keep the original issued ticket
protected and preserve exact ticket/CSR identity on retry.
Only the ticket file path, never its token, belongs in argv or unit properties.
For `checkpoint-recovery-deliver`, retain the same mapping and bind the explicit
phase, admitted operation and command hash. Certificate recovery and delivery are
separate operations; no automatic transition to ordinary reconciliation follows.

Systemd's documentation defines per-unit credential paths and namespace-local
bind mounts. Its v255 source calls credential setup before mount-namespace setup,
supporting this ordering; the deployed systemd version and actual mapping still
require the metadata probe. Sources: [systemd 255 execution settings](https://www.freedesktop.org/software/systemd/man/255/systemd.exec.html),
[v255 execution ordering](https://github.com/systemd/systemd/blob/v255/src/core/exec-invoke.c).
