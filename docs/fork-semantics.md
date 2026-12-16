# What a fork copies and what it resets

This page is for project members who restore snapshots. It describes what the
code does today. It does not describe a planned or promised behaviour.

A **fork** is a new machine booted from a snapshot. You make one in two ways:

- **Snapshot restore:** `POST /v1/projects/{project}/snapshots/{id}/restore`, or
  `shapebox user snapshot-restore`, or **Restore** on a snapshot row in the
  dashboard's recovery view.
- **Publication restore:** `POST /v1/projects/{project}/publications/{id}/restore`,
  or `shapebox user publication-restore`, or **Restore** on a publication row.

Both paths boot a new machine from the same two disk images. The rules below
apply to both, for Linux and Android templates alike. Android forks copy more
device state; see [Android limitations and fork](android-limitations-and-fork.md).

## In short

> A fork copies the source machine's disks byte for byte. **Nothing on the disks
> is scrubbed.** Application data, credentials, tokens and private keys are
> copied. Before any of your code runs, only the platform identity of the guest
> is reset: machine-id, hostname, D-Bus machine-id, systemd random seed and SSH
> host keys. Memory and running processes are not copied.

## Before taking a snapshot for a fork

Confirm with your operator that the source machine's artifact policy pins an
immutable initramfs (`initrd`) before capture. A snapshot can succeed without
this pin, but both snapshot restore and publication restore will refuse it.
Publishing the snapshot cannot add the missing pin.

If a restore returns `no_capacity` with reason `snapshot_initramfs_required`,
adding node capacity will not help. The dashboard and CLI explain that
you need a new snapshot from a profile with the pin. Ask the operator
to confirm the profile before capture. For a publication restore, publish
the new snapshot and select that publication. Use a new CLI request name
for a different source. Reusing the original name with the original inputs
replays the recorded refusal. A plain `no_capacity` response does not
establish that a pin is missing.

## What a fork copies

A snapshot is taken only from a **stopped** machine (`consistency: offline`).
It holds exactly two disks: `root` and `data`. A fork gets both, byte for byte,
as they were when the source stopped. That includes everything on them. The
last column is the matching entry of `fork_disclosure.copied` in the API:

| Copied | Examples | `copied` entry |
|---|---|---|
| Both disks | The whole `root` and `data` disk images | `root_and_data_disks` |
| Installed software and files | Packages, binaries, configuration, home directories, logs, shell history | `installed_software_and_files` |
| Scheduled work | cron entries, systemd timers and services enabled at boot (files on the disks) | `installed_software_and_files` |
| Application data | Databases, caches, queues, uploaded files | `application_data` |
| Credentials and tokens | API keys, cloud provider credentials, OAuth refresh tokens, session cookies, `.env` files, password stores | `app_credentials_and_tokens` |
| Private keys and user SSH keys | TLS private keys, GPG keys, `~/.ssh/id_*`, `~/.ssh/authorized_keys` (the same login keys work on the fork) | `private_keys_and_user_ssh_keys` |
| Application-generated identifiers | Install IDs, client IDs and UUIDs that software stored on disk | `application_generated_identifiers` |
| Container identity | Docker and containerd state, images and container IDs on the disks | `container_and_docker_identity` |

Because the fork boots the same software, services enabled at boot start on
the fork too. If the source is also running, both machines can run the same
scheduled jobs and present the same credentials to outside systems.

## What a fork resets

Restore always boots through the platform's pinned early-boot gate
(`guestbootstrap.ResetIdentity` in a host-pinned initramfs). It runs before
any program from your disks. It changes only these files on the root disk.
The last column is the matching entry of `fork_disclosure.reset` in the API:

| Reset | How | `reset` entry |
|---|---|---|
| OS machine ID | `/etc/machine-id` gets a new random 128-bit value | `os_machine_id` |
| Hostname | `/etc/hostname` becomes `ac-` followed by the fork's platform machine ID (the `machine.id` in the restore answer), not the OS machine ID | `hostname` |
| D-Bus machine ID | `/var/lib/dbus/machine-id` becomes a link to `/etc/machine-id` | `dbus_machine_id` |
| systemd random seed | `/var/lib/systemd/random-seed` is removed | `systemd_random_seed` |
| SSH host keys | Every `ssh_host_{rsa,dsa,ecdsa,ed25519}_key`, `.pub` and `-cert.pub` in `/etc/ssh` is removed; a new Ed25519 host key is written | `ssh_host_keys` |

The gate then writes the platform's instance marker,
`/etc/agents-cloud/instance.json`. Later cold starts of the same fork keep
this identity. If a reset is interrupted before the marker is written, the
retry can choose a different machine-id and host key; your code has still not
run at that point.

After boot, your code runs as root in the guest and can change these files.
The reset is a starting state, not a lasting integrity guarantee.

## What the platform gives the fork

These belong to the new machine and are never read from the disks:

- a new machine ID, operation and assignment in the control plane;
- its own reservation against the project quota;
- a network attachment that the node assigns when the machine starts, when the
  template has a network (network configuration files inside the guest are
  copied like any other file);
- platform access (terminal and preview tickets, exec grants, vsock channel).
  No platform credential is stored on the disks, so none is copied.

## Where a fork can go

- **Same project only.** A restore is admitted only into the snapshot's or
  publication's own project, and only for owners, admins and operators.
- A snapshot restore runs on the node that holds the snapshot. A publication
  restore can run on any eligible node in the project's pool.

## Where the disclosure appears

Every place you start a fork states what it copies:

- **API:** the restore answer (`202`) carries `fork_disclosure` with
  `version`, `copied`, `reset` and `summary`, for Linux and Android templates.
  Template discovery (`GET /v1/projects/{project}/machine-templates`) also
  carries `fork_disclosure` on each template. Both fields are additive; older
  clients ignore them. A replayed restore (same idempotency key) returns the
  same disclosure.
- **CLI:** Before restoring, use `shapebox user snapshot-recovery --project PROJECT`.
  When snapshots or publications are present, the human-readable catalog
  explains what both Linux and Android forks copy before listing any actions.
  The `--json` option returns the API view unchanged.
  `shapebox user snapshot-restore` and `publication-restore` print the
  server's JSON answer unchanged on standard output and one
  `Fork disclosure: …` line on standard error.
- **Dashboard:** each snapshot and publication row in the recovery view shows
  **Fork disclosure**, and the message after a restore starts with it.

The dashboard can use the older Android template disclosure when the
top-level template summary is missing or unusable. When no usable summary
is available, including when a publication has no matching source row,
the dashboard shows a general warning. The CLI uses the same warning for
restore answers without a usable summary. It covers copied credentials,
Android device identifiers and keys, and the platform identity reset.
The Android details apply only to Android forks.

## What to do before you fork

- Treat a fork as a second holder of every secret on the source. Rotate or
  revoke credentials that must not be shared, or remove them before you stop
  the source and take the snapshot.
- Prefer per-machine credentials that you can revoke one at a time.
- Disable boot-time jobs that must run only once, or make them check where
  they run.
- Tell clients that pinned the source's SSH host key to expect a new one.

## Status

The copy-everything behaviour is recorded as [SNP-34](security/findings-register.md#snp-34).
Its status is `accepted-risk`: the owner accepted it for beta on 2026-12-05
(decisions brief batch B, with S7), so this page describes the behaviour beta
keeps, and nothing is scrubbed.
