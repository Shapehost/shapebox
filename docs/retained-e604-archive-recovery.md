# Retained e604 installation archive recovery

This is a one-run recovery tool for `service-split-e604b665fb5a` on
`agents-cloud-m0-01`. It does not rerun the fixture or network recovery, drop a
schema, remove runtime data, or turn the failed run into a passing result.
The earlier retained 442 installation is outside its path allowlist.

The coordinator reported the corrected `vmctl network-recover` completed with
exit 0 at 21:38:08 UTC on 2026-11-15, restoring the exact original forwarding
snapshot with `ip_forward=0` and retaining all four network journal files.
The original network oneshot remained active. The coordinator compared its
bytes with `plan.forwarding.unit`, confirmed no `ExecStop`, and stopped only
that unit; QGA 67154 observed it inactive with MainPID 0. These are reported
runtime observations, separate from this script's local tests. Planning checks
the restored forwarding state and stopped service state again.

The original apply-plan file is root-owned mode 0600 and its reported SHA-256 is
`de3a32e831668deced6b6fa07e5eaff4cd83c48cbfdfd0c115ec6d7e366ce32b`.
The exact current boot ID must be supplied from the coordinator's trusted lab
observation. No boot ID is inferred or accepted across boots.

## Procedure and review boundary

Stage the reviewed script alongside `managed_forwarding_reboot.py` and its
imports in a private directory outside the retained work directory. Neither the
script invocation nor its parent shell command should contain the full retained
run name: the process guard deliberately rejects processes referring to owned
installation paths. The example staging path is `/root/e604-recovery`.

Run the following only after confirming the current script hash and boot ID:

```sh
python3 /root/e604-recovery/recover_retained_e604.py plan \
  --boot-id "$verified_boot_id" \
  --plan-file-sha256 de3a32e831668deced6b6fa07e5eaff4cd83c48cbfdfd0c115ec6d7e366ce32b
```

Planning writes only an exclusive private lock and manifest in the original
work directory. Review the generated manifest privately before applying its
printed SHA-256. It inventories inode, ownership, mode and file hashes; it may
include sensitive installation metadata and must not be published.

```sh
python3 /root/e604-recovery/recover_retained_e604.py apply \
  --manifest-sha256 "$reviewed_manifest_sha256"
```

Apply repeatedly checks the same boot, unchanged baseline and preserved evidence,
inactive units, absence of service UID processes/VMMs/managed namespaces/helper
child cgroups, and absence of installation mounts. It archives the exact three
unit files, optional exact node/helper enablement links, configuration, release
binaries, service-agent state, empty mount target, install journal and network
journal. Per-filesystem root-owned mode-0700 anchors are:

- `/etc/.agents-cloud-recovery-e604`
- `/opt/.agents-cloud-recovery-e604`
- `/var/lib/.agents-cloud-recovery-e604`
- `/var/lib/agents-cloud/.recovery-e604`

Moves use Linux `renameat2(RENAME_NOREPLACE)` and retain original inode identity
and bytes. Each move has a manifest-bound intent and completion receipt. The
script refuses foreign anchors, overwritten targets, cross-device moves,
replacement inodes, symlinks except the exact enablement links, and hardlinked
files. It reloads systemd, confirms the three units are absent, and removes only
the exact unused `agents-cloud` UID/GID 61002 account without removing its home
or any files. The private archive retains numeric ownership. No SQL is issued;
the database schema remains for inspection.

The original work directory, report, managed runtime and its profile stay in
place. The script hashes selected critical original evidence before and after;
it does not claim to independently validate every byte of the database or runtime.
The final receipt explicitly records `original_run_passed=false` and
`runtime_acceptance=false`.

A retry with the same manifest can finish an interrupted move only when a prior
matching intent exists and the archived inode tree still matches. A crash between
creating an archive anchor and writing its owner receipt fails closed and needs
coordinator inspection. Do not delete anchors or invent receipts to force a retry.
Account removal similarly requires its recorded intent for partial resumption.
No new fixture may start concurrently with this recovery.

## Validation and remaining acceptance

Code revision `a640c78` passed:

```sh
python3 -m unittest discover -s scripts/lab -p 'test_recover_retained_e604.py'
```

Eight tests cover preservation and replay, target collisions, replacement source
inodes, interrupted moves, archive tampering, foreign paths/boot guard rejection,
symlink/hardlink sources, and unowned anchors. The temporary test paths are
resolved on macOS; production symlink rejection remains strict. These local tests
use a controlled rename adapter and do not establish actual Linux `renameat2`,
systemd/account behavior, or completed lab recovery. Coordinator review and actual
Linux/retained-host validation remain required before the recovery is credited.
