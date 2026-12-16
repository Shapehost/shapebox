# Linux fork application data, 14 December 2026

The [November installed test](m4-local-paired-snapshots-2026-11-13.md)
and [December readback](r8-fresh-install-drill-2026-12-13.md#restore-profile)
checked both disks. The [fork contract](../fork-semantics.md) also
covers application data such as queues and uploads. The new
[paired snapshot fixture](../../scripts/lab/paired_snapshot_fixture.py)
writes a synthetic queue index on root and the corresponding binary
upload on data. Each run has a fresh identifier. The guest verifies
the upload against the index. The test driver independently reconstructs
both digests for the expected version of the queue.

## Filesystem rehearsal

The [tests](../../scripts/lab/test_paired_snapshot_fixture.py) ran the
guest shell commands in an isolated Linux container with networking
disabled. The paths were redirected to temporary directories. Using
e2fsprogs 1.47.0, the test built two 16 MiB ext4 images with
`mke2fs -d` and read each back using `debugfs` without mounting it.
It changed the source, recovered the captured queue from both images,
then wrote different content to the local copy. The source retained
its own change. Rebuilding and reading back the local images retained
the local change. After both directories were removed, a second read
from the original images recovered the captured queue. The final
write also survived a separate image round trip.

Mixing the original index with a later upload failed the guest check.
Substituting both files from a later generation passed that internal
check and failed the driver's expected hashes. All 21 Linux tests
passed. On macOS the ext4 test skipped because its tools were absent.
The other 20 passed.

```sh
cd scripts/lab
python3 -B -W error -m unittest test_paired_snapshot_fixture \
  test_publication_fixture test_publication_restore_fixture test_lab_oneshot_units
```

## Remaining installed acceptance

For the next approved paired snapshot run, inspect
`linux_product_candidate.paired_snapshots.application_queue`. Each
row records the stage, generation and both hashes. Require the exact
sequence below, matching digests within a generation and different
digests between generations. The fixtures now pause and restart the
current `shapebox-node.service` around admission.

| Stage | Expected generation |
| --- | --- |
| before_stop, source_restarted | captured |
| source_changed | source |
| local_restore | captured |
| local_changed | local |
| source_after_local_write | source |
| local_restarted, local_after_snapshot_delete | local |
| publication_restore | captured |
| publication_changed, publication_restarted | published |

The last three observations apply only to a successful
[managed publication restore](../../scripts/lab/publication_restore_fixture.py).
Keep the existing clean stop, identity, peer isolation and teardown
requirements. The filesystem rehearsal did not run a guest, reset
an identity or transfer a publication. M4-03 still needs installed
and independent-host evidence. The sample makes no claim about
application-level transaction consistency.

### Identity checks for the next installed run

On first boot and after a cold restart, both fixtures compare the
pre-agent observer files with live guest reads from the same boot.
The [bootstrap implementation](../../internal/guestbootstrap/reset_linux.go)
writes a 32-character lowercase hexadecimal OS machine ID and the hostname
`ac-` followed by the new platform machine ID. The D-Bus machine-ID link
must point directly to `/etc/machine-id`. The instance marker must name
the admitted machine, snapshot and original restore operation even after
the restart operation changes.

Keep the fixture revision with the existing `identity_before_guest_agent`,
`fresh_os_and_ssh_identity` and `cold_restart_identity_stable` results.
Older reports lack these additional checks. This observer runs after
systemd starts and cannot establish when the random seed was removed.
The changes require a fresh installed run for acceptance.
