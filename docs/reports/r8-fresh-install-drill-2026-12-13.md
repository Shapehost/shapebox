# Linux install, lifecycle and recovery drill, 13 December 2026

**The R8 install, reboot, teardown, reinstall and revocation path passed.**
A separate snapshot test after a warm resume stalled on the same release.
This is evidence for one nested Linux host. It does not qualify an independent
failure domain, an upgrade, a production release or a full milestone.

## Inputs and verification

The [R8 procedure](../runbooks/r8-fresh-install-drill.md) ran on a disposable
Ubuntu 24.04.5 guest with kernel 6.8.0-155-generic, systemd 255, 8 vCPU,
12 GiB RAM, a 20 GiB OS disk and a separate 40 GiB sparse XFS disk.
The data mount had project quotas and reflink enabled. The base cloud image
SHA-256 was `04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94`.
The guest rebooted after updates. No reboot was pending at preflight.

The clean source was `eb20ab6049cd81239ccfb30542890b2256d7885f`.
Git ancestry checks passed for #1034, #1037, #1038, #1040 and #1044.
Two offline Go 1.27.3 builds with one disposable Ed25519 key produced
byte-identical release files for `v0.0.0-drill.1` on linux/amd64.
The [format 4 manifest](evidence/r8-fresh-install-drill-2026-12-13/manifest.json)
lists all 17 files, including one SPDX document per executable. Archive SHA-256
was `8bdd4e07c3f5efde635d75739d94237c6d469917d61fd44a8ae06e534665b1a1`.
The key lived in a temporary memory filesystem in the isolated build container.
Nothing was published.

The first offline build could not find cached modules under the sanitized
Go environment. Making the cache available at the default Go path resolved it.
The bootstrap verifier refused the first transfer because tar preserved a
foreign numeric owner. All hashes matched the builder output. With root
ownership restored, independent Python bootstrap verification, companion
`release verify` and `release extract` each exited 0. No refused executable ran.

Firecracker and jailer 1.16.0 and the 6.1.155 kernel matched the previous
[drill input pins](r8-fresh-install-drill-2026-12-11.md). The
[minimal image builder](evidence/r8-fresh-install-drill-2026-12-10/guest-image-build.sh)
used the released guest agent. Root and data image SHA-256 values were
`7fa109b0498d3fe47e299004535fd40f4791320ab32ffdbd9e326abf9d5f3f09` and
`93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17`.
This image has no qualified desktop or production support claim.

## Observations in UTC

| Step | Observed result |
|---|---|
| 2 · Baseline | At 07:02 only the prepared mount existed. No previous units or accounts. |
| 3 · Control plane | PostgreSQL 16.16 split roles, migration, unit verification and startup passed. TLS health returned serving, metrics exposed 238 matching lines, bootstrap returned 200, login and project discovery passed. |
| 4 · Backup | A manual start of the timer's service produced an encrypted, verified backup and a successful local hook. The timer was enabled. The hook tested its contract only. |
| 5 · Installer | Preflight passed without blockers. Service plan and apply returned 0. Network, helper and unprivileged node were active without a node override. The ticket directory retained a lock file, so an attempted rmdir failed harmlessly. |
| 5 · Enrollment | First heartbeat at 07:02:51. Ready, current smoke and approved artifacts at 07:02:52. Startup relay retries cleared without intervention. |
| 6 · Create | Restricted IPv4 egress, 1 vCPU, 512 MiB guest plus 512 MiB overhead, 3072 MiB disks, 512 MiB snapshot allowance. Create succeeded, active inventory showed running generation 1 and history was empty. Verified the VMM, namespace, cgroup and link alias. |
| 7 · Stop and delete | Both operations succeeded. Active inventory became empty and history showed deleted generation 2. No remaining Firecracker process, namespace or matching link alias. |
| 8 · Reboot | Boot ID changed. The actual data mount ID remained 48 and the filesystem UUID matched. All four services started automatically. Ready with current smoke and approved policy after reboot. |
| 9 · Diagnostics | Both commands returned 0 and emitted shapebox-diagnostics/v1. Control-plane output was 2645 bytes and node output was 2115 bytes. |
| 10 · Teardown | Cordoned the node and stopped node and helper. The decision-bound plan was applicable with zero unattributed entries, one completed delete, zero accepted losses and qualification evidence. Check, apply and receipt verification succeeded. Four archive anchors remained. The recursive numeric workspace listing was unchanged. |
| 10 · Reinstall | A new ticket and matching node and runtime trust IDs produced a new Ready identity. Smoke and policy both passed. The CLI returned revoked=true for the old identity and inventory confirmed Revoked alongside Ready. |
| 11 · Shutdown | After the additional tests below, the replacement node and helper stopped. The backup timer and control plane were disabled and stopped. The forwarding unit was stopped separately. |
| 12 · Compose | [Native ARM64 acceptance and rename checks](current-compose-2026-12-13.md) passed, including service recreation, TLS, database identity and zero legacy names in environment, configuration and logs. |

The [sweep details](evidence/r8-fresh-install-drill-2026-12-13/sweeps.txt)
record every mount and counter. All six filtered counts were zero in each
phase. The single raw running journal match was the frozen backup status v1
tag. Backup verification also used the frozen verification v1 tag. Console
matches were guest-side R9 strings for the Linux hostname, guest control and
file streaming. No old host name appeared in archived object names.
Outputs here are reduced to results and hashes. Private configuration, session
state and raw diagnostic bundles are excluded.

## Additional checks

A random 65,536-byte CLI upload, download and guest-side hash all matched
`9fdc9ec66b7261a9b2faa541feaed0c084fac3c8726a2f5a419ded7dc84a1605`.
Restarting the control plane and then the node changed each service PID.
Firecracker retained its PID, generation, guest boot ID and file. A clean stop
and cold start advanced to generation 2 with a different guest boot ID and
the same hash. A premature exec returned conflict while start was pending.
The start response also contains the previous operation ID. Watching
`machine.current_operation_id` confirmed the new start before repeating exec.

[Real filesystem tests](evidence/r8-fresh-install-drill-2026-12-13/filesystems.log)
passed on XFS, renumbered XFS, ext4, btrfs and tmpfs. The first launch from
the noexec run mount was denied. Running the test binary from a private root
directory succeeded. The renumber test moved the same XFS image between loop
devices with simulated boot IDs. Physical disk renumbering across a real
reboot remains untested.

The reinstalled node ran a second machine. A random marker in /run and the
guest boot ID survived suspend and resume. Suspended inventory had no running
VMM. The resumed generation was 2 and the checkpoint carried a resume receipt.

The [offline readback driver](../runbooks/m3-05-offline-snapshot-readback.md)
then wrote both disks and stopped the resumed machine. Snapshot capture was
admitted but the helper repeatedly failed before writing a pair intent.
The command referenced the resume operation, whose stop was recorded in the
checkpoint journal. The ordinary start journal had no corresponding stop.
The first driver lost its CLI read during concurrent observation. Database
inspection confirmed capture was still pending. A fresh third machine also
reached snapshot admission. All 47 sampled helper snapshot calls targeted the
first operation. The second driver was stopped while waiting. Neither pair
was published. No workspace records were changed by hand.

## Snapshot retest

The same disposable VM was shut down and both disks were reset from clean
inputs. The new [release manifest](evidence/r8-fresh-install-drill-2026-12-13/manifest-retest.json)
binds the installed binaries to `6205d64929a0bf21deac3e3845940c9ba6e0e420`.
Two offline builds of `v0.0.0-drill.2` matched. The archive SHA-256 was
`d3868f610e9c82122a26a2c2685684cc5c6f6ca0c10ec75c3f8863903d49ad13`.
Bootstrap, verification and extraction passed. The new guest root image hash
was `5d1606c8f2d500a7d059c09599b550cec3023aaea5c27f1aaf1d56cee678366f`.

The helper now checks the original start and the checkpoint journal for a
single direct warm resume. It verifies the prepared and launched runtime,
exit, clean shutdown and both retained filesystems. It refuses incomplete
or contradictory evidence. This change does not add support for arbitrary
checkpoint chains or transitions.

On the fresh installation, the node was Ready at 07:20:53. The RAM marker and
guest boot ID survived again. A probe was temporarily refused while the helper
was busy. The resume succeeded without intervention. After stop, snapshot
capture succeeded in 2,903 ms. The manifest reported `offline` and
`local_ready`, with SHA-256
`c41d6ed242b61fbe01ad314dcf979aa603d78c8030904fa5280c762335434df7`.

The fork step returned `no_capacity`. The minimal R8 profile omits the
immutable initramfs required by [restore admission](../../internal/machines/snapshot_restore.go).
The snapshot was deleted. Ordinary machine deletion returned conflict for
the checkpoint owner. The checkpoint-specific delete returned a cleanup
receipt, checkpoint state became retired and active inventory was empty.
The decision-bound teardown planner still reported `runtime_not_drained`
for the workspace. No teardown apply was attempted on that plan. This
remains a limitation after checkpoint and snapshot use. The earlier teardown
success covers a completed ordinary machine delete only.

## Restore profile

A further fresh install used the same signed release, with a pinned initramfs
in the smoke profile and artifact policy. The project permitted two machines.
The host and project allocation each allowed 2 vCPU, 2048 MiB RAM and 25472
MiB disk. Two static amd64 guest-bootstrap builds from the release commit
matched. The [builder](../../scripts/lab/build-guest-initramfs.py) produced
identical 4,248,576-byte newc archives with SHA-256
`4ee43d9bdea597275d5a77382c6e26ac7d694d37cb6836be5037820d6a631a06`.
The driver ran on the disposable VM against loopback TLS with the verified
Shapebox binary. This differs from the lab02 tunnel procedure. The initial
runs used the merged driver before its documentation pins were filled.
Subsequent hash checks matched the merged source. No lab02 window or owner
acceptance is inferred.

The root image was rebuilt for this clean install. Its SHA-256 was
`6203492c3fe2120ffa35ff31310ccd6d14a375e68ef2d3f0b7ae7b6a68379e59`.
The node reached Ready at 07:28:54. The driver wrote a marker, a synced
4 MiB file and a final 1 MiB file without explicit sync to each disk. It
cleanly stopped the machine and took an offline snapshot. A fork booted
through the pinned initramfs. At 07:31:06 the driver returned
[readback_equal](evidence/r8-fresh-install-drill-2026-12-13/readback.json).
All eight comparisons passed, the fork had a different guest boot ID and
the source stayed stopped. The CLI deleted the fork and source, active
inventory emptied and snapshot state reached deleted. This establishes
local readback after an orderly stop on this configuration only.

The same installation then ran the test on a new machine after one direct
warm resume. Guest exec confirmed the same RAM marker and boot ID after
resume. The source stopped cleanly, snapshot capture took 7,395 ms and the
fork started. At 07:34:58 the [second readback](evidence/r8-fresh-install-drill-2026-12-13/readback-warm.json)
also passed all eight comparisons. The fork boot ID differed and the
generation 2 source remained stopped. These two receipts retain the driver's
hashes and comparison results without the session, machine identifiers or
private state. They do not measure recovery after host loss.

## Related checks

- [Four Chromium acceptance fixtures](current-browser-2026-12-13.md)
- [Fenced recovery and node CA rotation](current-dr-2026-12-13.md)
- [Hardware capacity and remaining lab constraints](lab-feasibility-2026-12-13.md)

## Final cleanup and open finding

After both fork tests, the CLI reported four deleted machines, two deleted
snapshots and a retired checkpoint with a cleanup receipt. Active inventory
was empty. There were no remaining Firecracker processes or guest namespaces.

**Teardown after snapshot deletion remains blocked.** A second decision-bound
plan returned `runtime_not_drained`. A separate read-only diagnostic build
traced this refusal to the unknown-intent branch of the
[drain walk](../../internal/serviceinstall/forwarding_runtime_linux.go) for
`paired-snapshots`. Both snapshots retained intent, ready, delete and deleted
records. The [teardown planner](../../internal/nodeteardown/workspace_linux.go)
also treats this directory as requiring inventory evidence. A safe resolution
needs a verified chain from capture through deletion and attribution of any
retained objects. Do not remove the journal or treat a filename as proof.
No inapplicable plan was applied. No install or runtime state was edited to
bypass a refusal.

The disposable VM was shut down and removed at 07:37 UTC, within the approved
four-hour window. The same domain was used throughout, with clean disk resets
between passes. Its UUID, pool UUID, storage paths and unrelated disk references
were checked before removal. The dedicated pool, disks, cloud seed, temporary
access key and directory were removed. The original four domains retained
their states. No new network remained. The parent's root filesystem reported
144 GiB available before and after the drill at whole-GiB resolution.
