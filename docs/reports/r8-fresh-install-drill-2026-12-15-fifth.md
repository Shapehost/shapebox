# Paris heartbeat interval on 15 December 2026 UTC

The fifth [R8 drill](../runbooks/r8-fresh-install-drill.md) stopped
at step 6 before capacity assignment. **The first heartbeat interval
was 120.014929 seconds.** The limit is strictly less than 120 seconds.
The automated observer captured both sequences. In the
[previous drill](r8-fresh-install-drill-2026-12-15-fourth.md) a pause
between commands had left a sequence unobserved.

## Candidate

The [#1161 merge](https://github.com/Shapehost/shapebox/pull/1161)
`c6b5bf1e06c8eaa4a10a27905b544aaf8e83d43b` has tree
`930ad77fcd15fcd065ae8ed8dbc7abbaceb244cc`. Two independent unsigned
builds from the matching branch tree agreed on all five binaries.
Two isolated Linux AMD64 builds of `v0.0.0-drill.1` with Go 1.27.3
and an ephemeral signing key matched those binaries. At 13:56 UTC ten
public file comparisons, four browser licence checks and the three
Ubuntu index comparisons passed.

The first emulated AMD64 verification process crashed in Go garbage
collection. The cause remains unknown. Three fresh network-isolated
containers verified and extracted the same signed files with identical
results. The original failure is retained. The Mac, Linux and native
guest comparisons agreed on all 17 files. GNU tar 1.35 produced the
same normalized tree on Linux and the guest.

| Artifact | SHA-256 |
| --- | --- |
| Archive | `9b1e95e1ca0073ae832f6e45df054c1e16a0c00240f934f5000d872cfbbdeeb1` |
| Manifest | `2fb40be4a2398b95df9c77553a49abb48da1e8e370a5e57551b2d23658b96ef7` |
| Normalized Linux tree | `d1b99fa1f55521bc2ba752948812630fe23eb0680854159e6f3720e1bc66ac50` |
| Guest root disk | `bcdfe25b9bfeb7d05d06e7600cfc53624490a2c7d50cb88295f02eaa62b9fa9e` |
| Guest data disk | `93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17` |

### Manifest paths

```text
LICENSE
NOTICE
THIRD_PARTY_NOTICES
bin/control-plane
bin/control-plane-recovery
bin/guest-agent
bin/node-agent
bin/shapebox
sbom/control-plane-recovery.spdx.json
sbom/control-plane.spdx.json
sbom/guest-agent.spdx.json
sbom/node-agent.spdx.json
sbom/shapebox.spdx.json
share/systemd/shapebox-control-plane-backup.service
share/systemd/shapebox-control-plane-backup.timer
share/systemd/shapebox-control-plane.service
share/sysusers.d/shapebox-control-plane.conf
```

## Installation and teardown

- **Release and guest** — Nine SSH timeouts and two refusals preceded access. The Ubuntu 24.04 parent had a Xeon
  E5-2620 v2, 24 logical CPUs and two SATA SSDs. Both RAID1 members
  were present during resynchronization. This provides no performance
  or two-host NVMe qualification. KVM and nested VM creation passed.
  The signed Noble image matched SHA-256
  `ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2`.
  The guest had eight vCPUs, 32 GiB RAM, a 48 GiB OS disk and a
  320 GiB XFS disk. It ran `6.8.0-155-generic`. Initialization,
  time synchronization, project quotas and writable clones passed.
- **Parent warnings** — Cloud-init completed with two recoverable
  link-local timeouts. The RAID monitor lacked a notification address.
  The SSH key, time sync, name resolution and HTTPS checks passed.
  Both mirrors reported zero degraded devices before and after the
  drill. The monitor was left unchanged.
- **Baseline and control plane** — The baseline sweep was clean.
  Control plane installation passed with PostgreSQL 16.16.
- **Backup** — The scheduled encrypted backup ran from 14:26:28
  to 14:26:48 UTC. Only the local hook was exercised.
- **Node** — The image builder returned zero. BusyBox readback and
  both filesystem checks passed. After planning, independent checks
  confirmed the boot, mount identity, disk pins and observers. Step 5
  apply passed.
- **Workload** — The [heartbeat review](#step-6-heartbeat-spacing)
  stopped registration. Steps 7–9 required a workload and were skipped.
- **Teardown** — The operator verified the original boot and the
  absence of workload mutations before proceeding with the enrolled
  cleanup. The receipt passed verification at four anchors. The enrolled
  identity was confirmed Revoked. Reinstall was skipped.
- **Final sweep** — Step 11 found no unexplained residue. The run
  ended before workload registration, so step 12 was skipped under the
  pre-workload procedure. There are no Compose counts for this build.

## Step 6 heartbeat spacing

All six observations showed Ready with current Linux smoke and approved
artifact policy. Five reads of sequence 1 showed ages from 100.742 to
119.556 seconds. The next read showed sequence 2 at age 4.653 seconds.
Each sample was fresh individually. Comparing the underlying heartbeat
times exposed the 14.929 millisecond overrun. Both the live gate and
the independent reviewer refused the series. No new baseline was taken.

The node journal recorded 344 ms for initial preflight, 20,203 ms for
generation observation and 98,130 ms for the qualification smoke call.
The following preflight and generation calls took 349 and 20,133 ms.
These are helper call durations. The timestamps do not prove which
individual operation caused the overrun. The helper reported three
successful generation observations totaling 61.247630228 seconds.
Neither node nor helper restarted. No workload, renewal under load,
stop, delete, reboot or reinstall was exercised.

## Evidence review

The enrolled cleanup confirmed `node_capacity_unset`, zero machines,
owners, completed deletes, accepted losses and unattributed objects.
The qualification evidence remained in place through receipt verification.

The independent reviewer checked all twelve transcripts before guest
deletion. Counts cover wrapper invocations. Sweep transfer and host
removal were recorded separately. These were the nonzero exits.

- Step 1 command 2 returned 2 during emulation. Command 3 recorded the
  three subsequent verifications of the original files.
- Step 1 commands 5–15 returned 255 during startup. Command 16 returned
  2 for cloud-init warnings. Command 18 returned 1 for a quoting error
  in an operator check. Command 19 returned 1 for the degraded service
  state. Independent key and RAID checks followed.
- Step 6 command 1 returned 1 for heartbeat spacing.

| Step | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Commands | 30 | 2 | 1 | 4 | 4 | 1 | 0 | 0 | 0 | 13 | 3 | 0 |

The independent sweep reviewer accepted `stopped-before-workload`.

| Sweep | Ordered labels | Unfiltered journal lines | Residual lines |
| --- | --- | --- | --- |
| baseline | devices, run, root, shared_memory, locks, cgroup, boot, efi, data, root_runtime | 0 | 0 |
| torn-down | devices, run, root, shared_memory, locks, cgroup, boot, efi, data, namespaces, root_runtime | 1 | 0 |

The single journal match was `agents-cloud-control-plane-backup-status-v1`
under frozen rule 2. All seven filtered files per sweep were empty.
No running or rebooted sweep applied.

After shutdown the VM process and loopback forwarding were absent.
Parent free space was 883 GiB before preparation and after guest removal.
The watchdog confirmed the server and key absent after 45 minutes
5 seconds. Independent inventory found no servers across six zones
and no project SSH keys. The matching local key pair and disposable
build and transfer directories were removed.

## Follow-up checks

At `8a0ddb66b` the [node client](../../internal/nodeclient/heartbeat_timing.go)
reports the time spent in four phases of a slow pair of acknowledged
heartbeats. On Linux ARM64 the three spacing tests passed three shuffled
runs, including the invalid acknowledgement case. The first container
setup failed while preserving archive ownership. The successful run
streamed the binary into a temporary filesystem with the same restricted
capabilities.

At `5093c444e` the [smoke runner](../../internal/hostruntime/runner_linux.go)
checks two disposable destinations concurrently. The kernel copy still
comes first. Both workers must finish before the optional initrd, launch
or cleanup. Persistent boot remains sequential. Fourteen focused Linux
tests passed, including three shuffled race runs. The source guards
reported 65 passes and one privileged boot skip. The staging test
substitutes the clone operation. Neither real XFS timing nor a smaller
heartbeat interval has been established on this revision.

The next installation must retain the first Ready sample and the
two-minute limit. Compare [client intervals](../generation-measurement.md)
with actual heartbeat timestamps and the helper journal. Never infer
continuous readiness from call durations alone.
