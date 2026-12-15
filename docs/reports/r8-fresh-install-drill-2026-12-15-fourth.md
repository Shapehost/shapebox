# Paris heartbeat sampling on 15 December 2026 UTC

The fourth [R8 drill](../runbooks/r8-fresh-install-drill.md) stopped at
step 6 before any workload mutation. Image preparation and node enrollment
passed. The operator missed heartbeat sequence 4 between two commands.
The reviewer rejected the incomplete observations even though the last
read showed Ready. No service outage was established. Running stop,
renewal under load, workload reboot and reinstall remain unverified
for this candidate.

## Candidate

The [#1157 merge](https://github.com/Shapehost/shapebox/pull/1157)
`24b2f59b5467ae080ced95176539fc6be5a51547` has tree
`d57421f63ceb187d9d8dca46648bcfcb7df30685`. It includes #1034, #1037,
#1038, #1040, #1044, #1080, #1092, #1136, #1138, #1139, #1150, #1151,
#1156, #1153 and #1154. The [previous run](r8-fresh-install-drill-2026-12-15-third.md)
had stopped during image preparation. All three Ubuntu snapshot indexes
matched their pins on the workstation immediately before this rental.

At 11:35 UTC ten public source comparisons and four browser licence
checks passed. Two isolated Go 1.27.3 Linux AMD64 builds of
`v0.0.0-drill.1` matched with an ephemeral drill key. The five binaries
matched the previous unsigned hashes. Linux, Mac and native guest
verification agreed on the 17-file manifest. GNU tar 1.35 produced
the normalized Linux tree digest.

| Artifact | SHA-256 |
| --- | --- |
| Archive | `c4bf85ec6f35dcaffc243869e28c8568f2762d66d929710659e673e0e5611b9c` |
| Manifest | `456cf3a193880509c18e8ddc165ca6db66c7b87abb2bb26c1a23e37ff08116ae` |
| Normalized Linux tree | `37f892d37b0dcf3606a31b409dce07b648a00764330b044b0b6c1d0d24c32cc6` |
| Guest root disk | `9e39102c90414d0087e8986cfa4b28fb17a03e72182aee8506458b355f68aa24` |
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

- **Release and guest** — Seven SSH timeouts and one refused connection
  preceded clean initial access. The Ubuntu 24.04 parent had a Xeon
  E5-2640 v3, 32 logical CPUs and two SATA SSDs. Both RAID1 members
  were present during resynchronization. This provides no performance
  or two-host NVMe qualification. KVM and nested VM creation passed.
  The signed Noble image matched SHA-256
  `ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2`.
  The guest had eight vCPUs, 32 GiB RAM, a 48 GiB OS disk and a
  320 GiB XFS disk. It ran `6.8.0-155-generic`. Initialization,
  time synchronization, project quotas and writable clones passed.
- **Baseline and control plane** — The baseline sweep was clean.
  Control plane installation passed with PostgreSQL 16.16.
- **Backup** — The scheduled encrypted backup ran from 11:59:16
  to 11:59:22 UTC. Only the local hook was exercised.
- **Node** — The image builder returned zero. BusyBox readback and
  both filesystem checks passed. After planning, independent checks
  confirmed the boot, mount identity, disk pins and observers. Step 5
  apply passed.
- **Workload** — The [heartbeat review](#step-6-observation-gap)
  stopped registration. Steps 7–9 required a workload and were skipped.
- **Teardown** — The operator verified the original boot and the
  absence of workload mutations before proceeding with the enrolled
  cleanup. The receipt passed verification at four anchors. The enrolled
  identity was confirmed Revoked. Reinstall was skipped.
- **Final sweep** — Step 11 found no unexplained residue. The run
  ended before workload registration, so step 12 was skipped under the
  pre-workload procedure. There are no Compose counts for this build.

## Step 6 observation gap

Ten consecutive Ready reads covered heartbeat sequences 1 through 3.
Initial heartbeat age was 72.554 seconds and maximum heartbeat spacing
was 86.292512 seconds. This series passed the stability check. During
the 63.99422313 seconds between commands, the operator missed sequence
4. The final pre-registration read showed Ready at sequence 5. The
[reviewer](../../scripts/lab/r8_heartbeat_review.py) requires every
sequence advance, even after the initial two. It correctly refused the
extended series. No new baseline or second attempt followed.

Seven successful generation observations totaled 94.093478337 seconds.
The smoke helper succeeded in 68,657 milliseconds. Neither service
restarted. These observations cannot establish readiness during the
gap. Run the initial and final checks consecutively without pausing
for manual review between them. Preserve the same series through
the final check and stop on any missing sequence.

## Private evidence review

The original cleanup check expected a transition to Validating. A
separate check for this Ready sequence gap bound cleanup to the exact
refusal log and samples. Two boot comparisons returned false negatives
because `cmp -s` compared a saved file directly with
`/proc/sys/kernel/random/boot_id`. Reading and comparing the streamed
bytes confirmed an exact match before any teardown mutation.

The capacity check returned `node_capacity_unset`. There were zero
machines, owners, completed deletes, accepted losses and unattributed
objects. Qualification evidence was retained.

Before guest deletion the transcript reviewer matched all twelve step
records against the separate tally. Step 1 commands 4–11 returned 255.
Step 6 command 2 returned 1 for the sequence gap. Step 10 commands 10
and 13 returned 1 for the boot guard and its read-only diagnosis.
All other recorded commands returned zero.

| Step | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Commands | 21 | 2 | 1 | 4 | 4 | 2 | 0 | 0 | 0 | 21 | 3 | 0 |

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
The watchdog confirmed the server and key absent after 48 minutes
38 seconds. Independent inventory found no servers across six zones
and no project SSH keys. The matching local key pair and disposable
build and transfer directories were removed.
