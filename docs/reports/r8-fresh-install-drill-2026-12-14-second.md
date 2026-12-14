# Second Paris installation rehearsal on 14 December 2026

**Step 5 failed after enrollment.** The new diagnostic reported
`unverified` at `ipv6-deny`. No workload ran. Teardown, revocation
and rental removal were verified.

## Scope and build

The [R8 drill](../runbooks/r8-fresh-install-drill.md) used public main
`ce6daa1ffee84658954865e16940eb03831afbe1` after #1092. Ancestry checks
covered #1034, #1037, #1038, #1040, #1044 and #1080. The
[first Paris rehearsal](r8-fresh-install-drill-2026-12-14.md) used an
earlier build. This trial used a new host and a disposable signing key.

Step 1 used two matching builds of `v0.0.0-drill.1` for Linux AMD64.
The initial Alpine emulation check did not pass. Debian emulation with
one Go processor and asynchronous preemption disabled verified the
archive and extracted tree. The following SHA-256 digests identify the
drill artifacts.

| Artifact | SHA-256 |
| --- | --- |
| Archive | `8d96910085db5c29b9cbdbfbb4f2572d2851ded69172edc59b4fff03bd81cbfb` |
| Manifest | `8a078ad455fca0095f4baedfdf99374cc644b07bc1bf2db10f878fe7260c8685` |
| Separate failure summary tool | `e8abc1ca522a7991ee4087c2ba3f1ba35378f316fadae5d6cfa061c260f46f74` |

The signed manifest contains 17 files.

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

## Host and guest

The Paris EM-B212X-SSD ran Ubuntu 24.04 with kernel 6.8.0-146-generic
on a Xeon E5-2640 v3 with microcode 0x49 and 32 logical processors.
KVM API 12, VM creation and nested VMX passed. Root had 883 GiB
free on two SATA SSDs in RAID1. This one host cannot establish independent
two-host recovery or NVMe performance.

The signed Noble image matched SHA-256
`04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94`.
The guest used eight vCPUs, 16 GiB RAM, a 48 GiB OS disk and a separate
256 GiB data disk. Cloud-init finished without errors. The default DNS
relay failed. Deduplicating the provider resolver list and setting it on
the guest interface restored both Ubuntu archive lookups. The clock
reported synchronization before package installation.

The upgrade reset the guest resolver. Reapplying the same provider
settings allowed the existing package installation to finish. After
reboot the guest used those settings again and synchronized its clock.
Cloud-init reported no errors. Kernel 6.8.0-155-generic exposed KVM API
12 and created a VM. The guest reported 15,873,068 KiB available RAM,
43 GiB free on the OS disk and 251 GiB free on XFS. The data mount
reported reflink support, project accounting and enforcement. A forced
reflink clone grew by one byte while the original stayed at 4096 bytes.

## Installed checks

The table follows the [runbook commands](../runbooks/r8-fresh-install-drill.md#steps).
It records checked results without private identifiers, raw environment
values or enrollment material.

| Step | Result |
| --- | --- |
| 1. Native AMD64 release verification and extraction | The transfer checksum matched. Both `release verify` and the extracted-tree check returned the pinned commit, archive digest and 17 files. |
| 2. Baseline | `drill-node-01` had only the generated data mount unit and mount path. No matching account or group. The baseline sweep was clean. |
| 3. Control plane | PostgreSQL 16.16 was active. Role setup, migration, service startup, bootstrap and CLI login passed. The CLI returned exactly one project with the owner role. |
| 4. Scheduled backup | Timer active and enabled. Service result succeeded. Status confirmed encryption and a successful local hook. The metrics file was nonempty, the four backup variables matched and the legacy-name check was empty. This hook did not prove offsite storage. |

## Step 5 stopped at qualification

The guest image builder verified the pinned materials, ran read-only
filesystem checks on both images and compared the extracted guest agent
with the release binary. The SHA-256 values were as follows.

| Input | SHA-256 |
| --- | --- |
| Guest agent | `7d3f8e199ec88a0e4747c773a1ff62269bfc0c35c0fd8ee10ecf21c3ed3580e2` |
| 2 GiB root | `7c9ffdbc81f14ae5f6303d16c08bcebe5a4a4afc300c797b415a60e9a0d20fda` |
| 1 GiB data | `93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17` |

Both preflight results were `PreflightPassed` on the same boot and
filesystem. The service plan matched its saved output. Service installation succeeded. The step 5 wrapper later exited 1
when the monitor found the retained qualification failure. The network unit was active and static. Helper and node
were active and enabled. All three reported zero restarts. The reserved
node enrolled in the lab pool and the policy registration succeeded.
The retained inventory still showed `Validating`, with current Linux
smoke and policy approval both false.

The monitor stopped at the explicit recovery message. One intent and
one receipt agreed on operation, generation, profile and start time
within this attempt. The same-revision summary binary matched the
digest above and exited zero. The receipt and raw journal stayed on
the disposable guest.

| Observation | Result |
| --- | --- |
| UTC interval on 14 December | 14:39:26.179436265 to 14:40:16.092212159 |
| Result and stage | `smoke_failed` at `ipv6-deny` |
| Guest ready, block probe verified, smoke cleanup verified | All true |
| IPv6 observation | `unverified` |
| Denial verified | False |
| Last recorded drop count | 0 |

The measurement completed without verifying denial. The saved count can
precede the failed check. It cannot establish the count at failure or
explain the cause. No workload, enrollment retry, ticket cancellation
or reinstall followed. Steps 6–9 did not run.

## Enrolled cleanup and name checks

Both observers stopped. The table monitor recorded two lines. The
execution trace recorded 58 lines, including 15 mentioning
`shapebox_probe`. Neither contained a legacy name. The only project
had zero machines. With capacity unset, placement was unavailable and
the cordon request returned `node_capacity_unset`. The stopped services
yielded an applicable plan with zero unattributed entries and zero
owners. The qualification lane remained present.

The lab decision bound the plan to the installed node. Check and apply
passed with `cp_unverified`. The local receipt covered 11 archived
entries. Verification checked 19 items and returned no problems.
All four archive anchors matched the plan. The service paths and node
units were absent, the service account remained and the workspace
listing was unchanged. The separate revocation request succeeded and
inventory showed `Revoked`. The control plane and backup timer stopped
and were disabled.

| Sweep | Unfiltered journal lines | Names, units, kernel objects, environment, filtered journal, network namespaces and find errors |
| --- | --- | --- |
| Baseline | 0 | All seven counts zero |
| Torn down | 1 | All seven counts zero |

The baseline mount list was `/dev`, `/run`, `/`, `/dev/shm`, `/run/lock`,
`/sys/fs/cgroup`, `/boot`, `/boot/efi`, `/var/lib/shapebox`, `/run/user/0`.
The final list added `/run/netns` before `/run/user/0`. The one journal
match was the frozen format identifier
`agents-cloud-control-plane-backup-status-v1`. Reclassification left
zero residual names. The offline sweep reviewer accepted the
`stopped-before-workload` layout. Running and rebooted sweeps are absent
because qualification stopped the drill.

## Step 12 on native Linux ARM64

The development Compose check used the same commit, a unique
`shapebox-dev-` project and a native ARM64 Docker VM. The image build
used Go 1.27.3. ELF inspection confirmed ARM64 for the control plane,
CLI and initializer. This provides separate architecture evidence from
the [earlier AMD64 run](s10-amd64-compose-2026-12-14.md).

| Check | Observed result |
| --- | --- |
| Old variables, rendered config and logs | 0, 0, 0 |
| Compose config, initialization and startup | All exited 0 |
| Containers, volumes, networks | 0/0/0 before, 2/3/2 running, 0/0/0 after removal |
| Name prefix | All seven resources used the chosen project prefix |
| PostgreSQL 16 database and user | Both `shapebox` |
| Copy mounted server certificate and GET `/healthz` on port 8443 | Python verified TLS 1.3 with the copied certificate and received HTTP 200 |

Both services reported running. Cleanup also removed the copied
certificate, temporary inspection container and test image tag.

## Step 13 and verdict

This is a partial step 13 record. The tables summarize checked results.
Complete per-command transcripts are unavailable. Sensitive records
stayed on the disposable guest until removal.

After copying the reviewed results, the operator shut down the guest,
waited for QEMU to exit and removed its disks, seed, image and keys.
The guest directory and forwarding listener were absent. Direct QEMU
used no libvirt domains, pools or networks. Root again showed 883 GiB
free at whole-GiB resolution. The disposable build used temporary
signing storage. The local drill SSH key, release copies and transfer
archives were removed.

The rental began at 14:02:23 UTC. Cleanup was requested at 14:44:22.
At 14:45:11 four consecutive provider checks confirmed absence. An
independent listing returned zero servers in the rental zone and zero
project SSH keys. No further rental was started for this result.

**Qualification failed.** Enrollment and local teardown succeeded.
The workload path remains untested on this revision. Keep L01 held.
No release gate or hardware qualification follows from this rehearsal.
