# Paris stop retry on 15 December 2026 UTC

## Candidate

This [R8 drill](../runbooks/r8-fresh-install-drill.md) uses the
[#1151 merge](https://github.com/Shapehost/shapebox/pull/1151)
`fd7cd103df76d34b44bced0526c3039ca52eb5b2`. It includes #1034,
#1037, #1038, #1040, #1044, #1080, #1092, #1136, #1138, #1139 and
#1150. The [previous run](r8-fresh-install-drill-2026-12-15.md)
left stop pending after VMM exit. The new build checks the two source
disks concurrently. The new hardware differs, so this comparison cannot
identify the cause of the earlier failure.

Two network-isolated Go 1.27.3 builds of `v0.0.0-drill.1` for Linux
AMD64 matched with a disposable signing key. An emulated AMD64 check
verified the companion and all 17 files. Independent Mac and Linux checks
matched the archive and manifest. At 07:52 UTC all ten public source
comparisons passed, including the patched browser source. Four browser
license texts matched. The [network inventory](network-manifest-fd7cd103d-2026-12-15.md)
separately verified both source exports. These checks do not qualify a
release or a second physical host.

| Artifact | SHA-256 |
| --- | --- |
| Archive | `58b1cde3a2727c7b2002a80ee05d6fabcd771dc3d91b826362a329d17e1f9301` |
| Manifest | `04c4413b4926c80f55e571d3f28cd87a8f6925e9ab58c8faaba923f04ee2fd07` |
| Normalized Linux tree | `2058b81253397736f5ba80bd0fcee17c50682ff03246521e7210179fad51f8ba` |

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

## Installation

The provider marked Ubuntu installed after about 16 minutes. Seven
read-only IPv4 SSH attempts timed out before the first connection.
The Ubuntu 24.04 parent had a Xeon E5-2620 v2, 24 logical CPUs and two
SATA SSDs. Both RAID1 members were present and resynchronizing. This
run cannot establish performance under steady storage conditions.
Nested VMX, KVM API 12 and guest creation passed. The Ubuntu publisher
signature verified and the Noble AMD64 image matched SHA-256
`ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2`.
The only guest had eight vCPUs, 32 GiB RAM, a 48 GiB OS disk and
a separate 320 GiB data disk. Cloud-init reported no errors.

- **Step 1 passed.** Reboot changed the guest boot ID. Kernel
  `6.8.0-155-generic` had XFS project quota enforcement and independent
  writable clones. The data volume had 314 GiB free. Native AMD64
  verification and extraction matched the complete manifest and the
  normalized Linux reference using GNU tar 1.35.
- **Steps 2 and 3 passed.** The baseline sweep was clean. The
  control plane became active. Same-origin bootstrap returned HTTP
  200, and CLI login confirmed the administrator owned the project.
- **Step 4 passed.** The encrypted scheduled backup ran from 08:22:50
  through 08:23:10 UTC at whole-second precision. Both status timestamps
  fell within the service interval. The verification record, metrics
  and local hook agreed. The service exited successfully and the timer
  returned to waiting. Offsite delivery was outside this test.
- **Step 5 preparation passed.** Both ext4 files passed read-only checks.
  The builder read back the matching guest agent and BusyBox. The 2 GiB
  root and 1 GiB data image hashes matched the installation plan.
  Preflight, boot identity, policy input and both observers were checked
  before service apply.
- **Step 5 apply passed.** The node reached Ready with current Linux
  smoke and approved policy. The first 11 samples included two
  consecutive heartbeat advances. The maximum heartbeat age was
  113.673 seconds and the longest interval was 117.925681 seconds.
  That interval left 2.074319 seconds before the 120-second limit.
  This measures heartbeat spacing, independently of qualification
  expiry. The candidate predates the #1152 renewal scheduling change.

## Step 6 failed during creation

The twelfth sample still showed Ready before registration. Capacity,
quota and template registration succeeded. The control plane admitted
the only create at 08:34:17.489 UTC. The runtime recorded the start
intent at 08:35:55.721. The node recorded a canceled start call after
89.832 seconds at 08:36:08. At 08:36:28 the helper logged a context
deadline and recorded a stopped terminal. The watch ended at failed
revision one. A direct operation read matched the watch. Inventory
showed desired running and observed stopped. The terminal reported
cleanup verified and guest ready false.

The helper recorded one failed ordinary launch. Cgroup and workspace
preparation completed. The artifact stage failed before networking or
spawn. Its duration counter excludes failures, so a zero duration does
not measure that stage. There was no started record. The process
snapshot showed no OOM or OOM kill, no persistent cgroup, no namespace
and no pool veth. Neither helper nor node had restarted. The earlier
qualification helper call succeeded in 95.399 seconds. Five generation
observations succeeded in a combined 101.864 seconds. These aggregate
measurements cannot assign a cost to one artifact or identify which
read reached a deadline. No workload renewal was measured.

## Step 7 cleanup only

The operator compared the direct operation and original failed watch
with the machine inventory and the on-disk terminal. Both observers
were stopped after checking their identities. The [stop admission
rule](../../internal/machines/stop.go) permits a reserved machine with
desired running and observed stopped. Its explicit stop watch succeeded
before the delete request. The delete watch succeeded and the inventory
showed deleted. The helper calls took 3 ms for stop and 274 ms for
delete. Stop used the existing stopped record from the failed launch.
No guest shutdown was exercised.

The helper terminal and deletion receipt matched both node completion
records and final watches. The deletion intent and receipt were
byte-identical. The disk entry was absent, including a check for
dangling links. No runtime cgroup, persistent namespace or pool veth
remained. No second create, running sweep, running stop, reboot or
step 9 diagnostics were attempted. The successful running-machine
path and [LNX-24](../security/findings-register.md#lnx-24) remain open.

## Teardown and evidence limits

Steps 8 and 9 required a successful launch. Neither ran. In step 10,
the operator verified the sole deleted owner on the original boot and
cordoned the Ready node. Both units stopped with successful results,
exit status zero, zero restarts and clean journals. The unbound plan
showed one owner, one completed delete, no loss and no unattributed
entries. The operator recorded the lab-only `cp_unverified` decision.
Check, apply and verification covered 19 checks and 11 archived objects
at four verified anchors. There were no problems and the workspace was
unchanged. An independent read confirmed Revoked. No reinstall ran.

In step 11 the operator stopped and disabled the control plane and
backup timer and confirmed the backup service was inactive. Step 12
had no separate native AMD64 Docker host for this candidate. Compose
counts are unavailable.

| Sweep | Ordered mount labels | Empty result files | Unfiltered journal matches |
| --- | --- | ---: | ---: |
| Baseline | devices run root shared_memory locks cgroup boot efi data root_runtime | 7 | 0 |
| Torn down | devices run root shared_memory locks cgroup boot efi data namespaces root_runtime | 7 | 1 |

The only match was `agents-cloud-control-plane-backup-status-v1`,
covered by frozen rule 2. Neither available sweep showed unexplained
residue. The standard reviewer rejected the incomplete layout because
running and rebooted sweeps were missing. The two available sweeps
were checked separately with their original mount lists.

The twelve private transcripts contain 70 captured commands with
counts by step of `23,2,2,5,5,11,7,0,0,11,4,0`. Step 1 commands 8
through 14 returned SSH status 255. Step 6 command 2 returned 1 for
the failed create. The remaining commands returned zero. Transcript
structure and comparisons with the original outputs passed. The private
record retains outputs and phase log digests. Nested commands inside
scripts were not all captured individually.

Step 13 confirmed shutdown and absence of QEMU and the loopback
forward before and after removing the guest directory and keys. No
dangling link remained. Parent root free space rounded to 883 GiB both
before creation and after deletion. The rental watchdog started at
07:53:23 UTC. Cleanup was requested at 08:46:54. Four successive
absence checks passed and the watchdog exited successfully. Independent
inventory at 08:47:52 confirmed no servers across six zones and no
temporary key. The matching local key pair and trial build were removed.

## Follow-up verification

The installed build predates the change to [persistent manager validation](../../internal/hostruntime/profile.go).
Manager construction and Start now each check both source disks in
parallel. Destination cloning and publication remain sequential. The
[Linux tests](../../internal/hostruntime/persistent_profile_disks_linux_test.go)
exercise failed checks on either disk and verify that a rejected start
leaves no journal, lock or session. On `8b79d6bdf`, 64 Linux source checks
passed and one privileged check skipped. Sixteen selected top-level
tests covering disk validation and shutdown recovery passed in each of
25 shuffled runs. Independent review and these checks establish no
installed speedup. Repeat step 6 with fresh timing evidence before
drawing a conclusion about the cause.
