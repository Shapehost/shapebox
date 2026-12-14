# Fresh Ubuntu installation rehearsal on 14 December 2026

## Scope

One hourly Paris EM-B212X-SSD hosted an isolated Ubuntu 24.04 amd64
VM. This was a rehearsal of the [R8 procedure](../runbooks/r8-fresh-install-drill.md)
using public PR source `1ec2d6154919968fc95c7badabb6b2d3c0bf0ce0`.
It includes the fixes from #1034, #1037, #1038, #1040 and #1044. It predates the merge
and used a disposable key. Keep release qualification separate.

The physical host reported kernel 6.8.0-146-generic, Xeon E5-2640 v3,
microcode 0x49, 32 logical CPUs, 261,912,332 KiB available memory
and 883 GiB available on the root filesystem. KVM API 12, VM creation,
nested VMX and cgroup v2 passed. Two SATA SSDs backed the provider's
RAID1. Both members were active and the initial sync was in progress.
No storage performance measurement, independent host pair or NVMe
qualification follows from this trial.

## Fresh guest

The signed Ubuntu Noble cloud image checksum matched
`04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94`.
QEMU used KVM, host CPU passthrough, eight vCPUs, 16 GiB RAM,
a 48 GiB OS disk and a separate 256 GiB data disk. SSH forwarding
was confined to loopback. The guest had no shared directories.

Cloud-init reported an invalid empty SSH key-type list on the first
boot. That guest was shut down and removed. The corrected configuration
booted from the same verified image with no cloud-init errors.
Nested KVM API 12 and VM creation passed. The first disk signature
check used the offset option instead of the output option and stopped
before formatting. The retry used the explicit read-only output option
after confirming the same boot. The default DNS relay did not resolve
the Ubuntu archive. The guest used the provider's DNS servers and
verified time synchronization with systemd-timesyncd.

## Release and node preparation

After the guest upgrade and reboot, kernel 6.8.0-155-generic reported
15,793,820 KiB available memory. XFS on the second virtual disk had
251 GiB available. Project accounting and enforcement were on. A forced
reflink clone retained independent lengths after append. PostgreSQL
16.16, Python 3.12.3, bpftrace 0.20.2 and xfsprogs 6.6.0 were installed.

The Linux verifier and extraction check accepted all 17 release entries
for `v0.0.0-drill.1`. The baseline sweep passed. A comparison in the
private wrapper initially reported a false boot mismatch before starting
the control plane. The virtual boot ID file reports length zero. Comparing
its streamed contents to the baseline receipt succeeded. Subsequent
checks use that comparison. The control plane started on loopback and
the scheduled backup checks passed with a disposable local hook.

The guest build passed read-only checks on both filesystems and the
agent matched the release binary byte for byte. These are the new
test inputs only.

| Input | SHA-256 |
| --- | --- |
| `linux-root.ext4` | `ef6e34c5b217258cc9edefb51ab79f6a52f23aec5cfd20d474f7faf0921c5fdb` |
| `linux-data.ext4` | `93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17` |
| `firecracker` | `9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61` |
| `jailer` | `86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33` |
| `vmlinux` | `e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2` |

## Helper readiness timeout

The node preflight and plan passed. The apply command returned
`bounded service prerequisite command failed`. Systemd reported the
network unit active and static, the helper activating and the node
inactive. The helper subsequently became active. Its start and active
monotonic timestamps were 351,478,296 and 375,134,617 microseconds.
The difference was 23.656321 seconds. Neither unit restarted. The
node process never started. No OOM event or kill was recorded.

The earlier [command runner](https://github.com/Shapehost/shapebox/blob/1ec2d6154919968fc95c7badabb6b2d3c0bf0ce0/internal/serviceinstall/account.go#L51)
limited every command to 20 seconds. At 10:32:38 UTC systemd began
starting the helper. The error file was written at 10:32:58.686 UTC.
Systemd marked the helper active at 10:33:02 UTC, within its 90-second
start timeout. The command deadline explains the failed wait. The
reason for the helper's startup duration was not isolated.

Only the intent file existed in the install journal. No node was
registered. Both observers stopped and the seven failed-install sweep
outputs were empty. The unused enrollment ticket was withdrawn.
The teardown plan reported `intent_only`, `never_enrolled`,
`ticket_cancellation_record`, applicable and zero unattributed objects.
Check, apply and receipt verification passed. The tool archived 11
objects. All four services were inactive and the seven final sweep
outputs were empty. The guest was shut down and removed. No machine
ran on this installation.

[The correction](https://github.com/Shapehost/shapebox/commit/d367034a48cd00744fd65b59346e48f5fdf47d0d)
allows the helper start command up to 125 seconds within the existing
three-minute apply deadline. An earlier caller deadline still wins.
Other commands keep the 20-second limit. A simulated 24-second wait
failed with the previous limit. The corrected tests covered expiry,
cancellation, an earlier parent deadline and neighboring commands.
The service installer race suite passed.


## Release files

Both signed manifests list the same paths. The two builds used different
source commits and disposable signing material.

- `LICENSE`
- `NOTICE`
- `THIRD_PARTY_NOTICES`
- `bin/control-plane`
- `bin/control-plane-recovery`
- `bin/guest-agent`
- `bin/node-agent`
- `bin/shapebox`
- `sbom/control-plane-recovery.spdx.json`
- `sbom/control-plane.spdx.json`
- `sbom/guest-agent.spdx.json`
- `sbom/node-agent.spdx.json`
- `sbom/shapebox.spdx.json`
- `share/systemd/shapebox-control-plane-backup.service`
- `share/systemd/shapebox-control-plane-backup.timer`
- `share/systemd/shapebox-control-plane.service`
- `share/sysusers.d/shapebox-control-plane.conf`

## Public source review for two R8 lab builds

**Pass for source availability at the time checked.** Both disposable-key
Linux amd64 format 4 builds use `v0.0.0-drill.1`. Distinguish the builds
by authenticated manifest digest. This review grants no production
signing, distribution or release approval. Recheck public availability
throughout distribution, especially if a branch moves or disappears.

On 14 December 2026 from 10:39:57 to 10:40:00 UTC, the five anonymous
downloads per revision specified in `docs/signed-release-archives.md` all
returned HTTP 200 and matched the Git blobs in clean detached checkouts.
An anonymous Git ref check at 10:40:41 UTC and local ancestry checks
confirmed these public references.

| Exact commit | Public branch under Shapehost/shapebox | Manifest SHA-256 |
| --- | --- | --- |
| [1ec2d6154919968fc95c7badabb6b2d3c0bf0ce0](https://github.com/Shapehost/shapebox/commit/1ec2d6154919968fc95c7badabb6b2d3c0bf0ce0) | `refs/heads/codex/shapebox-qualification-1214` at `9fa4747eeb70a49bd31b9258247c72df5f1cbefb`, ancestor verified | `2444ca242f0856bb77a2bd13cca0fad1c33dc139ae5e7a4465bef798095aeaf6` |
| [d367034a48cd00744fd65b59346e48f5fdf47d0d](https://github.com/Shapehost/shapebox/commit/d367034a48cd00744fd65b59346e48f5fdf47d0d) | `refs/heads/codex/shapebox-helper-readiness-1214`, exact tip and also contains the first commit | `581a6b6acc45ada6478860c7c1a41abd99ecd9036fdd5674fa2eebc1f34451e4` |

For `release/` and `retry/release/`, the ten pinned transfer files,
OpenSSL bootstrap signature and companion checks, and retained verify
and extract receipts matched. All 17 archive members matched their
signed modes, sizes and digests, and the extracted bytes. The public
LICENSE and NOTICE matched both manifests. All 32 upstream notice
entries per build contained the corresponding verbatim licence texts
from the repository, Go toolchain or module cache. THIRD_PARTY_NOTICES
identifies the exact source commit and points to NOTICE for the modified
noVNC source, upstream release and MPL terms.

The only listed local patch, `internal/httpapi/vendor/novnc/core/rfb.js`,
matched provenance and both control-plane SPDX entries. The five public
SHA-256 values were identical across builds.

| File | SHA-256 |
| --- | --- |
| LICENSE | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |
| NOTICE | `16fce3bd67a254822b51f7308324b13cae9a3998ce58b4cd495b8292fae88308` |
| noVNC LICENSE.txt | `3ccd2242d7f5b6c5ae831a486f63cce1f18d8cd11c511f6a7a7251673763b2d1` |
| noVNC provenance.json | `7bfc1f3e4c977f4b1cdfb37095d0f2d6e2f5261d2b13d8014d5c74d3c44580e3` |
| noVNC core/rfb.js | `350b0ab402e1158bd8204b20335be13cc617b0aaf3f87c154adb15bc86ba1d0e` |

## Fresh retry with the helper fix

The second build used commit `d367034a48cd00744fd65b59346e48f5fdf47d0d`
from #1069. Two attempts stopped during guest preparation, before any
Shapebox installation. The Ubuntu upgrade restarted networking and the
guest lost name resolution before PostgreSQL could be installed. The
private wrapper had written the DNS configuration under a restrictive
umask. The next guest used a mode 0755 directory and a mode 0644
configuration containing only public DNS settings.

The next clean guest completed the upgrade and installed PostgreSQL
16.16. After reboot, kernel 6.8.0-155-generic reported 15,773,044 KiB
available memory. Nested KVM API 12 and VM creation passed. The XFS
data mount had 251 GiB free with project accounting and enforcement
enabled. An independent writable clone passed. Archive DNS resolution,
PostgreSQL and clock synchronization passed before release staging.

Verification and extraction passed for all 17 entries. The baseline
sweep, control plane and scheduled backup checks passed. The root
image SHA-256 was
`8209edc2bdeb140ecd7620074fb80ae3ba82dfceda6905be8220ab13e378a661`.
The data image, Firecracker, jailer and kernel matched the first build.
Node preflight and plan passed. The helper started at 281,616,332
microseconds and became active at 302,174,630 microseconds on the
monotonic clock. **The 20.558298-second wait exceeded the former
20-second command deadline.** The updated installer waited through
readiness and started the node.

## Qualification failure

**Step 5 failed after enrollment.** The helper and node were active and
enabled with zero restarts. The network unit was active and static.
The reserved node appeared in the expected pool. Policy registration
returned the expected artifact set. The node remained `Validating`
with both `linux_smoke_current` and `artifact_policy_approved` false.

The smoke receipt covers 11:05:35 to 11:06:21 UTC. Guest readiness,
the block probe and cleanup were verified. The receipt recorded
`smoke_failed` at `ipv6-deny`, with `ipv6_denied=false`. The last
successful check recorded zero IPv6 drops. The failed check did not
update those counters. Denial was unverified, and both the count during
the failed check and the cause remain unknown. The node journal
required explicit recovery. The operator stopped the readiness polling
loop after confirming the retained failure, without retrying enrollment
or changing the qualification result.

This receipt predates the optional `ipv6_observation` diagnostic.
Fixture tests for the later diagnostic cannot classify this failure
or substitute for another installed run.

The baseline sweep had zero matches in all seven files and zero
unfiltered journal matches. Its mount list was `/dev`, `/run`, `/`,
`/dev/shm`, `/run/lock`, `/sys/fs/cgroup`, `/boot`, `/boot/efi`,
`/var/lib/shapebox` and `/run/user/0`. Steps 6 through 9 and the
normal enrolled workload teardown could not proceed. No workload
machine was created. This run gives no release or register credit.

## Cleanup after enrollment

The operator verified a single enrolled node, an empty machine list
and zero workspace owners. Both observers stopped. Neither observer
log contained an unexpected old name. The execution trace contained
15 lines naming `shapebox_probe`. The control plane returned
`node_capacity_unset` for the cordon request, as expected before
step 6. The operator stopped the node and helper, then reviewed the
unsigned plan. It described a complete enrolled installation, retained
the qualification lane and reported zero unattributed objects.

The lab decision bound the plan to the installation. The check and
apply passed, archiving 11 objects. Receipt verification checked 19
items with no problems. All four archive anchors matched the plan.
The workspace inventory stayed unchanged. The control plane confirmed
revocation of the enrolled node. The operator stopped the control
plane and backup timer. No replacement ticket or reinstall was tried.

The final sweep covered the baseline mounts plus `/run/netns`.
All seven output files were empty. One unfiltered journal match
was removed by the runbook's frozen identifier filter. The exact
string was not retained. The archive name check was empty. These
are summarized results. Complete per-command transcripts and the
first guest's full mount lists are unavailable, so this report cannot
serve as a complete step 13 record.

After shutdown the parent had 877 GiB free. Removing the two
uninstalled guest directories returned it to 883 GiB, the original
reading. No R8 VM process or forwarded listener remained. Neither
guest used a libvirt pool or persistent virtual network. [Step 12](s10-amd64-compose-2026-12-14.md#runtime-results)
passed on a separate guest using the control-plane image built from
`fec02d807`. This does not change the step 5 result.
