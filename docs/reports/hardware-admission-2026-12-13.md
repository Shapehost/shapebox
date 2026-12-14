# Hardware admission and two-host measurement sheet, 13 December 2026

**Independent hosts remain unqualified.** The December evidence covers a nested
installation and a separate bare-metal Linux smoke test. Neither supplies a
pair of dedicated hosts with local NVMe storage. This review at `1aea2569b`
adds no supported combination, capacity limit or gate credit.

## What ran on bare metal

One Scaleway server ran Ubuntu 24.04 x86_64, kernel `6.8.0-146-generic`,
BIOS 2.11.0 and two Xeon E5-2640 v3 CPUs (16 cores, 32 threads, microcode
`0x49`). OS image, kernel package, firmware and microcode package hashes
are missing. The observed CPU differed from the example in the offer. VT-x, KVM API 12,
VM creation and cgroup v2 were available.

- Both SSDs used **SATA**. The second held XFS with reflinks and project
  quotas. A forced clone matched the source and changing its length left the
  original length intact. Under an 8 MiB project hard limit, 6 MiB succeeded
  and 32 MiB returned `ENOSPC` where the first check expected `EDQUOT`.
  The same 32 MiB allocation succeeded after removing the limit.
- The first launch failed opening KVM with the jail root on a `nodev` mount.
  Moving the jail root to the OS drive and bind-mounting only the guest disk
  files kept `nodev` on XFS. The next three launches took **1.214, 1.211 and
  1.209 seconds** from jailer start to agent readiness over vsock. Cache
  residency was unmeasured. These timings exclude image preparation.
- Each guest had 2 vCPU, 512 MiB RAM, a BusyBox root and a second 128 MiB ext4
  disk. Guest exec and offline host readback agreed on each unique disk marker.
  Checks covered UID, network namespace, CPU, memory and PID limits and seccomp
  filter mode on five threads. Final inspection found no remaining VMMs, test
  namespaces or jail bind mounts. Server and temporary SSH key removal were
  confirmed.

All 14 evidence files matched the smoke test manifest. Its SHA-256 is
`bfb5c8cf23916c9ba66e6d92a4b41b80fb5be7b448c5209b0ffe0ea2f661d85a`.
The test drove the jailer directly. It exercised no installed control plane,
Android workload, checkpoint cycle, cross-host recovery or sustained load.

## Artifact provenance

Digests below are SHA-256 unless stated otherwise. The review compared recorded
hashes with source pins and receipts. Original server binaries were unavailable
for fresh hashing.

| Input | Evidence and remaining gap |
| --- | --- |
| Host OS and kernel | The [November matrix](m0-baseline-and-compatibility-2026-11-17.md) records nested Ubuntu 24.04 kernels `6.8.0-147-generic` and `6.8.0-149-generic`. The [December inventory](lab-feasibility-2026-12-13.md) records `6.8.0-151-generic` with an update pending. Review any kernel expansion and [check the historical boot workaround](../runbooks/lw18-preinstall-inventory.md#review-the-historical-boot-workaround) separately. |
| Host images | The [R8 drill](r8-fresh-install-drill-2026-12-13.md) ran Ubuntu 24.04.5 on `6.8.0-155-generic` from cloud image `04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94`. The first nested image, kernel package hashes and complete microcode observations remain missing. |
| Firecracker and jailer | The smoke test matched the [archive pin](../supported-versions.md) for v1.16.0 x86_64 and [executable pins](../../scripts/lab/boot_smoke.py) for Firecracker `9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61` and jailer `86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33`. |
| Linux guest kernel | Both December runs used [6.1.155](../../scripts/lab/artifacts.json), `e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2`. Firecracker CI's v1.16 prefix was empty at acquisition. The digest came from the v1.15 download itself. **Independent authentication remains missing.** |
| Smoke guest | BusyBox `1:1.36.1-6ubuntu3.1` matched the [binary pin](../../scripts/lab/boot_smoke.py). The linux/amd64 agent built from `b2451d8c3` with Go 1.27.3 and CGO disabled was `dc6d1cce76d6d595151fd8a5e1ef957cd278e5a86398c88fc334739698be71d4`. Smoke disk image hashes and the exact build toolchain archive hash are missing. |
| Installed Linux guest | The [R8 retest manifest](evidence/r8-fresh-install-drill-2026-12-13/manifest-retest.json) pins a different agent. The initial fork lacked an initramfs. [Local fork readback](r8-fresh-install-drill-2026-12-13.md) passed after rebuilding root `6203492c3fe2120ffa35ff31310ccd6d14a375e68ef2d3f0b7ae7b6a68379e59` and adding initramfs `4ee43d9bdea597275d5a77382c6e26ac7d694d37cb6836be5037820d6a631a06`. Bind both disks and the bootstrap anew for the candidate. |
| Desktop | The [desktop build](desktop-candidate-provenance-2026-11-17.md) and [November matrix](m0-baseline-and-compatibility-2026-11-17.md) identify historical disk hashes. Rebuild with the signed release agent and record the full package list. |
| Android | The [Android inputs](evidence/m0-android/candidate-inputs.json) pin the 6.1.167 kernel, configuration, root, data and ReDroid 14 manifest. New managed image and cycle evidence remain outstanding. |
| Database | The November nested fixture ran PostgreSQL 16.15. The [installed R8 control plane](r8-fresh-install-drill-2026-12-13.md) ran PostgreSQL 16.16. Both package hashes are missing. The [ARM64 Compose receipt](evidence/current-compose-2026-12-13/acceptance.json) identifies only the separate 16.16 container image. |
| Object storage | The November matrix identifies one SeaweedFS 4.53 binary. The [14 December review](ins-15-compatibility-2026-12-14.md) confirms the same executable on lab02. The independent store pin remains missing. |
| Clients | [Go modules](../../go.mod) and [checksums](../../go.sum) bind the S3 and PostgreSQL clients. The [terminal lockfile](../../tools/terminal-assets/package-lock.json) pins xterm 6.0.0 and addon-fit 0.11.0 by SHA-512. [noVNC 1.7.0](../../internal/httpapi/vendor/novnc/provenance.json) has archive and file hashes. |
| Browser | [Chromium 151.0.7922.34](current-browser-2026-12-13.md) ran dashboard fixtures only. The [14 December local administrator test](ins-15-compatibility-2026-12-14.md#browser-executable-verification) pinned its own Chrome Headless Shell executable. The original Chrome version and installed Chromium and Firefox session pins remain open. |

For [INS-10](../security/findings-register.md#ins-10), require a verified
publisher signature or an attested build from authenticated source with
pinned configuration and tools. Requalify that exact guest kernel with the
VMM, image and restore bootstrap before promotion.

The [adapter decision](../architecture/firecracker-adapter.md) still applies.
The [typed Go client](../../internal/vmm/firecracker/client.go) now includes
network configuration alongside drives, vsock, lifecycle, full snapshots and
paused file-backed loads. Differential snapshots, userfaultfd and process
management remain outside the client. No pinned Go SDK comparison establishes
missing SDK operations.

## Two-host worksheet

Apply [LW18](../runbooks/lw18-two-host-lab.md) before installation and repeat
inventory after any reboot or maintenance. Retain hashed raw observations
securely. Publish sanitized findings, differences and evidence digests.
The [boot tool](../../scripts/lab/boot_timing.py) needs a reviewed host pin.
The [capacity generator](../../scripts/lab/capacity_proposal.py) labels all
output as nested. Keep that output confined to LW7 until the tool can identify
dedicated runs from their receipts.

| Required measurement | Host A | Host B | Refusal or limit |
| --- | --- | --- | --- |
| Dedicated physical host, independent power target, reviewed identity pin, reset access, key-only SSH | pending | pending | Shared parent, missing authorization or inconsistent identity blocks the pair. |
| Ubuntu Server 24.04 x86_64, image and package hashes, kernel release, build, command line, boot change | pending | pending | Different kernel packages or unexplained boot changes block comparison. |
| BIOS, CPU family, model, stepping, flags, microcode, KVM parameters, API and VM creation, cgroup hierarchy | pending | pending | Missing VMX/SVM, KVM API 12, VM creation or unified cgroup v2 blocks admission. |
| Separate local NVMe, model, bytes, OS disk exclusion, XFS reflink and project quota control | pending | pending | Reject SATA, remote storage, less than 500 GB, ambiguous device ownership or failed storage checks. |
| RAM, CPU quotas, allocatable and reserved resources, free bytes and inodes, physical backing | pending | pending | Unreadable capacity or insufficient headroom blocks the workload. Recompute [Android limits](../../scripts/lab/android_managed_contract.py) separately. |
| NIC, firmware, MTU, routes, isolation, control-plane TLS, independent versioned store over TLS | pending | pending | Reject unexpected exposure or dependencies lost with the source. |
| Signed release, installed files, guest agent, kernel, root, data, initramfs, runtime profile and install replay | pending | pending | Refuse changed pins, missing restore inputs, failed replay or stale qualification. |
| Product compatibility tuple, KVM platform, class digest, canary and fencing proof | pending | pending | Missing or unequal class or ambiguous fencing blocks RAM recovery. Follow the [durable suspend design](../design/m5-06-durable-suspend-fenced-recovery.md). Never synthesize a digest from inventory. |

### Expected results for synthetic examples

| Input | Expected result |
| --- | --- |
| Two nested nodes on one parent | Nested rehearsal only. Parent cache and failure domain are shared. |
| One physical SATA host | Single-host smoke only, even when quota and boot checks pass. |
| One dedicated host meeting the complete profile | Representative measurements for that host and shape only. |
| Two admitted physical hosts with independent power and unequal microcode | Independent placement and disk restore test candidates. Record the mismatch and refuse same-class RAM recovery. |
| Two independent hosts matching every verified class field | Candidate homogeneous pool. Require separate canary, authority and fencing evidence before RAM recovery. |

## Proposed D-06 measurements

Record one row per host, image, shape, cache condition and load step. Include
the release digest, interval, sample count, invalid samples, failures, units,
raw receipt digest, observed value, proposed limit and owner response. Keep
nested LW7 and dedicated LW18 results separate. No values are approved.

| Measurement | Collection and proposed use |
| --- | --- |
| Boot and interaction | Use the [baseline tools](../runbooks/m0-baseline-measurement-tools.md) on an idle host. Start with 20 cold/cached pairs per image. Verify residency, time preparation separately and report launch to serial ready in seconds, p50/p95/max. Measure 200 terminal echoes and desktop pointer updates each after three warmups, p50/p90/p99/max in ms. Separate first update from complete pixels. Browser paint is unmeasured. |
| LW7 capacity and latency | Follow the [load ladder](../runbooks/lab-load-test.md) and [proposal generator](../../scripts/lab/capacity_proposal.py). Use the last passing step before failure or capacity refusal. Propose 75% of peak running machines rounded down and the observed tenant count. Propose twice the worst tenant p99 for create, suspend and resume separately, and twice server p99 by route. Recheck at proposed load. No passing step means no estimate. |
| Pressure and cleanup | Record CPU seconds, throttling, peak RAM and RSS, GC pauses, logical and allocated disk growth, inode use, clone time, reservations, staging space and time to reclaim. Propose RSS alerts at 1.5 times peak. The generator retains a final GC sample. Capture the full series for worst pause. Stop on load-test OOM, recovery hold, boot change, incomplete drain or a breached reserve, including less than 10 GiB free on any node volume. Keep the [OOM drill](../runbooks/lw7-oom-drill.md) separate. |
| LW18 comparison | Repeat per host. Record RTT p50/p95 and loss over 100 probes, TLS and authenticated store latency. Measure placement refusals under contention, time to detect source loss and time to a usable restored guest. Verify immutable manifest and both disks with the source unavailable, fresh guest identity, isolation, reservations and cleanup. Record newest recoverable data age separately from elapsed recovery time. |

Keep all failed runs. Before M0-12 review, attach the two-host comparison,
100 Linux and 100 Android cycles with state assertions, failure analysis and
cleanup evidence to the [qualification report](../lab-qualification-report-template.md).
Record separate proceed or revise decisions for Linux, Android, storage and
checkpoints, then update the estimate. The 72-hour soak, installed disaster
recovery objectives and owner confirmation remain separate work.
