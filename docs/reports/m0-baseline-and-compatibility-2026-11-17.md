# M0-11 baseline and compatibility matrix (consolidated) — 17 November 2026

**Status: documentation consolidation only. No new measurement, no host action, no gate change.**
This report gathers the baselines and version pins that existing reports and
receipts already record, for tracker task M0-11 and decision D-02. Every value
below is copied from the cited report or receipt. Nothing is extrapolated. Where
no source records a value, the cell says **not measured** or **not recorded**.
M0-11 remains IN_PROGRESS and the M0 exit gate remains open. This document makes
**no capacity, density, latency or SLO promise**, and it does not support one.

Method: read the M0 reports, the later M1–M5/network/Android reports that hold
measurements, the [report template](../lab-qualification-report-template.md), the
[adapter decision](../architecture/firecracker-adapter.md) and the tracker M0 and
D-02 rows. For the 100-cycle run, the published percentiles were recomputed
from the [receipt](evidence/m0-checkpoint/cycles-3757170da2f6.json) with nearest
rank and matched the report exactly. Other single-run values were checked against
their JSON receipts where one is linked.

## Hosts and measurement classes

| Label | What it is | Independence | Evidence |
|---|---|---|---|
| **P** | Nominated LAN parent, a physical shared development machine running about 55 services and 8 containers for other projects | The only physical host. Not dedicated | [host assessment](m0-host-assessment-2026-11-06.md) |
| **L1** | `agents-cloud-m0-01`, nested Ubuntu VM on P, UUID `7d884427-4524-4109-a73b-fc847229a72d` | Nested; shares P's hardware | [lab provisioned](m0-lab-provisioned-2026-11-06.md) |
| **L2** | `agents-cloud-m0-02`, nested Ubuntu VM on P, UUID `cb9d447f-5fc1-4e42-9358-4db0d7925d83` | Nested; same physical parent as L1. Explicitly **not** an independent host | [fresh lab02](fresh-m0-lab-02-2026-11-16.md) |
| Mac/Colima | Editor machine; aarch64 Docker VM | Not a runtime qualification host | [DR drill](m7-disaster-recovery-local-drill-2026-11-17.md), [codec memory](evidence/compressed-codec-memory-local.json) |

**There are no dedicated-host measurements.** Every Firecracker runtime value
below comes from L1 or L2, which are nested VMs on the same physical parent P.
Nested virtualization, a shared parent and warm host page caches all affect
these timings. None of them stands in for the dedicated two-host baseline that
M0-11 and the M0 exit gate require.

## Compatibility matrix

### Hosts

| Property | P (physical parent) | L1 (nested) | L2 (nested) |
|---|---|---|---|
| OS release | Ubuntu 26.04.1 LTS [host] | Ubuntu 24.04.5 [prov] | Ubuntu 24.04 cloud image, SHA-256 `04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94` [L2] |
| Kernel | `7.0.0-42-generic` [host] | `6.8.0-147-generic` on 2026-11-06 [prov]; `6.8.0-149` after a scoped reboot by 2026-11-13 [exec]; boot parameter `no-kvmapf` from 2026-11-15 as an unproven candidate workaround [io] | `6.8.0-147-generic` on 2026-11-16 [L2]; `6.8.0-149-generic` after reboot on 2026-11-17 [L2r] |
| Architecture | x86_64 [host] | x86_64 [prov] | x86_64 (amd64 binaries delivered) [L2] |
| CPU model | AMD Ryzen 9 7950X, 16 cores / 32 threads, AMD-V [host] | 4 host-passthrough vCPUs; per-vCPU quota 100000/100000; no pinning [prov] | 4 host-passthrough vCPUs; quota 100000/100000 per vCPU [L2] |
| CPU feature list | **not recorded** (only AMD-V noted) | **not recorded** in a report; host-generation receipts hash CPU identity/features [hgen] | **not recorded** |
| Microcode | `0xa60120a` [host] | **not recorded** as a raw value; retained only as fingerprint hashes in generation receipts [hgen]. M5 microcode changes were synthetic `/proc/cpuinfo` views, not hardware changes [pre] | **not recorded** |
| KVM | `/dev/kvm` API 12; `kvm_amd` nested=1; no VM created [host] | API 12; `KVM_CREATE_VM` passed [prov]; jailed microVM boots passed [boot] | API 12; `KVM_CREATE_VM` passed on both boots [L2]; microVMs later ran in the network two-cycle run [4b53] |
| cgroup | v2 (`cgroup2fs`) [host] | v2 [prov] | v2 [L2] |
| RAM | about 60 GiB total, 54 GiB available at inspection; shared [host] | 16 GiB [prov]; helper-observed host total 16,770,072,576 bytes [env] | 16 GiB [L2] |
| Data filesystem / reflink | Root ext4 on fully allocated LVM; no XFS [host] | XFS, `reflink=1`, on a raw virtual disk: 64 GiB [prov], grown to 96 → 128 → 144 → 160 GiB [mc] [io] [160g]; UUID `193de8bd-a598-481d-82a9-f554f3e7b368` [160g] | XFS, reflink, `prjquota`, 96 GiB raw disk; UUID `4e860713-1de6-4713-9bfe-899f52984020` [L2] |
| Network | Wi-Fi uplink; UFW/Docker/libvirt nft (287 rules); IPv6 forwarding off [host] | libvirt default NAT, unchanged; VM-only IPv4 forwarding baseline [net] | libvirt default NAT, unchanged [L2] |
| Firecracker / jailer | Pre-existing `/usr/local/bin/firecracker` 1.16.0, SHA-256 `9b15fcdc…fa61`, provenance unverified and **not adopted** [host]. The same digest was later recorded for the extracted official binary [fc] [rcpt]; P's own copy remains unused | Official v1.16.0 release archive SHA-256 `bd04e26952d4e158085778c6230a0b383d2619c319182e27eaa9d61a212e92d6`; both binaries report 1.16.0 [prov]. Runtime receipts record `firecracker` `9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61` and `jailer` `86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33` [rcpt] | Same archive pin; both version commands passed [L2]. Extracted binaries: same `firecracker` and `jailer` digests as L1 [fc] |
| Snapshot format | n/a | Full snapshots only. The pinned snapshot lacked Firecracker `clock_realtime` state, so guest clock sync is required [mck] | Same stack [4b53] |
| Go toolchain | Absent from PATH [host] | `go1.22.2` from cloud-init for early M0 work [prov] [gp]; then Go 1.27.3 in a private prefix, Linux/amd64 archive SHA-256 `65efbc80fdc1fa2cd2631cad5b481777a68e8725f34e89f50fc6ac714e379b40` [m1ops] | No compiler recorded on L2; delivered binaries built locally with `go1.27.3` [deliv] |
| PostgreSQL | none for this project | 16.15 [dev] | 16.15 fixture, non-superuser role [L2] |
| Object store | LocalStack and MinIO images belong to other projects and are not used [host] | SeaweedFS 4.53, binary SHA-256 `fa936e61bfb11f33c1f823045c4007e7da4b8b38bb6adc3b970f132d832e805b`, loopback, same VM, 2 GiB backing [seaweed] | Loopback fixture `ac-snapshot-lab`; authenticated bucket HEAD 200. No object round trip. Version **not recorded** in the L2 report [L2] |
| Container runtime (host) | Docker server 29.1.3, belongs to other projects [host] | not used for runtime | not used for runtime |

Matrix sources: [host] [host assessment](m0-host-assessment-2026-11-06.md);
[prov] [L1 provisioned](m0-lab-provisioned-2026-11-06.md);
[L2] [fresh lab02](fresh-m0-lab-02-2026-11-16.md);
[L2r] [lab02 reboot](lab02-reboot-149-2026-11-17.md);
[exec] [authenticated guest exec](m3-authenticated-guest-exec-2026-11-13.md);
[io] [checkpoint I/O reliability](m5-checkpoint-io-reliability-2026-11-15.md);
[mc] [managed checkpoint](m5-managed-checkpoint-2026-11-14.md);
[160g] [160 GiB expansion](../lab-capacity-160g.md);
[hgen] [host generation](m1-host-generation-2026-11-07.md);
[pre] [prelaunch refusal](m5-prelaunch-refusal-2026-11-15.md);
[boot] [first jailed boot](m0-first-jailed-boot-2026-11-06.md);
[4b53] [network two-cycle](network-two-cycle-4b53-2026-11-17.md);
[env] [resource envelope](m1-resource-envelope-2026-11-14.md);
[net] [restricted network](m0-restricted-network-2026-11-06.md);
[mck] [managed checkpoint](m5-managed-checkpoint-2026-11-14.md);
[gp] [guest protocol](m0-guest-protocol-2026-11-06.md);
[m1ops] [M1 operations](m1-operations-2026-11-06.md);
[dev] [development guide](../development.md);
[deliv] [delivery receipt](evidence/fresh-m0-lab-02/delivery-e6c21ba.json);
[seaweed] [publication engine](m4-snapshot-publication-engine-2026-11-13.md);
[fc] [lab02 Firecracker binaries](evidence/fresh-m0-lab-02/firecracker.json);
[rcpt] L1 host-generation artifacts, for example the
[fresh runtime install receipt](evidence/m1-fresh-runtime-install/runtime-result.json).

The template requires a Host B column backed by an independent host. **No such
host exists**: L2 is a second nested VM on P (tracker D-01, P0-09).

### Guest kernels and images

| Artifact | Identity | Status / scope | Source |
|---|---|---|---|
| M0 Linux kernel | `vmlinux-6.1.155`, SHA-256 `e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2`, from the Firecracker CI **v1.15** prefix (the v1.16 prefix was empty). No independent signature | Used in every M0 Linux run on L1; staged unchanged on L2 | [first boot receipt](evidence/m0-first-boot/m0-2498857203a0468b.json), [L2](fresh-m0-lab-02-2026-11-16.md) |
| M0 rootfs | BusyBox static binary pinned by digest in `scripts/lab/artifacts.json` (manifest SHA-256 `cf9a0d3a8fde695bf32c48c881d6ff4ad56d893b7536face1ce3745f18a4cf8e` as hashed by the 100-cycle runner) | Networkless smoke guest, 1 vCPU / 256 MiB | [100-cycle receipt](evidence/m0-checkpoint/cycles-3757170da2f6.json) |
| Legacy qualified shape | Digest `1b2bd813696af4bf922f3183c70c8132310859c8bfdff8a4cb2849c3ea5a0a2b`: 1 vCPU, 256 MiB, 512 MiB overhead, 256 MiB disk budget | Bounded legacy profile only | [trusted runtime profiles](m2-trusted-runtime-profiles-2026-11-13.md) |
| Minimal Ubuntu product image (L1) | Ubuntu 24.04.5. Root `28d5b7add78dee23a9dedd18e9ee495f0f2ac489166a5bc414bccd2b824ca355`, data `93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17`. Two builds byte-identical | Shape: 1 vCPU, 1,024 MiB, 512 MiB overhead, 3,072 MiB disk. Reproducibility scoped to the pinned lab toolchain | [qualified Linux base](m2-qualified-linux-base-2026-11-13.md) |
| Minimal Ubuntu image (L2, `candidate-YtRcg9uJ`) | Root `dad6480b4da1642d2cfa710650cc369bd521893a98ccca382e224fec17a5280a`, data `93016547…aef17` (same data digest as L1), manifest `2cc80428cdb8bbf25f95ea5163d5d6a08b2e9d1da760bb52467f9bcfecc7ae57` | Built from a local pinned snapshot cache; unpromoted | [fresh lab02](fresh-m0-lab-02-2026-11-16.md) |
| Linux desktop image r5 (`candidate-PLvTL2ch`) | Root `ca85d2c41f4ad7b831c82cfd417b04b6ae315f6d4301b76041e71b4a860fa1cc`, data `543a7a2d4a43a49f40257e9f8c425b07447d27be1f0e7222777dfddb7e69f828`, agent `730cd391…72bc`. Xfce, TigerVNC, Firefox 160.0 (SHA-512 pinned) | Provisional 2 vCPU, 2,048 MiB + 512 MiB overhead, 4 GiB root / 1 GiB data. Not aligned with the next release; a rebuild is required. No reproducibility check | [desktop integration](m3-desktop-integration-2026-11-14.md), [desktop provenance](desktop-candidate-provenance-2026-11-17.md) |
| Android kernel | Amazon Linux `microvm-kernel-6.1.167-27.319.amzn2023`, commit `b0247852c90459c6b671d5f8305e091a01896677`. vmlinux `19d685f5d909939b8ece6716b460847dff755c10bd1d70068169d4a54df56f5f`; base config `adbc70ab…963b`; final config `c5bb7142…e2b9`; gcc 13.3.0 | Binder/binderfs, memfd, DMA-BUF heap, nftables, `psi=1`. Not byte-reproducible | [Android candidate](../architecture/android-kernel-candidate.md), [inputs](evidence/m0-android/candidate-inputs.json) |
| Android rootfs | Ubuntu Base 24.04.5 `e77b6f10…0c86`; Docker 29.9.3; containerd 2.4.2-3; adb `1:34.0.4-1build3`; root.ext4 `fe459720…4430`, data.ext4 `7e2baa1e…00a0` | Guest 2 vCPU / 4 GiB; jailer 6 GiB, no swap, 2 CPUs, 2,048 tasks; networkless | Same |
| ReDroid 14 | Manifest `sha256:11d58a64bfbde2253d1cce81bff409ff58174980222d1bada232d9ef59181191`; loaded image ID `sha256:639792975c26fa2920562c5b8dfbb808405f4a6ecce8fb65005e07b484d4d392`; archive `caf4bce4…78c8` | An experimental compatibility input, not a security endorsement | Same |
| Snapshot initrd | 6,464,000 bytes, SHA-256 `dc0a34d0d5284f19ce87ab289873226f74db51f5bb15389078fc89a24f3cfc80`. Two builds identical | Build evidence only | [paired snapshots](m4-local-paired-snapshots-2026-11-13.md) |

Guest-agent binaries change with each source revision. Recorded digests include
`bb81156a…59ff` (M0 vsock), `18e0bb6d…903b` (clock), `7dc41da9…0c8a` (bundle
e6c21ba on L2) and `57bd6854…0686` (desktop preparation at c6c46dd7). Each
digest belongs only to its own receipt.

### Toolchain and browser stack

| Component | Pin | Source |
|---|---|---|
| Go | 1.27.3 (`go.mod`); pgx v5.11.0 | [development](../development.md) |
| Firecracker client | Standard-library typed Unix-socket client for the v1.16.0 API | [adapter decision](../architecture/firecracker-adapter.md) |
| S3 client | AWS Go SDK S3 v1.114.10, core v1.48.0, Smithy v1.28.9 | [publication engine](m4-snapshot-publication-engine-2026-11-13.md) |
| Terminal UI | `@xterm/xterm` 6.0.0, `@xterm/addon-fit` 0.11.0 | `tools/terminal-assets/package.json` |
| Desktop UI | noVNC 1.7.0 vendored; archive SHA-256 `4d757534febb4c9f681c8191a4373f6b0d85426e581b910eabbf1abc1f69c72b` | `internal/httpapi/vendor/novnc/provenance.json` |
| Acceptance browser | Chrome installed through the Playwright CLI; version **not recorded** | [M1 browser receipt](evidence/m1-auth/browser-verification.json), [browser terminal](m3-browser-terminal-2026-11-13.md) |
| Android client tools on P | ADB 34.0.5, scrcpy 3.3.4 present; not qualified | [host assessment](m0-host-assessment-2026-11-06.md) |

## Baselines

Unless stated otherwise, every row is a **nested** measurement on L1. A
**dedicated-host baseline does not exist for any metric.** "n" counts samples,
not runs. Percentiles use nearest rank. Where n is small, no tail statistic is
given.

### Boot

| Metric | Value | Unit | n | Host | Source | Conditions |
|---|---|---|---:|---|---|---|
| Linux source build + boot + guest ready | p50 1.567807, p95 1.604773, min 1.489256, max 1.644845 | s | 100 | L1 | `cycles-3757170da2f6`, [report](m0-idle-checkpoint-2026-11-06.md) | Minimal 6.1.155 BusyBox guest, 1 vCPU / 256 MiB, networkless. Includes building disks. Host caches warmed by repetition; **cold and cached were not separated**. Not a standalone cold-boot benchmark |
| Same phase, later harness | 1.660085; 1.987321 | s | 1 each | L1 | `ck-379e7994ac4b`, `ck-eb46ecbc9451` ([clock](m0-storage-clock-2026-11-06.md)) | Clock-enabled agent, single runs |
| Android microVM, launch to guest-agent ready (`boot_ready_seconds`) | 6.097286 (cache preparation, no Android); 9.550562; 8.370999 | s | 1 each | L1 | `android-1a581a4278cd`, `android-7411828a221f`, `android-27e65b204143` | Covers disk clone, VMM launch and guest-agent readiness. It does **not** measure Android `sys.boot_completed`. Other retained receipts also record this field: passed `android-e49327013fcb` 5.569583, and nine failed runs 5.147502–13.964479 ([receipts](evidence/m0-android/)) |
| Android smoke total, cached import | 141.431707 | s | 1 | L1 | `android-7411828a221f`, [candidate](../architecture/android-kernel-candidate.md) | Boot, Binder/PSI/LMKD, loopback ADB, decoded 720×1280 screenshot, cleanup. Harness total, not time to an interactive frame |
| Android input + container-restart persistence total | 266.48441 (pass); 219.67045 (automated pass, visual limitation); 148.457508 (failed); 202.521128 (failed) | s | 1 each | L1 | `android-27e65b204143`, `android-e49327013fcb`, `android-3bb6909c2fc5`, `android-1fb8f4459f1f` ([report](m0-android-input-persistence-2026-11-06.md)) | Includes a forced container stop (exit 137). Not a VM restart |
| Android image import, uncached | 383.625024 import / 402.067228 total | s | 1 | L1 | `android-1a581a4278cd` | Cache preparation only. An earlier attempt imported in about 418.4 s, then failed container start (`android-561ec96f0001`). Another hit its 180 s limit (`android-52f3dcf509cd`) |
| Android import, cached | 0.000002; 0.000001 (import skipped after verification) | s | 1 each | L1 | `android-7411828a221f`, `android-27e65b204143` | Verified prepared cache, not RAM restore |
| Linux product image (Ubuntu) cold boot | **not measured** separately | — | — | — | — | Only whole-fixture totals exist (see below) |
| Dedicated host, any profile | **not measured** | — | — | — | — | — |

### Checkpoint create and restore/resume — M0 primitive (harness-level)

From `cycles-3757170da2f6` (100/100 passed, 280.657642 s total): L1, same host,
minimal guest of 1 vCPU / 256 MiB, idle, networkless, tmpfs counter process.

| Phase | p50 | p95 | Min | Max | Unit | n |
|---|---:|---:|---:|---:|---|---:|
| Whole cycle including harness work | 2.769655 | 2.820391 | 2.668538 | 3.170247 | s | 100 |
| Pause acknowledgement | 0.002343 | 0.002802 | 0.001941 | 0.003761 | s | 100 |
| Full memory/device snapshot while paused | 0.188615 | 0.201399 | 0.152015 | 0.234600 | s | 100 |
| Disk reflink clones + local manifest fsync | 0.224608 | 0.238009 | 0.211375 | 0.257318 | s | 100 |
| Source terminated, reaped, cgroup empty | 0.031500 | 0.032288 | 0.015369 | 0.033061 | s | 100 |
| Fresh jail, launch, load paused | 0.216750 | 0.219230 | 0.212866 | 0.223503 | s | 100 |
| Resume and guest ready | 0.029963 | 0.036395 | 0.026674 | 0.041330 | s | 100 |

Min values and the source-termination row were recomputed from the receipt. The
report publishes p50/p95/max for the other rows, and they match. Single later
runs: `ck-379e7994ac4b` took 0.212492 s for snapshot, 0.236135 s for clones,
0.229758 s for load and 0.038672 s for resume+ready. `ck-eb46ecbc9451` took
0.435954 s for snapshot and 0.231176 s for load. Its resume+ready value of
0.000007 s is recorded after a clock-correction phase, so it is not comparable
with the 100-cycle phase. The first idle run `ck-9644b80b300d` and the extended
`ck-9f44a7b389a1` publish no phase timings.

### Checkpoint and resume — installed managed path (end-to-end, includes harness assertions)

These timings come from the managed fixture's own clock
(`scripts/lab/managed_checkpoint_fixture.py`). "suspend" runs from cycle start to
the CLI-observed suspended state with accounting checks. "resume" runs from
suspended to running. "ready_and_verified" runs from cycle start through the
continuity checks. **These timings are not comparable with the primitive table
above**: the guest is 1 vCPU / 1,024 MiB, each checkpoint has a 1,073,741,824-byte
memory file, and the path runs through CP, helper and CLI.

| Run | Cycle | suspend | resume | ready_and_verified | collection | Outcome |
|---|---|---:|---:|---:|---:|---|
| `service-split-875d7b436ad8` ([diagnostic](evidence/m5-checkpoint-io-reliability/diagnostic-result.json)) | 1 | 39.890944 | 21.605628 | 83.890704 | — | Workload completed; overall run **failed** on forwarding teardown |
| same | 2 | 31.134108 | 23.629091 | 79.189325 | 8.196385 | same |
| same | 3 | 30.669200 | 22.011239 | 78.066538 | 9.644736 | same |
| `service-split-442922f5ee3c` ([excerpt](evidence/m5-checkpoint-io-reliability/continuous-observations-excerpt.jsonl)) | last completed at 27 cycles | 33.207498 | 22.496345 | 80.093359 | 9.141691 | Aborted while stalled in cycle 30; 29 verified |
| same | last completed at 29 cycles | 49.673903 | 24.067459 | 99.189300 | 9.233497 | same |

Unit: seconds. Other installed timings are single observations. A 3 GiB local
snapshot publication took about **582.1 s** from prepared journal to CP
verification ([publication](m4-managed-snapshot-publication-2026-11-13.md)); the
report explains this as repeated generation validation, not instrumented
latency. The corrected generation-measurement run recorded **2.700768806 TiB**
of logical validation reads (page-cache hits included) over an observation
window of 1,882.920541743 s across 901 callbacks
([generation measurement](m4-generation-measurement-2026-11-14.md)).

### Repeated-cycle counts (failures included)

| Run | Host | Profile | Requested | Verified | Result | Source |
|---|---|---|---:|---:|---|---|
| `cycles-3757170da2f6` | L1 | Primitive, 256 MiB, networkless | 100 | 100 | Passed | [idle checkpoint](m0-idle-checkpoint-2026-11-06.md) |
| `service-split-875d7b436ad8` | L1 | Managed, no-NIC | 3 | 3 | Failed (teardown) | [I/O reliability](m5-checkpoint-io-reliability-2026-11-15.md) |
| `service-split-442922f5ee3c` | L1 | Managed, continuous workload | 100 | 29 | Aborted after a stall in cycle 30; VM reset | same |
| `service-split-8fac286b8669` | L1, `no-kvmapf` | Managed, continuous workload | 100 | 77 | **Failed** at `resume_78` (supported diagnosis: CLI retained-request budget of 1,024) | same |
| `service-split-2b2e8f803323` | L1 | Managed, frozen disk/RAM retention gate | 100 | 100 | **Failed** at final peer deletion (`Peer did not delete`; `passed=false`, `cleanup_verified=true`; final CP hold release not captured) | [lifecycle cleanup priority](../lifecycle-cleanup-priority.md) |
| `4b534e90…` attempt 2 | L2 | Network checkpoint, external witness | 2 | 2 | Passed, 944.868184 s | [two-cycle](network-two-cycle-4b53-2026-11-17.md) |
| `d03ddde7…` | L2 | Network checkpoint, external witness | 100 | 12 | **Failed** waiting for resume 13 | [d03d failure](network-hundred-cycle-d03d-failure-2026-11-17.md) |
| Android | — | — | 100 | 0 | **Not started** (M0-10 TODO) | [tracker](../implementation-tracker.md) |

### CPU and RAM

| Metric | Value | Unit | n | Host | Source | Conditions |
|---|---|---|---:|---|---|---|
| Host MemAvailable change across 100 cycles | −99,516,416 (16,073,949,184 → 15,974,432,768) | bytes | 1 pair | L1 | `cycles-3757170da2f6` | Before/after observation, not a leak finding |
| Host SUnreclaim change across 100 cycles | +794,624 | bytes | 1 pair | L1 | same | same |
| Restored VMM cgroup `memory.current` / `memory.peak` shortly after resume | 23,474,176 / 23,724,032; 88,809,472 / 89,083,904; 26,071,040 / 26,505,216 | bytes | 3 | L1 | `service-split-875d7b436ad8` | 1,024 MiB guest restored from a file-backed memory snapshot. Point-in-time values; not steady-state guest memory or VMM overhead |
| Android PSI memory pressure at check | some/full avg10/60/300 = 0.00, total=0 | — | 2 | L1 | `android-7411828a221f`, `android-27e65b204143` | Single readings at the readiness check |
| VMM CPU overhead, steady or burst CPU, agent GC | **not measured** | — | — | — | — | No CPU utilization was sampled in any report |
| Dedicated host, any profile | **not measured** | — | — | — | — | — |

The following values are **configured limits, not measured overhead**: M0 jail
`memory.max` 805,306,368 and `cpu.max` 100000/100000; Linux base 1,024 MiB guest
plus 512 MiB overhead; desktop 2,048 MiB plus 512 MiB (provisional); Android jailer
6 GiB; resource envelope with a 2 vCPU / 3,072 MiB / 12,288 MiB tenant ceiling,
1,536 MiB qualification reserve and node `memory.max` 268,435,456
([envelope](m1-resource-envelope-2026-11-14.md)). Component process memory
(compressed-publication fixture max RSS of 87,048–125,432 KiB in
[compressed local storage](m4-compressed-local-storage-2026-11-14.md), and
Mac/arm64 codec heap samples) is not microVM overhead and is excluded from M0-11.

### Disk growth and headroom

| Metric | Value | Unit | n | Host | Source | Conditions |
|---|---|---|---:|---|---|---|
| 32 MiB raw image: reflink / full copy / clone write | 2.345 / 6.550 / 17.695 | ms | 1 | L1 | `storage-5071ad22c15f` ([report](m0-storage-clock-2026-11-06.md)) | Offline, single small image |
| Reflink clone allocation before → after a write | 65,536 → 4,624,384 (full copy allocates 33,554,432) | bytes | 1 | L1 | same | Not a general growth bound |
| Free space before / after write / after cleanup | 64,980,865,024 / 64,929,935,360 / 64,929,935,360 | bytes | 1 | L1 | same | Free space had not rebounded at the immediate post-cleanup sample; reclamation timing was not established |
| Data filesystem used across 100 cycles | +4,231,168 (3,667,312,640 → 3,671,543,808) | bytes | 1 pair | L1 | `cycles-3757170da2f6` | Consistent with retained reports; not a growth bound |
| Free bytes before each historical collection (managed) | 71,381,676,032; 64,847,835,136; 61,616,033,792 | bytes | 3 | L1 | `service-split-875d7b436ad8` | 1 GiB memory file per checkpoint plus disks |
| Free bytes (continuous run, cycles 27 → 29) | 68,041,101,312 → 68,040,704,000 | bytes | 2 | L1 | `service-split-442922f5ee3c` excerpt | Sampled by the monitor |
| Android import peak data usage | approximately 4.45 | GB | 1 | L1 | [Android candidate](../architecture/android-kernel-candidate.md) | Archive and expanded image both present; explicitly not an app-growth promise |
| Managed checkpoint second-resume admission refusal | about 38,992 available vs a 44,160 floor | MiB | 1 | L1 | [managed checkpoint](m5-managed-checkpoint-2026-11-14.md) attempt 2 | Shows the admission floor working, not a capacity limit |
| L2 data space | 101,005,803,520 after reboot; 98,899,525,632 at candidate verification | bytes | 2 | L2 | [fresh lab02](fresh-m0-lab-02-2026-11-16.md) | Point-in-time |

Configured reserves and floors (policy, not measurement): a 100 GiB parent
reserve, a 64 GiB managed-checkpoint preflight, 25,344 MiB for two desktop
reservations, and builder admission minimums in the Android candidate document.
L1's data disk was grown four times to keep these floors without deleting
retained evidence ([160 GiB expansion](../lab-capacity-160g.md)).

### Interactive display and terminal latency

**Not measured.** No report records display latency, frame rate, display
bandwidth or terminal keystroke latency. The values that do exist are functional
observations, and the sources explicitly disclaim them as latency:
- Terminal typing completed in 4.431 s ([browser terminal](m3-browser-terminal-2026-11-13.md)) and 4.531 s ([end state](m3-terminal-end-state-2026-11-13.md)), both "not a latency SLO".
- Desktop session revocation closed the stream in 947–4,011 ms across seven recorded observations (947, 1,353, 3,044, 3,312, 3,749, 3,782 and 4,011 ms) ([desktop integration](m3-desktop-integration-2026-11-14.md)). These are authorization-teardown observations, not display latency.
- The Android harness uses a fixed 2 s render-settle wait (configured).

### End-to-end fixture durations (context only, not primitive baselines)

| Run | Scope | Seconds | Host | Source |
|---|---|---:|---|---|
| `service-split-639c458e9cdb` | Ubuntu single-guest lifecycle | 227.617115 | L1 | [Linux base](m2-qualified-linux-base-2026-11-13.md) |
| `service-split-1e3c159eceb7` | Ubuntu two-peer lifecycle | 342.61008 | L1 | same |
| `service-split-eb73fe14e91e` | Installed managed checkpoint, 2 cycles | 370.159787 | L1 | [managed checkpoint](m5-managed-checkpoint-2026-11-14.md) |
| `4443c0b7f898` | Desktop integration, initial + cold browser | 716.876261 | L1 | [desktop](m3-desktop-integration-2026-11-14.md) |
| `service-split-37c0ed4b60fc` | Network two-cycle (guest report) | 944.868184 | L2 | [two-cycle](network-two-cycle-4b53-2026-11-17.md) |

## SDK / adapter decision (D-02, M0-03)

As recorded, without new claims: the project uses a small standard-library Go
HTTP client bound to one Unix socket and typed against the pinned Firecracker
v1.16.0 API. It does **not** adopt the Go SDK, and no pinned-SDK benchmark exists.
The rationale is explicit API coverage and lifecycle ownership. The old Go 1.22
constraint is resolved by the Go 1.27.3 pin and is no longer the rationale. See
the [adapter contract](../architecture/firecracker-adapter.md) and M0-03 in the
[tracker](../implementation-tracker.md) (PR #5, `fd1d648`). D-02's
two-host dependency and compatibility matrix remains open.

## Source discrepancies and supersessions

No numeric conflict was found between a report and its linked receipt for the
values above. The following points need care:

1. **L1 and L2 host kernels changed during the evidence period**: L1 went from
   147 to 149 and later added `no-kvmapf`; L2 went from 147 to 149. Earlier and
   later L1 timings come from different host kernels and are not one baseline.
2. **Go toolchain on L1**: M0 runs used `go1.22.2` and later work uses 1.27.3.
   [Development](../development.md) states that 1.22 evidence must not be read as
   testing the new compiler.
3. **Guest kernel versus VMM**: the 6.1.155 kernel comes from Firecracker's v1.15
   CI prefix but runs under Firecracker 1.16.0. The receipts disclose this. It is a
   compatibility caveat, not a qualified pairing.
4. **`ck-eb46ecbc9451` resume+ready = 0.000007 s** against about 0.03 s in the
   100-cycle run. That receipt orders clock correction before this phase, so the
   two values are not comparable.
5. **"Suspend/resume" differs by about two orders of magnitude** between the M0
   primitive (sub-second phases, 256 MiB) and the installed managed path (tens of
   seconds, 1,024 MiB, CP/helper/CLI with assertions). These are different scopes,
   not a contradiction. Neither one is an SLO.
6. **PostgreSQL 16.15** (L1/L2 and development) versus **16.16** (Mac/Colima DR
   drill): different environments.
7. **Guest-agent digest drift** in the retained desktop image (`730cd391…`)
   versus the e6c21ba bundle (`7dc41da9…`) is already documented in
   [desktop provenance](desktop-candidate-provenance-2026-11-17.md). A desktop
   rebuild is required.
8. **ADB**: 34.0.5 on parent P versus `1:34.0.4-1build3` in the Android guest.
   These are different scopes, and neither is qualified.

## Gaps M0-11 still needs

- **Two independent dedicated hosts.** Every runtime number here comes from nested
  VMs on one shared physical parent. The second host is unresolved (D-01, P0-09).
  Inventory is also needed: CPU feature list, raw microcode, KVM and security
  configuration for each host.
- **Controlled cold versus cached boot** for the Linux minimal, Ubuntu product and
  desktop images. Only warm-cache primitive figures and whole-fixture totals exist.
- **Android baselines**: time to `boot_completed`, time to an interactive frame,
  checkpoint create and restore, and any Android cycle at all. M0-10 (100 Android
  cycles) has not started. The managed Android controller exists only as source.
  The [integration recovery](android-integration-recovery-2026-11-16.md) notes
  that L2 lacks resources for Android acceptance.
- **Interactive display and terminal latency, frame rate and bandwidth**: not
  measured for xterm.js, noVNC or the Android viewer.
- **CPU utilization and VMM overhead**: no sampling exists. Memory evidence is
  limited to point-in-time cgroup readings and before/after host deltas.
- **Disk growth under sustained writes** and post-cleanup reclamation timing:
  not established.
- **Repeated Linux cycles on the product path**: the managed attempts stopped at
  29 and 77 of 100; the retention-gate run verified 100 writer cycles but failed
  final peer deletion; and the network 100-cycle attempt failed after 12. Only the
  primitive 100/100 run passed, and it ran on nested L1, not on the
  representative hardware the exit gate requires.
- **Pinned versions not recorded**: the acceptance Chrome version, the object
  store version on L2, Xfce/TigerVNC package versions in the report body (they
  live only in the build's `packages.tsv`), and the L1 Ubuntu cloud-image digest.
- **Independent object storage** and cross-host restore: unqualified (D-05).

**No capacity, density, latency or SLO promise follows from this report** (D-06
remains open). Nested-lab observations are regression reference points for the
exact recorded artifacts. They must be re-measured on dedicated hosts before any
such statement is made.
