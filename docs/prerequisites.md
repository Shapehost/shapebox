# Build and qualification prerequisites

Created: 6 November 2026. Baseline: [source plan](../firecracker-orchestrator-implementation-plan.md). Execution: [tracker](implementation-tracker.md).

**Readiness: scoped nested Linux testing; original M0 exit gate remains open.** Lab02 was the selected fresh Linux acceptance VM; since the M5 lab track closed on 6 December it stays torn down, and lab01 stays off with its retained checkpoints/evidence. The [current execution index](runbooks/milestone-execution-order.md) records the selected sequence and dependencies. Historical lab01 Linux boot/network/checkpoint/storage/clock and first Android boot/ADB/display evidence remains valid only in its recorded scope: [M0 runtime increment PR6](https://github.com/Shapehost/shapebox/pull/6), merged at `f16f4b437f4394e11e895a782c2e63662211d2b9`. Two nested VMs and the Hetzner HTTP witness do not satisfy independent compute/storage qualification. Independent dedicated-host, broader fault/compatibility and Android cycle requirements remain open; no release or production deployment is authorized by prerequisite status.

The source's recommended defaults are sufficient to begin M0 once the lab start gate is met. Do not require the finished dashboard, production authentication, full release packaging or multi-tenant hardening before the first Linux boot experiment. Conversely, do not begin product work that assumes Android/checkpoint correctness before M0 resolves those risks.

## Local control-plane visibility validation

The [snapshot recovery view](reports/m4-snapshot-recovery-view-2026-11-14.md) passed local PostgreSQL 16/API/CLI checks at `286cbce` and final cleanup-corrected desktop/mobile acceptance at `b3caa97`; all Go/product source is unchanged between those revisions. Final driver/server both exited 0 and cleanup passed. A fresh loopback Colima container and owned schemas were removed afterward; seven existing local containers were unchanged. Existing Mac Playwright/Chromium supplied browser execution. Use canonical `/private/tmp` paths for private CLI state, because `/tmp` is a symlink and the path guard intentionally rejects it. Test fixture completion timestamps follow the database-issued lifecycle timestamps; normal validation remains intact. This CP-only evidence adds no KVM, guest-runtime, remote-host or off-host storage qualification. Independent storage and the original host gates below remain open.

## 1. Start Milestone 0

Mark each item complete only with a named owner and evidence in the [qualification report](lab-qualification-report-template.md). `Pending` means not verified, not necessarily unavailable. Refer to the user's existing SSH configuration and infrastructure inventory to discover potential hosts; possession of credentials does not authorize changes or establish that a target is disposable.

| ID | Prerequisite | Completion evidence | Status |
|---|---|---|---|
| P0-01 | Named lab/engineering owner, approved test scope and selected first host | Owner, SSH alias, environment, allowed changes/reboots and cleanup expectations recorded; second-host plan documented | Partial; see assessment |
| P0-02 | Dedicated x86_64 Ubuntu Server 24.04 LTS test host with VT-x/AMD-V, candidate KVM access and cgroups v2 | Read-only inventory, KVM device/permissions and exact OS/kernel/CPU/microcode recorded; actual jailed boot is verified in M0-04 | Partial; see assessment |
| P0-03 | Sufficient measured RAM, CPU and local SSD/NVMe capacity for selected guest sizes and full checkpoints | Capacity worksheet covers host reserve, guest RAM, VMM overhead, raw disk growth, staging and checkpoint working space | Partial; see assessment |
| P0-04 | Explicit safe storage location and device ownership | Existing suitable mount or separately authorized device preparation; stable device ID, filesystem, free space and XFS reflink candidate recorded | Complete for nested lab; [storage evidence](reports/m0-storage-clock-2026-11-06.md) |
| P0-05 | Isolated lab network and host-change/recovery plan | Non-overlapping guest ranges, management routes, dedicated nftables ownership, IPv6 policy, DNS/NTP/TLS egress and recovery access documented | Partial; see assessment |
| P0-06 | Candidate host/runtime and Linux guest artifacts | Matching Firecracker/jailer release with provenance/checksums; candidate guest kernel/config and root/data images identified; exact versions may still fail qualification | Complete candidate pins; [Linux](reports/m0-guest-protocol-2026-11-06.md) / [Android](architecture/android-kernel-candidate.md) |
| P0-07 | Development/build tools and execution location | Go candidate version, Git/build tools, guest kernel/image builder and applicable dependencies pinned for the first run; Linux runtime host distinct from macOS editor | Complete for lab; Go1.27.3 M1 pin; [development](development.md) |
| P0-08 | Reproducible experiment and evidence plan | Test sequence, assertions, protected artifact location, sanitized report path and cleanup plan agreed; no secrets or RAM/disk images in Git | Complete nested experiment plan/harness; [execution](build-execution.md); full two-host record remains P0-12 |

**Start decision:** P0-01–P0-08 must be evidenced before host experiments. Read-only discovery, assigning owners and writing the harness can proceed while those inputs are collected. Storage formatting, host firewall changes, package installation and reboots need the specific authorized target and scope first.

For the nominated LAN host, the native Ubuntu 26.04/ext4 setup is not the original dedicated Ubuntu 24.04/XFS profile. The isolated nested Ubuntu24.04 VM is an executed development stage with actual jailed guest evidence; a separate dedicated qualification gate remains. Outer-host KVM access alone would not establish that result.

The source specifies no universal minimum RAM/CPU/disk size; select sizes from the intended workload and measure. The 128 GiB example is planning arithmetic, not a supported density claim. Avoid inventing a minimum that excludes legitimate small experiments or implies production capacity.

## 2. Required during M0, before its exit gate

| ID | Prerequisite | Completion evidence | Status |
|---|---|---|---|
| P0-09 | Second dedicated test host | Same inventory as first host, isolated access and authorized tests; CPU/runtime differences explicitly recorded, no assumed cross-host RAM compatibility | Pending |
| P0-10 | Android qualification inputs | Android 14 x86_64 ReDroid image by digest; kernel source/config with Binder/binderfs and image-specific memory-sharing/DMA requirements; container runtime, software renderer, ADB, signed native RFB viewer and sample APK sources pinned | Partial: kernel/image/runtime/ADB/display verified; installed RFB measurements, sample APK acceptance and full Android cycles pending |
| P0-11 | Isolated S3-compatible test storage | Non-production bucket/namespace, restricted credentials outside Git, TLS and capacity/retention policy; [same-VM local fixture](local-object-store-fixture.md) prepared and contract-tested 2026-11-13; [mixed-codec local contract](reports/m4-compressed-local-storage-2026-11-14.md) also passed 2026-11-14; independent TLS storage remains pending | PARTIAL — local fixture ready; off-host pending |
| P0-12 | Complete reproducibility/measurement record | Two-host run instructions, exact dependency matrix, at least 100 Linux and 100 Android lifecycle cycles, failure analysis, latency/resource measurements and reviewer disposition | Pending |

An initial local-only experiment can start before object storage is available and must say it lacks off-host recovery. A two-host lab does not imply cross-host checkpoint support: unchanged-stack same-host restore comes first; qualified homogeneous pools and fencing are required before enabling cross-host RAM recovery.

### Publication import allocation prerequisites

[Admission and prepared-receipt recovery](reports/m4-import-admission-recovery-2026-11-14.md)
passed 38 bounded guest-reset cases and process tests at the reviewed revisions.
The lab's PostgreSQL/object-store services and volatile networking prerequisites
were restored; current parent state matched before/after resets. Builds and vet
passed, with 612 pre-live source hashes matching `cc5360c`. Installed-helper run
`b8c5d5b670c0` passed in 2555.331091 seconds with 65 commands, verified cleanup,
612 unchanged source hashes and unchanged current parent state.
This progress does not close the original host, storage or milestone gates.

The recoverable import allocator requires unnamed-file creation (`O_TMPFILE`), direct exclusive linking (`linkat` with `AT_EMPTY_PATH`), file fsync, and directory fsync on the actual destination filesystem. The helper must retain the effective capability needed for direct linking (`CAP_DAC_READ_SEARCH`); root UID alone is insufficient. Unsupported operations fail closed without a fallback that creates unowned named disks. Qualify the installed helper's capability and mount context, not only an interactive root shell. The exact-VM probe is `scripts/lab/probe_import_allocation.py`; [allocation recovery evidence](reports/m4-import-allocation-recovery-2026-11-14.md) distinguishes its scope from service acceptance.

Before abrupt lab resets, sync the test executable and all setup artifacts, then record the checkpoint readiness outside the test filesystem. After reboot, recheck the isolated VM's explicit networking prerequisites, including IPv4 forwarding and the protected `/run/netns` directory; volatile settings may have disappeared. The reset harness keeps readiness on `/run` tmpfs and requires a changed guest boot ID. Process-kill and guest-kernel-reset results do not establish physical-host power-loss persistence. This requirement adds no new hardware/provider authorization and does not close P0-09, P0-11, or P0-12.

### Explicit node memory policy — verified bounded increment

[Node memory-policy acceptance](reports/m1-node-memory-policy-2026-11-14.md) passed inventory-only run `c06a32ba3305` at `c6e8fd3`: fresh installation, completed replay, 256 MiB kernel/systemd limit, zero swap, refusal of changed kernel limits, same-process recovery, and cleanup. Actual Linux race tests/vet/builds passed; 658 source hashes and current parent state were unchanged. The [configuration guide](node-memory-policy.md) separates node enforcement from host reserve accounting. Runtime trust/capacity generation has source tests; clean runtime activation, OOM recovery, ancestor/helper capacity and generation-bound CP checks remain open. Fresh v2 remains disabled; no milestone exit gate closes.

### Fresh runtime installation — verified bounded increment

[Fresh runtime acceptance](reports/m1-fresh-runtime-install-2026-11-14.md) passed run `023fd5ff601e` at `903e109`: new ticket identity reservation, exact preinstalled runtime trust, two jailed Linux guests, package/root/data persistence across cold restart, peer preservation, deletion, final same-process installer replay and cleanup. No generated helper/node configuration was rewritten. Database migration/concurrency and Linux race tests passed; 664 source hashes and current parent/VM-network state were preserved. See the [installation procedure](runtime-installation.md). Memory-pressure recovery, ancestor/helper capacity, generation-bound CP checks and original exit gates remain open; compressed-v2 stays disabled.

### Controlled node OOM — verified bounded increment

[Node memory-pressure acceptance](reports/m1-node-memory-pressure-2026-11-14.md) passed run `b1f8c2cb6bad`: exact original-counter/kernel victim attribution, one automatic node restart, unchanged enrolled identity/configuration, continuing heartbeats, both guest processes/data preserved, subsequent cold restart/deletion and final installer replay. All 668 source hashes and current parent/VM-network state were preserved; cleanup passed. This forced SIGSTOP/protected-stress-child experiment does not prove natural worker sizing or publication journal recovery. Fresh publication credentials, OOM resume/cancel/drain, ancestor/helper capacity, CP evidence and original milestone gates remain open.

## 3. Read-only Linux inventory worksheet

Run these only against the selected Linux lab host using its verified SSH alias. Resolve host/user/port/identity through existing SSH configuration and deployment documentation. Keep SSH host-key verification enabled. Do not copy private keys into the repository. Commands below inspect prerequisites; they do not install or qualify the platform. Missing commands should be recorded as missing rather than triggering an automatic package installation.

```sh
cat /etc/os-release
uname -r
uname -m
lscpu
ls -l /dev/kvm
stat -fc %T /sys/fs/cgroup
free -h
lsblk -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINTS,MODEL,SERIAL
findmnt -o TARGET,SOURCE,FSTYPE,OPTIONS
df -hT
ip -brief address
ip route
ip -6 route
timedatectl status
```

If installed and authorized, inspect the intended existing XFS mount with `xfs_info /actual/lab/mount` and inspect firewall rules with `sudo nft list ruleset`. Replace the mount placeholder with the verified target; do not run filesystem creation commands as a discovery step. Sanitize topology/serial details before publishing reports.

Record CPU virtualization flags, effective KVM permissions, cgroup-v2 support, XFS `reflink` status, disk mount ownership, clock sync and free resources. A `/dev/kvm` device or `reflink=1` alone is insufficient: an actual jailed guest boot and measured clone/growth tests establish behavior. DNS/TLS/NTP reachability tests must use the chosen endpoints; there are no assumed production endpoints.

## 4. Compatibility and toolchain pinning

Use the [report template](lab-qualification-report-template.md) as the run-level matrix. Each entry needs an exact version or digest, source/provenance, configuration and result. Separate **candidate**, **tested**, **qualified** and **rejected** states. Never promote a floating tag or a version inferred from a different host.

| Layer | Required record | First needed |
|---|---|---|
| Host | OS point release, kernel/package, architecture, CPU vendor/model/features, microcode, cgroup configuration | M0 |
| Storage/network | Device/filesystem/mount options, reflink status, capacity model, nftables/tools and IPv6 policy | M0 |
| VMM | Firecracker release/digest, matching jailer, API/snapshot format and seccomp/jail configuration | M0 |
| Go/adapter | Go toolchain, Go SDK revision or typed-client choice, operation coverage against pinned API | M0 |
| Linux guest | Kernel source/commit/config/digest, root/data image digests, packages and guest-agent protocol revision | M0 |
| Android guest | ReDroid digest/version/architecture, guest kernel requirements, container runtime, graphics/ADB/signed native RFB, writable mount list | M0 |
| Artifact backend | S3 implementation/version, SDK, TLS, checksums, multipart, publication, deletion and restore contract | M0 setup; M4 qualification |
| Metadata/API | PostgreSQL, pgx, sqlc, protobuf/gRPC and OpenAPI tool versions | M1 |
| Frontend | Node/package manager, React/TypeScript/Vite, xterm.js and noVNC versions/licenses | M1 foundation; M3 access |
| Release tooling | Reproducible builder, signatures, SBOM/scan tools and source/notice publication | M1 packaging; M7 complete release |

Do not choose exact release numbers from this checklist. Resolve candidates from their official release/API documentation when implementation starts, record immutable identifiers, and qualify the tested combination. The source plan's upstream links describe research inputs, not a frozen compatibility contract.

## 5. Capacity, storage and artifact safety

Before allocating any guest, fill in:

- Host physical RAM, OS/agent/cache reserve and measured per-VM overhead.
- Guest vCPU/RAM sizes and concurrency; no memory overcommit for the first release.
- Writable root/data disk logical sizes, current physical allocation and expected copy-on-write growth.
- Space for full RAM/device snapshots, all disk clones, staging, upload/retry scratch and cleanup/journal headroom.
- Object-store space, upload bandwidth/concurrency, retention and temporary multipart usage.
- Thresholds that reject new operations before local writes fail; a paused-in-memory guest still reserves RAM.

Existing mounted suitable storage is preferable to implicit device preparation. Any new data-device formatting is a separate explicit operation using a stable device identifier and authorization to erase its contents. Do not infer that an unmounted disk is empty.

Keep raw Firecracker block images separate from immutable template/checkpoint copies. Same-filesystem reflinks need qualification; full-copy development mode needs its own capacity accounting. All writable guest storage, including Android user data and container layers, must be identified for coordinated capture. Reflink alone does not establish snapshot consistency.

Memory checkpoints and tenant disks can contain secrets. Store them in restricted artifact storage, authenticate them, encrypt in transit/at rest according to the chosen trust model, and document retention/deletion. Reports may contain sanitized artifact IDs and hashes; credentials, signed access URLs and raw checkpoint contents do not belong in Git.

## 6. Stage-specific product prerequisites

These items do not block the first M0 Linux experiment. They block the corresponding implementation/release gate until resolved.

| ID | Needed before | Required input or decision | Completion evidence | Status |
|---|---|---|---|---|
| P1-01 | M1 foundation | Product/module/CLI naming and original-code license decision | Recorded decision; upstream licenses remain separate | Complete: Shapebox, module `github.com/shapehost/shapebox`, CLI `shapebox` ([decisions brief](decisions-brief.md) G6); Apache-2.0 (G4) |
| P1-02 | M1 control plane | PostgreSQL dev/test endpoint, migrations/backup ownership, configuration and local development topology | Protected secret references and documented repeatable setup; no credentials in docs | Partial: isolated PG16.15 test endpoint and tested migration runner; broader development/backup ownership pending |
| P1-03 | M1 enrollment/auth | Bootstrap/local recovery/OIDC behavior, RBAC model, enrollment CA pinning, certificate issuance/rotation/revocation | Threat-boundary decision and reproducible auth tests | Pending |
| P1-04 | M1 packaging | Signing identity custody, release provenance, systemd/container installer behavior and uninstall/rollback scope | Signed test package and reviewed non-destructive install plan | Pending |
| P1-05 | M1/M2 contracts | Desired/observed state, operations/outbox, idempotency, generations, reservations, typed VMM/storage/network/guest interfaces | Reviewed schemas/protocols and failure semantics | IN_PROGRESS: operation/outbox/idempotency and migration tests; broader generations/reservations/auth/runtime contracts pending |
| P2-01 | M2 scheduling | Pools, guest addressing, quotas, UID/GID allocation, disk/RAM reserve and source artifact policy | Explicit allocation/isolation policy tested on two hosts | Pending |
| P3-01 | M3 browser access | Dashboard TLS, separate registrable preview domain, wildcard DNS/TLS strategy, origin/CSRF rules | Controlled domains and routing/session test plan | Pending |
| P3-02 | M3 sessions | PTY ownership/reconnect semantics, single-use tickets, permission modes, data/control connection limits | Reviewed session protocol and revocation assertions | Pending |
| P4-01 | M4 durability | Tested object-store contract, per-node/project scoped access, checksums, sparse reconstruction and manifest publication | Multipart/interruption/delete/restore tests against selected backend | PARTIAL: local managed publication/reconstruction, worker-crash recovery and dispatched cancellation/drain passed; managed publication restore after local source deletion and never-started import abort/drain passed; independent storage and broader durability qualification pending |
| P4-02 | M4 forks/retention | Encryption/key custody, immutable references, retention/GC grace, identity reset and copied-credential disclosures | Documented policies with corruption/restore/GC race tests | Pending |
| P5-01 | M5 restore | Compatibility fingerprint, same-class pool qualification, exclusive single-use execution and fencing procedure | Named fencing authority/evidence and restore test results | Pending |
| P5-02 | M5 operations | Auto-suspend/keepalive policy, capacity-on-resume, incompatible-upgrade handling and explicit cold-boot recovery | Reviewed behavior and failure/cancellation tests | Pending |
| P6-01 | M6 Android | Rights to use/distribute test APKs/images, supported app matrix, ADB permissions and viewer performance targets | Provenance and measured supported/unsupported app results | Pending |
| P7-01 | M7 recovery | Metadata/object/key backups, restore installation, RPO/RTO targets per durability class, operator runbooks | Completed restore and power-loss/partition drills | Pending |
| P7-02 | M7 release | Threat-model reviewer, findings policy, soak scope, support/security disclosure and source/SBOM distribution | Review record, resolved blockers, soak/release evidence | Pending |

## 7. First build sequence

1. Assign an M0 owner and record P0-01–P0-08; select targets through current inventory and verified access configuration.
2. Implement a small lab harness on a dedicated branch. Pin candidates and boot one Linux guest through jailer with explicit cleanup and resource assertions.
3. Qualify storage, full checkpoint/restore, guest reconnect/clock behavior and original-runtime termination; record failures before expanding scope.
4. Add the second host and Android image/display path; complete P0-09–P0-12, cycle gates and measurements.
5. Review M0 evidence, record accepted/rejected profiles, re-estimate and resolve M1 prerequisites before product foundations depend on the results.

The build starts with a lab harness, not an assertion that the orchestrator already exists. Production deployment, new infrastructure purchases and device erasure remain separate decisions.

## Installed runtime controller delegation (bounded acceptance verified)

The supported service path uses systemd `Delegate=cpu memory pids` and the explicit profile cgroup root `/sys/fs/cgroup/system.slice/shapebox-helper.service`. Do not treat a one-time root controller write as persistent installation acceptance. Product startup must verify/provision only its delegated subtree; planning occurs before that subtree exists. [Contract and required repeated-run evidence](architecture/delegated-runtime-cgroups.md). Two consecutive full runs passed with cleanup and matching source hashes. Separate reboot/forwarding acceptance remains unverified.

## Managed compressed-transfer gate

The [dispatch foundation](reports/m4-compressed-dispatch-foundation-2026-11-14.md) preserves v1 hashes and historical v2 recovery identities while keeping fresh managed v2 work disabled. A shared transfer slot serializes bulk publication/import work. Before enablement, qualify a finite enforced node-process memory policy, separate host memory reserve, and current-generation worker/helper compatibility. The 40 MiB publication staging reservation accounts for disk and cannot satisfy this process-memory prerequisite. Migration 26 has source/local-database acceptance only; it has not been applied to the lab VM by this increment.

## Validation-cost baseline

[Fresh generation validation measurement](reports/m4-generation-measurement-2026-11-14.md) passed a corrected local publication/restore run with 901 successful full validations and 2.700768806 TiB of logical reads. These are page-cache-inclusive validation reads, not physical storage I/O, and the change provides no speedup. Preserve full-byte integrity while evaluating future performance changes; retain the exact tested revision and helper lifetime. Independent storage and the original milestone gates remain open.
