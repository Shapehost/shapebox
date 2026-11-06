# Persistent build execution

Started: 6 November 2026. User requested a coordinated subagent swarm to build the documented project and keep work progressing until ready. This is an execution queue, not a replacement for the [milestone tracker](implementation-tracker.md) or a declaration of readiness.

## Ownership and coordination

| Role | Initial responsibility | Boundaries |
|---|---|---|
| Root integrator | Runtime integration, restricted networking, actual lab verification, review, focused checks and PR/merge workflow | Sole coordinator of remote mutations; preserve all existing applications |
| Guest-agent worker | Versioned Go guest protocol and bounded Linux guest service, initially readiness/exec and vsock transport | Own assigned guest/protocol paths; agree interfaces before integration |
| VMM-adapter worker | Narrow typed Firecracker Unix-socket client, API coverage decision and focused tests | Own adapter paths; no alternative lifecycle orchestrator |
| Progress coordinator | This execution queue, dependency/gate monitoring, actionable next-work messages | No remote mutations or Git state changes; does not substitute polling for engineering |

Root owns the durable active goal. The coordinator checks newly reported outcomes against the queue, requests missing evidence, and proposes the next unblocked work package. Agents remain available for follow-ups. There is no separate background daemon or scheduled automation; continued work runs in the active task. Branch/commit/PR operations remain with root so concurrent workers cannot disturb shared Git state.

## Current verified position

The isolated nested Ubuntu24.04 VM has passed jailed Linux boot/vsock/block, restricted-network probes,100counted checkpoint cycles, offline storage-clone tests and separate post-restore clock correction. Android kernel/rootfs acquisition and offline import cache are verified; the first complete Android boot/Binder/pressure/LMKD/ADB/software-screenshot smoke passed, with visual review of the rendered home UI. Input interaction and Android checkpoint/cycle qualification remain open. M1 operation/outbox and migration preparation has passing real-PostgreSQL/race/vet evidence on separate unmerged work. Parent preservation checks passed. M0 is not complete: Android cycles, broader active-I/O/failure/compatibility qualification and the original independent dedicated-host gate remain open.

## Dependency-aware execution queue

| Order | Work package | Owner | Required acceptance before progressing |
|---|---|---|---|
| 1 | Establish Go module and small shared protocol/VMM contracts; preserve existing smoke harness | Root + both implementation workers | Build/test commands run; strict wire limits, errors, cancellation and interface ownership agreed |
| 2 | Guest-agent readiness and bounded exec over vsock, embedded into the trusted generated root image | Guest worker + root | Actual jailed guest handshake through assigned vsock; exec argv/timeout/output limits; reconnect after transport reset; malformed input negative tests |
| 3 | Typed Firecracker API client and SDK comparison | Adapter worker + root | Tested request/response/errors/deadlines; pinned 1.16 API coverage; launch/inspect/pause/full snapshot/load/resume/stop operations mapped without raw arbitrary forwarding |
| 4 | Restricted guest networking in the outer VM only | Root | Explicit subnet ownership; guest egress/DNS works; host management/metadata/LAN denied; IPv6 denied or equivalently enforced; parent rules/services unchanged; scoped cleanup on failure |
| 5 | Coordinated storage and full checkpoint/restore experiment | Root + adapter worker | Matching root/data/RAM/device generation; authenticated manifests; explicit journal boundaries; prior runtime termination; readonly mapped-memory retention; resumed guest counter/data assertions |
| 6 | Failure/reconnect matrix and 100 Linux lifecycle cycles | Root, coordinator checks coverage | Every attempt counted; no unexplained loss; cleanup/limits/growth evidence; vsock/time/session recovery; incompatibility/corruption rejected |
| 7 | Android kernel/image readiness spike and software display | Available implementation worker + root | Pinned ReDroid 14 x86_64 image, guest kernel source/config; Binder/display/ADB readiness; all writable mounts captured; no public ADB |
| 8 | 100 Android lifecycle cycles and measured M0 review | Root + coordinator | App/display/clock state survives; all failures resolved or profile revised; report measurements separately by environment; original dedicated hardware gate explicitly unresolved until supplied/qualified |
| 9 | M1 control-plane foundation and enrollment | Root reassigns workers after stable contracts | PostgreSQL durable operations/outbox, auth/bootstrap, mTLS enrollment/rotation, installer repeatability and actual restart/revoke checks |
| 10 | M2–M3 usable Linux product | Root reassigns workers | Two-node scheduling/reservations and lifecycle; authenticated terminal/files/desktop/previews; persistence and cross-project negative tests |
| 11 | M4–M6 durable state and Android product | Root reassigns workers | Remote verified snapshots/forks, GC race tests, single-use fenced resume, Android full workflow; no unqualified cross-host recovery |
| 12 | M7 hardening and release decision | Root + review + coordinator | Restore/partition/power-loss drills, reviewed threat model, bounded multi-day soak, provenance/docs and resolved blockers |

Bounded preparation may overlap after contracts exist. It must not silently change exit gates or present a dashboard/scaffold as the finished solution. When a hardware gate is unavailable, implement and verify independent work while keeping that gate open; record the concrete missing resource rather than repeating vague blocked status.

## Progress rules

For each completed increment, record task ID, exact commit, observed commands/results, actual lab fingerprint, known limitations, and artifact references. Preserve failed attempts. Root reviews the latest revision, resolves blockers and affected checks, creates a PR, and merges only after repository-required checks/approvals pass. Do not add hosted CI or claim independent review by default.

Keep runtime mutations inside `agents-cloud-m0-01`; parent access is for scoped VM management and read-only preservation checks. No provider purchase, production deployment, parent reboot, physical-disk preparation or unrelated application change is inferred from this build request. Do not introduce a second nested VM without rechecking the documented shared-host resource budget. Two nested VMs do not satisfy independent physical-host evidence.

## Immediate unresolved gates

- Final shutdown-corrected guest readiness/exec passed; complete reset/fault/session coverage remains open.
- DNS/HTTP egress and private/metadata/gateway denial tests passed; explicit IPv6/spoofing/restored-network tests remain open.
- Full RAM/device plus root/data checkpoint experiments passed, including a running counter and corruption copies; crash-boundary/general active-I/O qualification remains open.
- Android kernel candidate compiled and passed Linux-only boot/vsock/block; no ReDroid profile or Android cycle result exists.
- No second independent host or off-host artifact store is qualified.
- Current kernel digest is acquisition-pinned, not a signed production image pipeline.
- Named agent ownership is execution responsibility, not a human sign-off or production authorization.

## Coordinator updates

| Date | Event | Next acceptance check |
|---|---|---|
| 2026-11-06 | Swarm build requested; existing tracker/source reviewed; execution queue created | Agree guest protocol and VMM interfaces, then require an actual jailed vsock handshake before claiming M0-04 progress beyond serial boot |

## Android preparation route (read-only research, 6 November)

No image layers or kernel source trees were downloaded. This route is a candidate to execute within the isolated lab, not an accepted Android profile.

1. Inspect immutable image metadata, select Linux/amd64 and record platform digest before pulling. The [Docker Hub tag metadata](https://hub.docker.com/v2/repositories/redroid/redroid/tags/14.0.0-latest/) observed for Android 14 returned amd64 digest `sha256:11d58a64bfbde2253d1cce81bff409ff58174980222d1bada232d9ef59181191`, compressed size 873,334,931 bytes, tag update 2024-05-28. This is a concrete candidate, not a freshness or security endorsement. Recheck manifest and budget before acquiring layers; use `redroid/redroid@sha256:11d58a64bfbde2253d1cce81bff409ff58174980222d1bada232d9ef59181191`, not a floating runtime tag.
2. Build the **inner microVM kernel** with Android requirements. Official [ReDroid deployment requirements](https://github.com/remote-android/redroid-doc/blob/eba9a489990f3f558b7115f25fdc782d610ee8ad/deploy/README.md) call for binderfs, ashmem or memfd, IPv6, ION or DMA-BUF heaps, and 4 KiB pages. The [exact existing 6.1.155 config](https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.15/x86_64/vmlinux-6.1.155.config) has Binder IPC and DMA-BUF heaps disabled; it cannot be presumed sufficient. Its IPv6, memfd, overlayfs and virtio-vsock are enabled.
3. Resolve the source tree that actually produced the current CI kernel before extending it, or build a separate explicitly pinned candidate kernel and qualify it. Firecracker's [v1.16 kernel policy](https://github.com/firecracker-microvm/firecracker/blob/v1.16.0/docs/kernel-policy.md) warns its configs target Amazon Linux microVM kernels and do not guarantee arbitrary upstream-kernel builds. Record source commit, compiler, full config and vmlinux hash. Candidate config additions include `CONFIG_ANDROID_BINDER_IPC`, `CONFIG_ANDROID_BINDERFS`, `CONFIG_DMABUF_HEAPS` and the image-required heap providers; confirm exact symbols/dependencies in the selected tree instead of copying an untested fragment.
4. Produce a larger trusted Linux rootfs with init, guest agent and a pinned container runtime. Keep Android `/data` and runtime writable layers under the captured data disk. Do not try to qualify Android using the 64 MiB BusyBox smoke rootfs or the existing 256 MiB guest allocation. Re-budget disk/RAM before building/pulling; this is not permission to expand the outer VM or use parent application stores.
5. Start the digest-pinned container **inside the Firecracker guest only**, with software rendering (`androidboot.redroid_gpu_mode=guest`) and a tested memfd setting (`androidboot.use_memfd=1`). Bind ADB to guest loopback (`127.0.0.1:5555:5555`) if port publishing is needed; use the authorized guest channel for access. Official [ReDroid configuration](https://github.com/remote-android/redroid-doc/blob/eba9a489990f3f558b7115f25fdc782d610ee8ad/README.md) documents these parameters and warns against public ADB. Container privilege must never be applied to the LAN parent or outer hypervisor VM as a shortcut.
6. Keep IPv6 available in the guest kernel for Android internals while denying unsupported external IPv6 at network-policy boundaries. Do not globally disable the kernel feature to implement egress isolation.
7. Gate readiness sequentially: Linux guest agent, container process, `adb` response, `getprop sys.boot_completed` equals `1`, Binder services, then screenshot/display/input. Preserve logcat/dmesg evidence on failure with bounded output. Only after app persistence and display work should checkpoint/cycle testing begin.

The reviewed ReDroid documentation commit is `eba9a489990f3f558b7115f25fdc782d610ee8ad`. Current source docs support Android 14, but only actual boot/display/state tests establish this project's profile. The old Ubuntu-specific module instructions are not a substitute for building the inner Firecracker kernel.

## Coordinator review notes for checkpoint evolution

Root has reported applying the first harness review: termination errors feed the receipt, the cgroup must be empty before deleting files, cleanups are attempted independently, and serial reads/output are bounded. Live tests of the updated revision remain required. Before adding restore, separate immutable checkpoint/mapped-memory retention from disposable jail cleanup; never remove memory backing files merely because a logical checkpoint was consumed. Validate guest-response version, request ID, success, exit code and exact output before crediting a handshake/exec gate.

### First swarm integration evidence

Root reported `go test ./...` passed inside the isolated VM with Go 1.22.2. A statically built Go guest agent then booted through jailer and completed real vsock readiness plus bounded exec in run `m0-65806678b5ab40a4`, with cleanup recorded true. Treat this as parent-reported until linked exported receipts and exact commit are recorded in the tracker. This initial result was superseded by shutdown-corrected live evidence and merged PR #5; subsequent checkpoint/network progress is recorded below. Complete M0-04 acceptance remains open.

### Android kernel source provenance strategy

Prefer a separately built candidate rather than implying that an unlabelled CI binary's source has been recovered. First inspect the release-specific Firecracker build scripts and artifact metadata for the exact 6.1.155 source commit; if absent, record that provenance gap. Pin an explicit Amazon Linux `microvm-kernel-*` source tag/commit whose version matches its Firecracker configuration, apply a small recorded Android config delta, and build only in the bounded outer lab. Preserve the existing known-working Linux kernel and image as rollback inputs.

Do not combine the existing 6.1.155 binary hash with the current v1.16 config, which identifies 6.1.167 Amazon Linux: these are different inputs. A new source/config pair needs a new artifact manifest entry and fresh Linux boot/vsock/block smoke before ReDroid. Retrieve only tags/config/build metadata first; agree the exact source/config/compiler and estimate source/build disk footprint before downloading the tree or compiling. If no supported source pair can be resolved, use a pinned upstream LTS candidate with explicitly experimental Firecracker compatibility and qualify it from zero instead of claiming upstream validation.

Concrete source candidate resolved via official GitHub API: Amazon Linux tag `microvm-kernel-6.1.167-27.319.amzn2023` has annotated tag object `3c84d1700e70783ed03eb384752c1460a9dd902f`, resolving to commit `b0247852c90459c6b671d5f8305e091a01896677`. This matches the version string in Firecracker v1.16's `resources/guest_configs/microvm-kernel-ci-x86_64-6.1.config`; it does not establish that the existing 6.1.155 CI artifact was built from that source. The release's [rebuild script](https://github.com/firecracker-microvm/firecracker/blob/v1.16.0/resources/rebuild.sh) dynamically chooses the newest matching tag, so use the resolved commit explicitly instead of invoking that moving selection unchanged. The inspected v1.16 tree had no entries under `resources/patches/`; verify again against the exact release commit when materializing inputs.

Next source-only commands for the designated builder are `git init` in a new project-owned kernel directory, add the official Amazon Linux remote, fetch the named tag with `--depth=1`, verify `git rev-parse FETCH_HEAD^{commit}` equals the recorded commit, and checkout detached. Fetch the release-specific config separately and record its SHA-256 before applying an Android delta. Build with bounded parallelism (initially `make -j2 vmlinux`) and an explicit timeout inside the outer VM after disk admission; no build has been started by the coordinator.

### Current coordinator handoff

Guest worker fixed SIGTERM handling so shutdown cancels active command groups and waits for workers; root must bind final test/live receipts to the rebuilt binary, superseding run `m0-65806678b5ab40a4` for the latest revision. Android source preparation now selects matching pinned Amazon Linux 6.1.167 plus Firecracker1.16 config rather than the upstream6.1.155 alternative. The bounded [candidate build](architecture/android-kernel-candidate.md) is prepared with two jobs, cgroup CPU/RAM/pid caps, timeouts and disk admission. Only `bash -n` has run; root review and isolated execution remain next.

Root reports PR #5 merged at `fd1d648`, with final guest shutdown fix passing unit/race/vet and jailed vsock in `m0-8492edea963246d3`; exported receipt supersedes the initial agent integration run. Next branch is `feat/m0-checkpoint-network`. Root is preparing isolated guest dependencies and the bounded Android candidate build (2 CPU, 8GiB, no swap, one-hour service cap); build completion is not yet reported. Coordinator researched a 4GiB Ubuntu Base + package-managed Docker inner rootfs and daemonless Skopeo offline archive route; details and remaining verification are in the Android candidate document. No coordinator remote mutation or image acquisition occurred.

Root reported the first idle full checkpoint/restore passed (`ck-9644b80b300d`), with source reaped, preserved boot identity/both disk markers and cleanup. [Scoped report](reports/m0-idle-checkpoint-2026-11-06.md). Kernel candidate is still compiling. Networking requires an explicit isolated-VM IPv4-forwarding baseline with all affected conf scalars preserved; no parent forwarding change is authorized. Next checkpoint acceptance: exported hash-bound receipt, corruption negatives, then active process/data and counted-cycle evidence.

Android kernel build exited0 in5m58s. Root then observed Linux boot/vsock/block and isolation pass in `m0-f5d6208e55f44bcc`, candidate kernel SHA-256 `f585d4bf80d5e70d3edc060ba1888d4c42e8893ab9f5d5b02b73d3fb826231e0`; [receipt](reports/evidence/m0-android/kernel-linux-smoke.json). This qualifies only that Linux smoke, not ReDroid. Extended checkpoint `ck-9f44a7b389a1` preserved a running process counter and rejected eight corrupt copies. Next work: bounded rootfs build, first inner Docker startup/offline import, then Android readiness/display.

Network final run `m0-37a488a225df4c41` passed DNS/HTTP and counter-backed private/metadata/gateway denials; the earlier route-order failure is retained. [Report](reports/m0-restricted-network-2026-11-06.md). Root started100checkpoint cycles; do not start other disk/network mutations until that run completes. Rootfs and daemonless image helpers are prepared for subsequent reviewed execution; no coordinator remote operation occurred.

Counted Linux checkpoint experiment completed100/100 in280.657642s, `cycles-3757170da2f6`; [export and measured percentiles](reports/m0-idle-checkpoint-2026-11-06.md). Cleanup inventories remained empty. Root may now proceed with the prepared acquisition/rootfs builders after review and current resource admission. M0-09 remains in progress for original hardware and broader workload qualification; do not mark the entire milestone complete.

Storage and cold-boot guest clock experiments passed with exported [scoped report](reports/m0-storage-clock-2026-11-06.md); relevant Go unit/race/vet checks passed. The100-cycle receipts bind the earlier binary, while the new clock capability has separate cold-boot evidence. Next guest gate: invoke clock correction after actual restore and check guest session/process behavior; do not infer it from cold boot.

Rootfs candidate `candidate-FcK1wftP` built in53s with Ubuntu checksum signature verified; daemonless archive `redroid14-xdD3tSBc` passed manifest/config validation. Root started a bounded600s inner-guest systemd/Docker/import smoke; Android readiness is not yet reported. Post-restore clock correction passed once in `ck-eb46ecbc9451`; [clock report](reports/m0-storage-clock-2026-11-06.md) supersedes the cold-only limitation while retaining100-cycle binary distinction.

First Android rootfs guest startup stalled on systemd device units; root diagnosed missing udev from the minimal package set. Coordinator added explicit `udev` to the builder and passed shell syntax validation. Root retains the failed attempt and will rebuild a separate candidate. A successful filesystem build still does not establish guest startup.

Root rebuilt with udev (`candidate-asdNVE5k`) and is testing systemd/Docker/import. A future builder revision now includes explicit `adb`; root will materialize it only after the current prerequisite phase passes. Do not claim ADB/rendering evidence from the Docker-only phase. Kernel remains Linux-smoke-qualified, Android runtime qualification still pending.

Root found missing nftables IPv6/inet families in the first Android kernel candidate. The builder now explicitly enables/asserts `NF_TABLES`, `NF_TABLES_IPV6`, `NF_TABLES_INET`; root will build a new candidate while preparing the adb-enabled rootfs. Existing artifact hashes/evidence remain unchanged. No firewall acceptance is weakened.

Root reports new nftables-complete kernel build `candidate-2MYjkvxR` and adb-enabled rootfs `candidate-S9a2cuv2` are running. The udev issue is resolved; Docker service now starts, but two default-phase attempts hit bounded `docker info` probing rather than completing acceptance. The adapter worker is adding response diagnostics/minimal-field queries and bounded retries. Preserve failed receipts and distinguish output truncation, command timeout and daemon readiness before crediting Docker/import. Android readiness remains open.

Peer source review now documents [pinned checkpoint I/O behavior](architecture/checkpoint-io-drain.md): pausing vCPUs alone is not a complete I/O boundary; snapshot preparation attempts drain/flush but can log failures without propagating them. Existing idle/sync/counter evidence therefore remains scoped. Before active-writer qualification, explicitly select the intended block cache mode, quiesce the workload, freeze all writable guest filesystems, check host fsync outcomes and capture every disk generation. Failure injection and crash recovery remain required.

Latest nftables-complete kernel `candidate-2MYjkvxR` built and passed Linux smoke `m0-dbb0002b3ef74b93`, SHA-256 `19d685f5d909939b8ece6716b460847dff755c10bd1d70068169d4a54df56f5f`. ADB rootfs `candidate-S9a2cuv2` built in37.948s. Default Android phase `android-52f3dcf509cd` passed Docker/data/state paths but timed out at180s during image import; root started a new full attempt with600s bounded import progress and no concurrent builds. [Candidate evidence](architecture/android-kernel-candidate.md). Documentation is frozen for root incremental draft PR review until the next result arrives. Android readiness and original M0 hardware gates remain open.

Offline cache preparation passed `android-1a581a4278cd`: systemd/Docker/overlay2/cgroupv2/data-path checks and exact image import,383.625s import/402.067s total, cleanup true. The matching read-only root/data cache is `candidate-importedbbad07fcc4a9`; no Android workload was requested in that run. Full cached Android now runs under480s with logging/ADB-wait fixes. [Verified preparation receipt](reports/evidence/m0-android/android-1a581a4278cd.json). Next gate remains actual boot_completed/Binder/ADB/display, followed by Android state/cycle qualification.

Cached Android `android-40a2d3535221` reached boot_completed1, Binder checks and720×1280 geometry but failed the service-owned loopback ADB listener; cleanup passed. Root diagnosed missing pressure interfaces with PSI compiled but default-disabled and is testing guest `psi=1` plus explicit pressure/LMKD health and ADB diagnostics. [Partial-result receipt](reports/evidence/m0-android/android-40a2d3535221.json). Credit boot/Binder/geometry only; real ADB/screenshot/input and Android snapshot/cycles remain open. Parent preservation recheck passed8containers/55services/firewall.

First full Android smoke passed `android-7411828a221f` in141.431707s with cleanup true: boot_completed1, Binder, pressure some/full, LMKD, real ADB and valid720×1280PNG. [Receipt/image/visual-review links](architecture/android-kernel-candidate.md). M0-06 first-profile acceptance is complete; next concrete Android work is input/app-persistence followed by coordinated checkpoint and counted cycles. Original hardware and broader M0 gates remain open. Documentation frozen again for PR6 final review/commit.

PR6 merged at `f16f4b437f4394e11e895a782c2e63662211d2b9` after final-head `ffb87a4` review. Root now integrates M1 durable operations/migrations on `feat/m1-durable-operations` with Go1.27.3/pgx5.11.0. Current acceptance: tidy dependencies, repeat combined unit/realPG/race/vet checks on final revision, code review and focused PR. SDK decision no longer relies on old Go1.22 limitation. Original M0 gate remains open; no release/deployment claim.

M1 combined final-source validation passed after tidy/gofmt: `go test -p 2 ./...`, `go test -p 2 -race -tags integration -count=1 ./...`, `go vet -tags integration ./...`; realPG operation race3.340s/migration race1.737s. pgx5.11.0 direct/go.sum fixed. Documentation frozen for root commit/review; exact reviewed revision and PR remain next. No production/host-agent enrollment claim.
