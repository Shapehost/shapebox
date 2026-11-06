# Open-source Firecracker orchestrator: implementation plan

Date: 6 November 2026  
Status: proposed architecture and implementation roadmap; no infrastructure has been provisioned.  
Working command prefix: `vmctl`, used illustratively; project name remains open.

## 1. Product and scope

Build a fully self-hosted, open-source platform that lets an operator install a control plane with a dashboard, enroll dedicated Linux servers, and provision isolated Linux and Android environments on those servers. A user can create a machine, open a browser terminal or desktop, install software, retain data, take disk snapshots, fork a machine, and suspend/resume a running session.

The host installer turns an already installed, supported Linux server into a Firecracker compute node. It does not install an operating system on an unbooted server. PXE, provider APIs and BMC provisioning can become a separate later integration.

Initial supported profile:

- x86_64 dedicated servers with Intel VT-x or AMD-V, functional `/dev/kvm`, local SSD/NVMe, and cgroups v2.
- Ubuntu Server 24.04 LTS as the first host distribution, subject to qualification of the exact host kernel and Firecracker release. Pin the tested combination; do not promise that every kernel package is compatible.
- One control-plane instance, PostgreSQL, and S3-compatible object storage. Local storage-only mode is available for development and explicitly lacks off-host recovery.
- Multiple compute nodes, projects, users, role-based permissions and quotas.
- Linux server and desktop images; Android 14 x86_64 as the first Android qualification target.
- One Android instance inside each Android microVM. Software graphics initially.
- No Kubernetes dependency and no requirement for a paid cloud service.

Exclude from the first stable release: Windows, GPU passthrough, transparent live migration, arbitrary cross-CPU RAM restore, ARM translation, Google Play services, arbitrary uploaded Firecracker memory snapshots, and automatic failover without verified fencing. ARM64 hosts and additional Android versions require separate qualification.

Propose Apache-2.0 for original project code. Preserve upstream licenses and notices for distributed binaries, images and browser libraries; the distribution needs an SBOM and an image-source publication process. Core orchestration, host enrollment, snapshots and browser access should all be available in the open-source edition.

## 2. Language and dependency decisions

### Recommendation: Go for all backend components

| Consideration | Go | Rust | Decision |
|---|---|---|---|
| APIs, controllers and concurrent network services | Straightforward implementation and operational tooling | Strong option with more ownership and async complexity | Go |
| Linux process and host management | Suitable syscall and process APIs | Excellent low-level control | Go is sufficient |
| Guest and host deployment | Simple binary distribution | Simple binary distribution | Both suitable |
| Memory use and allocation control | GC requires measurement and bounded buffers | More precise control | Optimize Go only after profiling |
| VM execution performance | Firecracker/KVM executes the workload | Firecracker/KVM executes the workload | Language does not directly make the VM faster |
| Small-team delivery | One language across services and CLI | Adds value if the team is already strongest in Rust | Default to Go |

Firecracker itself remains the upstream Rust VMM. Do not fork or rewrite it for this product. Keep its integration behind a narrow internal `VMM` interface. The [official Go SDK](https://github.com/firecracker-microvm/firecracker-go-sdk) exists, but its documentation notes feature gaps: compare it against the pinned Firecracker API during the first milestone. Use a small typed HTTP client over a Unix socket for missing operations, or for the whole adapter if that is simpler. Avoid inheriting an SDK's lifecycle abstraction if it conflicts with our reconciliation model.

Recommended dependencies:

- Go standard HTTP server with a small router; PostgreSQL with `pgx` and generated queries via `sqlc`.
- gRPC/protobuf for authenticated host control; versioned public REST/OpenAPI for clients.
- React, TypeScript and Vite for the dashboard, embedded as static assets in the control-plane binary.
- xterm.js for terminal rendering; noVNC for desktop rendering.
- PostgreSQL-backed durable jobs and transactional outbox initially. No Redis, Kafka or NATS requirement for the first release.
- S3-compatible storage through a supported Go SDK and a tested object-storage contract. Multipart upload, checksums, deletion and restore behavior must be tested against supported providers.
- Prometheus-compatible metrics and OpenTelemetry tracing; structured logs without terminal payloads or credentials by default.

Rust remains an option for a demonstrated hot spot such as a specialized snapshot data path. Introduce it only when benchmarks justify another language. Stream file transfers with bounded buffers; neither backend should load an entire VM image or RAM dump into its own heap.

## 3. System architecture

```mermaid
flowchart TB
  B[Browser dashboard] --> E[HTTPS entry point]
  C[CLI and API clients] --> E
  E --> API[Control API and authorization]
  E --> GW[Session and preview gateway]
  API --> DB[(PostgreSQL)]
  API --> CTRL[Controllers and scheduler]
  CTRL --> DB
  CTRL <--> H[Host agent: outbound mTLS control channel]
  GW <--> T[Separate host data tunnels]
  H --> P[Privileged local helper]
  P --> FC[Firecracker + jailer + KVM]
  FC --> L[Linux guest agent over vsock]
  L --> DESK[Linux desktop and terminal]
  L --> AND[Android container and ADB]
  H --> NVME[(Local VM disks and checkpoints)]
  H <--> OBJ[(S3-compatible image and snapshot storage)]
  T <--> L
```

The control plane owns desired state, permissions and scheduling. Each host agent owns local execution and reports observed state. The guest agent provides in-VM execution and readiness, but is not trusted as a security boundary: a tenant with root can replace it or falsify its reports.

Deploy the API, controllers and gateway in one binary for the first release, with separate internal modules. Allow `--role=api`, `--role=controller` and `--role=gateway` later without changing APIs. High-bandwidth sessions must use separate connections and resource pools from lifecycle control, even when the processes share a binary.

### Components

| Component | Responsibilities | Trust boundary |
|---|---|---|
| Control plane | Authentication, API, dashboard, scheduling, operations, quotas, audit | Controls the cluster |
| Host agent | Desired-state reconciliation, downloads/uploads, runtime inventory, metrics, session relay | Authenticates as one node |
| Local privileged helper | Namespaces, TAPs, firewall rules, jailer launch, cgroups, constrained storage operations | Root on its host |
| Guest agent | PTYs, exec, files, readiness, quiesce/resume hooks, desktop and Android health | Tenant-controlled guest |
| Session gateway | Authorize and relay terminal, desktop, SSH and preview traffic | Can reach only assigned session targets |
| Image builder | Produce versioned kernels and disks, tests, signatures and manifests | Trusted release pipeline |

Use one host-agent binary with separate agent/helper modes if practical. The helper listens only on a protected Unix socket, checks peer credentials and accepts structured operations. It never accepts arbitrary host shell commands or arbitrary host paths from API clients. Initial provisioning is a separate root operation, not a remotely exposed maintenance shell.

## 4. Installation and dedicated-server onboarding

### Control-plane installation

Ship signed release archives, checksums, a container image, a systemd installer and a development Compose bundle. Production can use systemd plus managed PostgreSQL/object storage, or the documented container deployment. A development all-in-one install is not an HA deployment.

The setup wizard collects the dashboard hostname, TLS configuration, database connection, object-storage location and initial administrator setup. Use a single-use bootstrap mechanism. OIDC should be supported for operator environments; include a documented local authentication/recovery path for standalone installations. Secrets are passed through protected files/stdin, not logged command arguments.

Illustrative future CLI:

```text
vmctl server install --config /etc/vmctl/server.yaml
vmctl node enrollment create --pool default --expires-in 10m
```

### Host onboarding

1. An administrator creates a one-use enrollment ticket scoped to one pool and a short expiry.
2. On the dedicated server, run the signed installer in preflight mode. Feed the ticket using protected stdin or a root-readable file.
3. Preflight checks OS, kernel, CPU features, KVM access, architecture, cgroups, free memory, free disk, filesystem/reflink support, DNS, clock synchronization, outbound TLS and conflicting networking/storage configuration.
4. Display an explicit provisioning plan: packages, services, directories, forwarding settings and firewall changes. Refuse unknown storage layouts by default.
5. Install the pinned Firecracker and matching jailer, host agent/helper, systemd units, managed networking rules and storage directories.
6. The agent generates its own key pair. The control plane validates the ticket and issues a short-lived node certificate. Pin the enrollment CA or its fingerprint; rotate certificates before expiry.
7. Run an isolated smoke-test microVM: boot, guest handshake, block I/O, DNS/egress, isolation, resource limits, stop and cleanup.
8. Report capabilities and the tested compatibility fingerprint. The node becomes `Ready` only after all required tests pass.

Illustrative future CLI:

```text
vmctl node install --preflight --config /root/node.yaml
vmctl node install --apply --config /root/node.yaml --enrollment-file /root/enrollment
vmctl node doctor
```

An already mounted suitable filesystem can be used without formatting. Preparing a new dedicated data device is a separate explicit operation referencing its stable device ID and confirming its contents can be erased. The installer must never infer that an unmounted disk is disposable. Keep provisioning idempotent, journal changes and preserve unrelated firewall rules, SSH configuration and network interfaces. A required reboot is reported as `NeedsReboot`; the node is not schedulable beforehand.

The agent establishes outbound mTLS connections to the control plane/gateway. No publicly reachable host-management API is required. Object storage is reached directly by the host using short-lived scoped access. A compromised node must not be able to list or retrieve every tenant's snapshot.

Node states: `Enrolling`, `Provisioning`, `NeedsReboot`, `Validating`, `Ready`, `Cordoned`, `Draining`, `Offline`, `Quarantined`, `Retired`.

## 5. State management, scheduling and operations

Store desired state separately from observed state. API requests create durable operations and return `202 Accepted` with an operation ID. Controllers repeatedly reconcile until the requested outcome is achieved or an actionable error is recorded.

Important tables:

- `users`, `identities`, `projects`, `project_members`, `api_keys`, `quotas`.
- `nodes`, `node_capabilities`, `node_certificates`, `node_pools`.
- `machines`, `machine_assignments`, `resource_reservations`, `volumes`.
- `templates`, `template_versions`, `artifacts`, `snapshots`, `snapshot_manifests`.
- `operations`, `operation_steps`, `outbox_events`, `audit_events`.
- `sessions`, `preview_routes`, `usage_intervals`.

Every mutating request has an idempotency key scoped by project and action. Every machine has a monotonic generation. Every node command carries the machine generation, assignment identity and command ID. Stale commands are rejected. Agents maintain a durable local journal and rediscover existing Firecracker processes and their sockets after restart.

Scheduling filters, in order:

1. Node health, maintenance status and authorization/pool constraints.
2. Architecture and template capabilities.
3. RAM-checkpoint compatibility when resuming.
4. Memory, CPU, local disk, snapshot headroom and resource reservations.
5. Disk locality and template cache availability.
6. Load distribution and operator preferences.

Reserve capacity in a database transaction before dispatch. The host checks local capacity again before accepting a launch. Expired reservations can be released only after reconciling whether a runtime was actually created. Do not place based solely on current CPU utilization or free RAM.

First release: reserve guest memory plus a measured per-VM overhead allowance; no memory overcommit. Default CPU allocation is conservative and exposes whether a vCPU is shared or dedicated. CPU overcommit is an operator setting introduced only after workload testing. Reserve disk space for checkpoint creation, copy-on-write growth and uploads. A paused-in-memory VM still consumes its RAM reservation.

Example planning calculation: a 128 GiB host reserving 16 GiB for the OS, agents and cache leaves 112 GiB. At 8 GiB per guest, 14 is only a theoretical RAM upper bound before per-VM overhead and checkpoint working memory. CPU, Android rendering and storage may impose a much lower usable count. Measure density; do not advertise this arithmetic as supported capacity.

## 6. Machine lifecycle and precise semantics

| Action | Guest processes | Guest RAM on host | Disk behavior | Product behavior |
|---|---|---|---|---|
| Create/start | Fresh boot | Allocated | Writable root/data images | Ready after guest checks |
| Pause in memory | Frozen | Still reserved/resident | Retained | Fast temporary pause; host-affine |
| Suspend | Preserved in checkpoint | Released after VMM exits | Matching disk generation retained | Default user-facing Pause |
| Resume | Continue checkpoint | Reallocated | Restore matching checkpoint disks | Reconnect sessions |
| Stop | End | Released | Retained | Next start is a cold boot |
| Disk snapshot | Not included | Unchanged after operation | Immutable copy | Backup/template/fork source |
| Fork | Fresh processes | New allocation | Independent writable clones | New machine identity |
| Delete | End | Released | Retire machine-owned data | Separate snapshot retention |

Use unambiguous API names: `pause-in-memory`, `suspend`, `resume`, `stop`. The dashboard's main Pause action can mean suspend, but its tooltip must explain that state is checkpointed and connections will reconnect. Avoid showing a RAM-only pause as if it released host resources.

Suggested stable states: `Stopped`, `Running`, `PausedInMemory`, `Suspended`, `Unknown`, `Error`, `Deleted`. Transitional state and operation progress are separate: preparing disks, booting, quiescing, checkpointing, uploading, resuming and deleting.

Track durability separately: `local-only`, `uploading`, `durable`, `failed`. A successful local suspend does not imply survival of host loss. Display this distinction in the dashboard. An optional `durability=remote` operation waits for complete verified off-host storage before it reports full success.

No silent fallback from resume to cold boot. If RAM restore is incompatible or corrupt, present an explicit cold-boot recovery operation explaining that running processes will be lost. Disk-only recovery also needs a defined consistency level.

## 7. Host isolation and networking

Run Firecracker through its matching jailer, with an individual unprivileged UID/GID allocation, protected control socket, filesystem jail, seccomp and cgroups v2. The host agent creates the network namespace and TAP plumbing. Follow and test the upstream [production-host guidance](https://github.com/firecracker-microvm/firecracker/blob/main/docs/prod-host-setup.md) and [jailer integration requirements](https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md) for the selected release; the jailer does not implement the orchestrator's lifecycle or cleanup.

Each VM gets a network namespace, TAP interface, isolated point-to-point subnet and explicit egress rules. Allocate address space from non-overlapping node pools. Start with outbound NAT and an authenticated ingress gateway. Direct inter-VM connectivity is denied by default; project networks are a later explicit capability.

Block guest access to node management, control-plane internal networks, cloud metadata endpoints, loopback/link-local services and other tenants. Apply equivalent IPv6 rules or disable guest IPv6 until supported. Enforce source anti-spoofing, DNS policy, bandwidth limits and connection limits. Manage a dedicated nftables table so installation does not replace an operator's unrelated firewall.

Expose web applications through a separate preview domain, e.g. dashboard at `dashboard.example.com` and untrusted previews at `*.vm.example.net`. Use a separate registrable domain to isolate cookies and browser content. Previews are private by default. Route by machine ID and declared port, never by a user-supplied arbitrary host URL. Enforce authorization again when a stream attaches.

No public Firecracker socket, Docker socket, VNC port or ADB port. Optional direct SSH access should use a gateway with short-lived certificates in a later milestone. The first CLI can tunnel terminal/exec through the API without exposing SSH on every node.

## 8. Linux templates and guest agent

Provide two initial Linux templates: `linux-minimal` and `linux-desktop`. Both have a versioned guest kernel, ext4 root disk, writable ext4 data disk, init/systemd and a minimal guest agent. The desktop adds Xfce, a virtual X display, a VNC server and a browser. A virtual display works without an emulated GPU.

Use immutable template versions addressed by digest. Each machine receives its own writable root image and data image; never share a writable template image. Put home/workspace data under `/data`. Decide explicitly where Docker image/layer data lives; for the development template use a documented directory under `/data` with separate quota visibility.

Guest agent protocol over virtio-vsock:

- Initial handshake and readiness capabilities.
- Execute argv with explicit user, environment, working directory and timeout.
- PTY creation, resize, reconnect and termination.
- File streaming with bounded sizes and guest-side path access checks.
- Guest shutdown, flush/quiesce hooks, freeze/thaw where supported, and resume recovery.
- Desktop readiness, screenshots and input through an optional service.
- Android readiness and constrained ADB operations through an optional service.

The host derives identity from the assigned vsock endpoint and machine generation, not from a machine ID claimed by the guest. Guest-agent privileges do not grant host privileges. Never mount tenant-controlled filesystems directly on the host for browsing; use the guest agent or an isolated helper VM. Treat uploaded images and browser/terminal content as hostile input.

On a forked disk image, a first-boot gate generates a new OS machine ID, hostname, SSH host keys and platform credentials before tenant services start. Preserve user application data as documented. Platform identity reset cannot automatically sanitize every application's saved login, random seed or embedded credential; forks remain within the same project by default.

Template pipeline: build in an isolated builder, produce source manifests and SBOM, test boot and lifecycle, scan dependencies, sign the output manifest, upload artifacts, then promote a version to a channel. Hosts verify signatures and hashes before use. Channel updates do not mutate running VMs or old snapshots.

## 9. Storage and disk snapshots

### Local data layout

Use raw sparse disk images on an XFS filesystem with reflink enabled as the first production storage backend. Qualify the exact filesystem/kernel combination, disk-growth accounting and failure behavior in the initial storage spike. Use reflink clones only within the same filesystem. Ordinary full copies can support development, with visibly slower operations and their own capacity reservation.

Firecracker integration should receive raw block images. Do not design this backend around a QEMU-style qcow2 backing chain. Keep the storage interface narrow so a later backend can use thin provisioning without changing the public machine model.

Illustrative layout:

```text
/var/lib/vmctl/
  templates/<digest>/
  machines/<machine-id>/<generation>/root.ext4
  machines/<machine-id>/<generation>/data.ext4
  checkpoints/<checkpoint-id>/manifest.json
  checkpoints/<checkpoint-id>/memory.bin
  checkpoints/<checkpoint-id>/state.bin
  checkpoints/<checkpoint-id>/root.ext4
  checkpoints/<checkpoint-id>/data.ext4
  staging/<operation-id>/
  journal/
```

Paths exposed inside each jail must be deterministic. Immutable template and checkpoint files have read-only ownership/mode policies; writable machine files are distinct clones. Never modify a checkpoint file to restore a VM. Garbage collection accounts for running VM references, not just database snapshot rows.

### Disk snapshot contract

Expose consistency explicitly:

- `offline`: guest stopped cleanly; preferred initial implementation.
- `filesystem`: filesystems quiesced and flushed; not a promise of database application consistency.
- `application`: configured application-specific hooks completed successfully, then filesystem consistency steps completed.
- `crash`: coordinated disk capture with crash-recovery semantics; shown explicitly when supported.

The first alpha supports offline snapshots. Live disk snapshots ship only after block-I/O draining and multi-disk consistency have passed failure tests. Freezing vCPUs alone is insufficient because I/O already submitted to the host may still be in flight. Reflink is a storage-copy mechanism, not a complete consistency protocol.

Live snapshot implementation must flush guest state, stop writes to every included volume, drain outstanding I/O with a mechanism verified for the pinned Firecracker release, and copy all disks while those guarantees remain in force. Hooks are structured, template-defined operations with deadlines. Any frozen guest must have a tested recovery/thaw path on success, cancellation and controller loss. Application hooks cannot promise consistency of external databases.

Snapshot sequence:

1. Acquire the per-machine operation lock and reserve storage headroom.
2. Verify the requested consistency mode is available; fail rather than silently downgrade it.
3. Quiesce/freeze or stop the guest as required; coordinate all attached writable disks.
4. Create immutable reflink disk copies and a manifest in a staging directory.
5. Flush metadata and atomically publish the local manifest; release the guest as appropriate.
6. Upload immutable blobs, verify checksums, and publish the remote manifest last.
7. Mark off-host durability only when every referenced artifact is available and verified.

For the first release, use full logical snapshots packaged with sparse-file awareness and compression. The storage stream must preserve zero extents on reconstruction. Reflink makes local copies cheap but does not make object-store uploads incremental. Add block chunking/deduplication later if measurements show transfer costs justify it. Never deduplicate across tenants in the first version.

Deletion tombstones metadata and schedules garbage collection. A grace interval, reference checks and active-transfer references prevent removal of images still used by VMs or snapshots. Concurrent restore/delete and interrupted multipart uploads require explicit tests.

### Fork semantics

Fork creates fresh writable disks from a disk snapshot, allocates a new machine identity and cold boots. It does not clone RAM. Same-host forks use reflink; other hosts download durable artifacts. Keep both source consistency and included data visible to the user. User-managed credentials stored on disk are copied; cross-project sharing requires an explicit sanitized-image workflow.

## 10. Suspend and resume

The [Firecracker snapshot documentation](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md) is the upstream reference. Its RAM/device snapshots require separately managed disk backing files; restore can reset connections, and host compatibility is constrained. The following is our proposed transaction protocol, not functionality Firecracker provides as a complete service.

### Suspend transaction

1. Serialize against stop, resize, snapshot, fork and deletion. Change operation state to `Suspending` and prevent new tenant commands from attaching.
2. Verify checkpoint disk capacity, runtime version and guest profile. Record the exact source generation and runtime identity in the local journal.
3. Run required guest hooks. For a full execution checkpoint, guest memory and disks are captured together; filesystem freezing is optional when supported and requires a reliable post-restore thaw path. Application hooks are required only for application consistency claims.
4. Pause Firecracker vCPUs and create a **full** memory/device snapshot. Use the selected release's documented synchronization behavior and confirm in-flight disk I/O has drained.
5. While still paused, clone all disk files into the same checkpoint generation. No external writer may modify the disks.
6. Write a manifest containing hashes, lengths, disk order, device layout, machine identity, resource sizes, kernel/root image digests, Firecracker/jailer versions and compatibility fingerprint. Fsync files and directories and commit the manifest atomically.
7. Record a committed local checkpoint. Terminate the original Firecracker process and verify that its PID/cgroup has exited before releasing RAM or allowing another runtime to resume this machine.
8. Mark the machine `Suspended`, `durability=local-only`. Upload immutable checkpoint artifacts asynchronously or wait when remote durability was requested.
9. Publish the remote manifest last and mark `durable`. Keep local copies subject to retention and active references.

If checkpoint creation fails before commit, discard staging data and resume the original runtime when safe; surface failures of recovery. If it fails after commit, reconcile journal/runtime facts before deciding whether to terminate or resume. A control-plane retry must never create a second active instance.

### Resume transaction

1. Resolve the checkpoint and enforce exclusive ownership. Never infer that the old host is dead merely because it stopped responding.
2. Select the original host or a host in the exact tested compatibility class. Reserve RAM, CPU and disk space.
3. Materialize and authenticate all artifacts. Recreate jailed disk paths, network devices and vsock plumbing; make writable disk clones for the new execution generation.
4. Start the pinned Firecracker version, restore memory/device state while paused, and reconnect host-side metrics and log handling.
5. Resume the guest. Re-establish vsock sessions, run required recovery hooks, synchronize wall clock and verify Linux/Android readiness.
6. Restore browser routing and issue fresh access sessions. Connections are expected to reconnect; arbitrary pre-suspend TCP sessions are not guaranteed to survive.
7. Mark `Running` only after readiness. Track the checkpoint as consumed for execution, while retaining any memory file still backing the restored VM.

A restored VM can map its memory snapshot file. That file must remain immutable and retained for the lifetime of that mapping. Garbage collection must pin it even after the logical checkpoint is consumed or the user deletes a visible snapshot entry.

### Compatibility and rollback policy

Maintain a fingerprint including CPU vendor/model/features and template, architecture, host kernel, microcode qualification, Firecracker format/version, guest kernel, vCPU/RAM and device configuration. Initially support same-host resume on the unchanged validated stack. Cross-host resume is enabled only for explicitly tested matching pools. A CPU template alone is not a universal portability guarantee.

Host upgrades must identify suspended checkpoints that still depend on the old stack. Resume and cold-stop affected VMs before an incompatible upgrade, or retain a qualified compatible host pool. Keeping an old Firecracker binary alone does not undo a host-kernel change. Resizing a suspended VM requires resuming and stopping it first; live resize is outside initial scope.

A full checkpoint is single-use for continued execution. Replaying an older checkpoint after the guest has already continued is rollback, which can repeat application identifiers, tokens and side effects. Do not implement replay or memory-based forks as a routine retry. If a restore outcome is ambiguous, investigate and fence the previous runtime before proceeding; uncertainty may require operator recovery.

Use full memory snapshots first. Differential snapshots and userfaultfd-based remote paging are later research work. The current upstream documentation labels diff snapshots as developer preview. Do not base first-release reliability or latency commitments on them.

### Auto-suspend

Use explicit idle policies: active user commands, user terminal input, application activity and optional workload keepalive leases. A passive viewer or background health probe should not automatically keep a machine alive forever. Provide a maximum runtime policy independently.

User-suspended machines remain asleep until explicitly resumed. Idle-suspended machines may wake on an authenticated terminal or private preview request, with concurrent wake requests coalesced into one operation. Resume can fail for lack of capacity; suspended machines do not hold a guaranteed RAM reservation unless the operator enables a reserved-capacity policy.

## 11. Android template

Use ReDroid inside the Linux guest, isolated from other tenants by the surrounding Firecracker VM. ReDroid shares the guest kernel. A privileged container, if required by the tested image, is privileged within the tenant's VM; it must never run as a privileged container on the hypervisor host.

The [ReDroid project](https://github.com/remote-android/redroid-doc) provides containerized Android and software-rendering configuration. Its [kernel requirements](https://github.com/remote-android/redroid-doc/blob/master/deploy/README.md) guide the guest kernel build. Pin an image digest and validate Binder/binderfs, memory-sharing interfaces and the particular image's DMA-buffer requirements. Do not depend on a floating `latest` tag.

Template layout:

```text
Firecracker VM
  Linux guest kernel with Android-required features
  systemd and vmctl guest agent
  container runtime
    Android container, initially Android 14 x86_64
    persistent Android user data -> /data/android
  local-only ADB endpoint
  optional Xfce + scrcpy + VNC desktop
```

Keep the Android container filesystem/layers on a documented root or data volume. `/data/android` must be included in every full-machine disk snapshot. Validate that the image contains no additional writable mounts outside the snapshot set. All guest storage required for execution must be represented in the checkpoint manifest.

Readiness has separate stages: Linux booted, guest agent connected, container started, Android reports `sys.boot_completed=1`, ADB responds and display is available. A Linux-ready machine is not yet an Android-ready device.

Product actions: upload APK, install/uninstall package, launch activity, tap/swipe/type, screenshot, bounded logcat, screen size/orientation, and authorized ADB tunnel. API calls carry a device ID and have timeouts. Raw ADB access is a stronger permission than viewing a screen; keep it private and session-scoped.

Initial browser viewer: scrcpy presents Android on the VM desktop, streamed through VNC/noVNC. This is simpler than building a native browser video pipeline, but must be benchmarked because Android software rendering, video decoding and VNC encoding all consume CPU. A later direct Android video transport can use a browser-supported codec and WebRTC or WebCodecs after authentication, codec support, input mapping and backpressure are designed. Do not promise scrcpy itself is a drop-in browser client.

Initial compatibility policy:

- Explicit x86_64 native-app support; validate selected 64-bit Android image behavior.
- No guaranteed ARM translation, Play Store, Google services or Play Integrity compatibility.
- Software rendering and UI automation as the target workload; no gaming performance claims.
- Resume tests must include Android clock, ADB reconnection, Binder activity, SurfaceFlinger/display recovery and application state.
- Forked Android disks retain app data and potentially application/device identifiers. Reset platform machine identity separately; do not promise to reset all Android identifiers while also preserving every app's state.

A template version is promotable only after APK install, UI automation, app persistence, disk snapshot/fork and repeated suspend/resume pass. Evaluate ARM64 or Cuttlefish as separate future backends if app compatibility requirements exceed this design.

## 12. Browser, CLI and API access

### Browser terminal

Use [xterm.js](https://xtermjs.org/) for rendering. The path is browser WebSocket -> authenticated gateway -> dedicated host data stream -> guest-agent PTY. Support resize, stdout/stderr streaming, backpressure, disconnect and exit status. Persistent terminal processes and reconnect buffers belong in the guest/session service; a WebSocket alone does not preserve a shell across client disconnects.

Bound scrollback buffers and connection counts. Audit who opened a session, not shell contents by default. Disable risky terminal hyperlink/clipboard integrations unless deliberately enabled. Treat escape sequences and filenames as untrusted browser data.

### Linux and Android desktop

Use a guest VNC server with [noVNC](https://novnc.com/info.html), which supplies a browser client over WebSockets. Keep VNC reachable only through the guest/session path. Enforce view-only permissions at the gateway, not merely by hiding input controls in JavaScript.

Issue short-lived, single-purpose session tickets for one machine, one generation and one access mode. Redeem them once and bind to authenticated user/project. Avoid persistent bearer tokens in URLs and logs. Validate WebSocket origin, apply CSRF protections to session creation and close active streams on revocation, permission loss or machine deletion. A viewer must not inherit control rights from a previous session.

### Dashboard screens

- Overview: node health, capacity, running/suspended machines, storage/durability issues.
- Hosts: enrollment, provisioning progress, capabilities, pool, cordon/drain and upgrade prerequisites.
- Machines: template, size, owner/project, state, host, durability and last operation.
- Machine detail: terminal, desktop/Android, files, metrics, events, snapshots, previews and lifecycle controls.
- Templates: immutable versions, compatibility, release channels and validation status.
- Snapshots: source, consistency, local/remote durability, size, restore/fork and retention.
- Projects/users: permissions, quotas and API keys.
- Operations/audit: step-by-step progress, failures, cancellation eligibility and retry/recovery actions.

### Public API sketch

```text
POST   /v1/node-enrollments
GET    /v1/nodes
POST   /v1/nodes/{id}/cordon
POST   /v1/nodes/{id}/drain

POST   /v1/machines
GET    /v1/machines/{id}
POST   /v1/machines/{id}/start
POST   /v1/machines/{id}/stop
POST   /v1/machines/{id}/pause-in-memory
POST   /v1/machines/{id}/suspend
POST   /v1/machines/{id}/resume
POST   /v1/machines/{id}/snapshots
POST   /v1/machines/{id}/fork
POST   /v1/machines/{id}/sessions
POST   /v1/machines/{id}/exec
POST   /v1/machines/{id}/android/install
DELETE /v1/machines/{id}

GET    /v1/templates
GET    /v1/snapshots
GET    /v1/operations/{id}
GET    /v1/events
```

Use SSE for operation events, with durable event cursors and bounded retention. Binary terminal/desktop/file transport uses separate streams. Generate Go/TypeScript clients from the public API after contracts stabilize. API errors include a machine-readable code, retryability and operation reference, but never internal credentials or host paths.

## 13. Failure handling, fencing and durability

| Failure | Required behavior |
|---|---|
| Control plane restarts | Reconcile operations from PostgreSQL; existing VMs continue |
| Host agent restarts | Rediscover runtimes and sockets; replay journal safely; do not create duplicates |
| Host loses control-plane connectivity | Stop accepting new unverified assignments; existing workloads continue under the configured policy |
| Host appears offline | Mark its machines `Unknown`; do not automatically launch a second copy |
| Host loses power | Running RAM is lost; local disks may survive; recovery depends on verified storage state |
| Local-only suspended checkpoint is lost with its host | Report unavailable checkpoint; no claim of off-host recoverability |
| Durable suspended checkpoint loses its host | Resume only after fencing/retirement and on a compatible qualified host |
| Object storage is unavailable | Existing local VMs continue; durability-dependent operations fail or remain pending |
| Local storage fills | Reject new operations before writes fail; retain safe headroom for cleanup and critical journals |
| Guest agent fails | Show guest-not-ready; retain host-level power controls and serial console diagnostics |
| Restore checksum fails | Reject artifact; preserve diagnostics and original checkpoint; do not boot corrupted state |
| Database loses availability | Stop new scheduling/mutations; existing VM execution remains independent |

An assignment epoch in PostgreSQL prevents stale control commands but cannot prove a partitioned host has stopped executing a VM. This is especially important when running applications have external side effects. First release: no automatic cross-host failover of an ambiguous runtime. Operator-assisted recovery requires trusted evidence of power-off, runtime termination or infrastructure fencing. Later BMC/provider integrations can automate fencing and make limited failover safe.

Node draining starts by cordoning. Then enumerate machines and offer explicit choices: stop and move disk state, suspend and move to a compatible host, or wait. Check destination capacity and durability before shutdown. Do not claim live migration. An upgrade is blocked while a suspended checkpoint depends on a stack that the upgrade would invalidate.

Back up PostgreSQL, object storage and the key material needed to decrypt snapshots and issue/validate identities. Test restoring the control plane into a separate installation. Object storage containing VM disks is not a complete cluster backup without metadata and keys. State recovery objectives separately for running machines, locally suspended machines and remotely durable snapshots.

## 14. Security and operational requirements

Required before offering the platform to mutually untrusted tenants:

- Project authorization on every object and stream attachment, including nested volume/snapshot resources.
- Short-lived node identities, certificate rotation, enrollment replay protection and explicit node revocation.
- Limits on sessions, command output, exec duration, file-transfer buffers, snapshot concurrency and upload bandwidth.
- Firewall isolation verified from inside hostile test guests, including IPv6, spoofing and access to node services.
- Jailer, seccomp and cgroups active and verified after every provisioning/upgrade test.
- Snapshot authentication and encryption in transit and at rest. Memory snapshots can contain application secrets; treat them at least as sensitively as disks. A storage-only encryption configuration must state its trust assumptions; stronger deployments can use per-project envelope encryption with separately managed keys.
- No loading user-supplied opaque RAM/device checkpoints into the trusted host. Only checkpoints created and authenticated by this cluster are eligible. Image imports need a separate isolated validation/build workflow.
- Strong filesystem path handling, no symlink traversal into host resources, bounded parsers and no direct mounting of tenant disks on the host.
- Audit enrollment, permission changes, exec/session creation, lifecycle actions, snapshot access and deletion. Redact access tickets, API keys and guest environment secrets.
- Release signatures, component digests, SBOMs, supported-version policy and a documented vulnerability disclosure channel.

Host operators and cluster administrators are trusted: they can access VM storage and host memory. Do not describe this as confidential computing. A compromised host is a serious trust-boundary failure; short-lived storage grants limit further spread but do not protect workloads already running there.

Metrics should cover node allocatable/reserved/actual resources, VM readiness, operation latency by step, queue length, snapshot bytes and failures, local/durable checkpoint counts, filesystem free capacity, VMM exits, OOM events, session traffic and control/data tunnel health. Labels must avoid unbounded high-cardinality values in aggregate dashboards.

Logs need operation, machine, node and generation correlation. A diagnostic bundle should contain versions, kernel settings and redacted events, with tenant payloads excluded unless deliberately requested.

## 15. Repository and interfaces

Suggested monorepo:

```text
cmd/
  vmctl/                 # CLI
  controlplane/          # API, controllers, gateway roles
  host-agent/            # unprivileged agent + local helper modes
  guest-agent/           # Linux guest service
internal/
  auth/ api/ scheduler/ controller/ operations/
  host/ vmm/firecracker/ network/ storage/ checkpoint/
  gateway/ guestprotocol/ templates/ audit/
api/
  openapi/ proto/
web/                     # React dashboard
images/
  linux-minimal/ linux-desktop/ android/
packaging/
  systemd/ containers/ installer/
tests/
  integration/ hardware/ fault-injection/ isolation/
docs/
  architecture/ install/ operations/ recovery/ contributing/
```

Keep interfaces small and domain-specific:

- `VMM`: launch, inspect, pause, snapshot, restore, resume, stop, terminate.
- `VolumeStore`: allocate, clone, seal, export, import, reference, delete.
- `NetworkManager`: allocate, attach, policy, detach, reconcile.
- `GuestClient`: readiness, exec, PTY, file transfer, lifecycle hooks.
- `ArtifactStore`: put/get immutable content, verify, publish manifest, collect.

Use typed lifecycle operations rather than arbitrary JSON forwarded to Firecracker. The controller defines what is permitted; the host independently validates resources and paths. Prefer a modular monolith to a large collection of independently deployed services during early development.

## 16. Delivery roadmap and exit gates

These are planning estimates, not measured delivery promises. Assume two experienced backend/infrastructure engineers with part-time frontend support, access to two dedicated test hosts and an isolated object store. A solo implementation takes longer, especially around recovery and frontend work. Parallel implementation can shorten elapsed time only after contracts are defined.

### Milestone 0 — Prove the risky primitives: approximately 1–2 weeks

Deliver a local lab harness, exact dependency matrix and benchmark report. No polished dashboard required.

- Boot Linux through jailer on the chosen host OS.
- Test XFS raw image reflinks and capacity behavior.
- Build one Android guest kernel/image and boot ReDroid.
- Perform a full RAM/device/disk checkpoint and resume on the same host.
- Verify Android display and app state after repeated resume.
- Exercise vsock reset, guest clock correction and host-agent reconnect.

Exit: at least 100 Linux and 100 Android lifecycle cycles on representative hardware without unexplained state loss; collected latency and memory profiles. This is a regression gate, not proof of production reliability. If Android software-rendering or restore behavior fails, revise that profile before building the product around it.

### Milestone 1 — Installable control plane and host enrollment: approximately 2–3 weeks

- Signed packaging, configuration, PostgreSQL migrations and initial authentication.
- Host installer preflight/plan/apply, enrollment ticket and mTLS identity rotation.
- Node inventory, heartbeat, capabilities, operation journal and host overview UI.
- Agent/helper interface and isolated smoke tests.

Exit: enroll a clean supported host without manual follow-up configuration; repeat the installer without damaging it; revoke a node; restart both sides and recover inventory accurately. Formatting a disk is never implicit.

### Milestone 2 — Linux VM management: approximately 2–3 weeks

- Scheduler, transactional reservations, immutable templates and Linux guest agent.
- Create/start/stop/delete, resource limits, networking and serial diagnostics.
- Machines UI, CLI and operation events.

Exit: manage VMs on two hosts, enforce capacity and tenant isolation, retry interrupted creates safely, and clean up runtime/network/storage resources without leaks.

### Milestone 3 — Browser access and persistent storage: approximately 2–3 weeks

- xterm.js terminal, persistent guest PTYs, file upload/download.
- Linux desktop/noVNC, authorization, view-only enforcement and private previews.
- Persistent data volumes and offline disk snapshots.

Exit: a user creates a machine, installs software, opens a desktop, disconnects/reconnects, stops/starts and retains expected files. A different project's user cannot attach to it or reuse its session ticket.

### Milestone 4 — Durable snapshots and forks: approximately 2–3 weeks

- Immutable manifests, object uploads, remote verification, restore and disk forks.
- Identity-reset boot gate, retention, safe garbage collection and quotas.
- Explicit consistency/durability status; live snapshots only after their consistency tests pass.

Exit: recover a disk snapshot on a second host after removing source-host availability; detect corruption; survive interrupted upload; handle concurrent delete/restore safely. Validate copied credentials and fork semantics are accurately disclosed.

### Milestone 5 — Suspend/resume: approximately 3–4 weeks

- Full checkpoints, local transaction journal, compatibility fingerprints and pinned memory references.
- Resume recovery hooks, session reconnection, auto-suspend and wake coalescing.
- Failure injection across every checkpoint/restore step.

Exit: no state/disk generation mixing, no duplicate active runtimes, no premature memory-file deletion, and clear handling of incompatible restore. Repeat cycles under sustained disk and network activity. Demonstrate durable suspend followed by fenced same-class host recovery.

### Milestone 6 — Android product support: approximately 2–3 weeks

- Versioned Android template integrated with scheduler and readiness.
- Phone viewer, APK installation, input/screenshot APIs and logcat.
- Android snapshot/fork, resume and resource-use validation.

Exit: sample pure Java/Kotlin and x86_64 native apps pass installation, launch, UI interaction, data persistence, fork and resume. Unsupported ARM-only/Google-service scenarios produce clear limitations. No ADB endpoint is publicly reachable.

### Milestone 7 — Multi-tenant beta hardening: approximately 4–6 weeks

- Restore drills, host power-loss tests, network partitions, cert/key rotation and upgrades.
- Isolation review, adversarial API/session testing, release provenance and documentation.
- Load testing, storage-pressure behavior, bounded resource consumption and operational runbooks.
- Optional direct SSH gateway if needed for the initial users.

Exit: a multi-day soak with no unexplained leaks or state loss, repeatable disaster recovery, documented supported capacity and a reviewed threat model. Public production readiness additionally depends on the severity and resolution of security/reliability findings.

With overlap, a useful Linux MVP is plausibly 6–9 weeks; a feature-complete internal alpha including Android and durable suspend is roughly 14–20 weeks; a credible multi-tenant beta is roughly 24–32 weeks. Re-estimate after Milestone 0 measurements. A UI prototype can be earlier, but should not be presented as a reliable orchestrator.

## 17. Validation matrix and performance measurements

Run most unit and contract tests locally. Use dedicated Linux KVM hosts for runtime, kernel and fault tests; mocks cannot establish checkpoint correctness. Keep expensive hardware suites separate from focused checks for ordinary changes. Use hosted CI only where the repository has chosen it, with isolated runners and without granting untrusted pull requests privileged hypervisor access.

Required test families:

1. **State machine:** valid transitions, idempotent requests, command replay, generation mismatch and operation cancellation boundaries.
2. **Runtime:** boot, stop, guest-agent reconnect, process rediscovery and cleanup after VMM crash.
3. **Storage:** multi-disk consistency, full disk, reflink growth, corrupted blobs, missing artifacts, upload interruption and garbage-collection races.
4. **Checkpoint:** failure before/after every durable step, runtime ambiguity, same-host reboot, host fencing, compatibility rejection and immutable memory-file lifetime.
5. **Networking/security:** tenant isolation, host access denial, IPv6 behavior, token replay, session revocation, path traversal and resource-exhaustion limits.
6. **Android:** ADB/display/Binder readiness, APK compatibility, app data persistence, clock changes, repeated suspend/resume and fork identity behavior.
7. **Operations:** control-plane backup/restore, object-store outage, database outage, node cert expiry/rotation and host upgrade with suspended VMs.

Benchmark full user-visible operations, separating cold image download from cached boot:

- API acceptance -> Linux ready -> terminal ready -> desktop ready.
- API acceptance -> Android boot complete -> first interactive frame.
- Pause freeze time, local checkpoint commit time and remote durability time.
- Local resume vs download-and-resume, including time synchronization and session reattachment.
- Disk fork on the same filesystem vs remote restore.
- Steady-state and burst memory/CPU per Linux or Android machine.
- Desktop input latency, frame rate and bandwidth under concurrent sessions.
- Snapshot throughput and capacity impact during concurrent suspends.

Set performance SLOs only after the reference-hardware baseline exists. Full RAM checkpoints can be large: 100 machines configured with 8 GiB each represent up to 800 GiB of logical RAM image data for one checkpoint generation, before compression or sparse effects. Concurrency limits and storage headroom are necessary even when local VM boot is fast.

Keep controller/gateway p99 latency, agent memory growth and GC pauses in these measurements. If Go demonstrably limits a hot path, first reduce allocations, isolate streaming work and profile; only then consider a targeted Rust component.

## 18. Decisions to carry into implementation

Recommended defaults are sufficiently specific to start Milestone 0 without further architectural clarification:

1. Go backend/agents/CLI, React + TypeScript dashboard.
2. Firecracker with jailer; no custom hypervisor fork.
3. PostgreSQL as authoritative metadata/operation store; S3-compatible durable artifacts.
4. Ubuntu 24.04 x86_64 host qualification first; exact runtime/kernel versions pinned by lab results.
5. XFS reflink raw images with separate guest root/data disks.
6. Linux minimal/desktop templates and an Android 14 ReDroid template.
7. Guest agent over vsock; outbound mTLS host control; separate authenticated data tunnels.
8. Browser terminal through xterm.js, desktop through noVNC, Android through scrcpy inside that desktop initially.
9. Disk-only snapshots/forks and full execution checkpoints as distinct objects.
10. Same-host suspend/resume first, qualified homogeneous pools later; no silent cold-boot fallback.
11. No automatic recovery of an ambiguous runtime without fencing.
12. All core functionality self-hostable and open source, with original code proposed under Apache-2.0.

The first engineering deliverable should be the reproducible two-host lab and its measured compatibility report. That resolves the largest uncertainties—Android kernel/image support, storage behavior, checkpoint correctness and realistic performance—before substantial dashboard or multi-host orchestration work.
