# Trusted helper Linux smoke design

The bounded no-NIC smoke passed actual isolated-lab boot, isolation, replay and shutdown/restart checks; see the [verification report](../reports/m1-helper-linux-smoke-2026-11-06.md). The helper code is on the integration branch (`internal/localhelper`). An optional root-controlled profile enables `POST /v1/linux-smoke`; without that profile the operation is disabled. The caller supplies only an operation ID. Artifact paths, hashes, resource limits and guest behavior come from the trusted profile, not caller-selected commands or paths.

Durable intent precedes launch. A completed operation replays its stored result. An unfinished intent blocks another launch because a disconnected or restarted helper cannot safely infer whether the earlier process still owns resources. It must not kill an unverified PID or reinterpret an ambiguous attempt as permission to create another VM. These are acceptance requirements, not completed fault-test claims.

The runner will use matching pinned Firecracker and jailer artifacts, bounded guest-vsock exchange and owned resource cleanup. The initial smoke has no NIC and never promotes a node to Ready. Service integration, network isolation, reconciliation and broader runtime qualification remain separate work.

The primary version-specific references are the [Firecracker v1.16.0 jailer documentation](https://github.com/firecracker-microvm/firecracker/blob/v1.16.0/docs/jailer.md) and [production host recommendations](https://github.com/firecracker-microvm/firecracker/blob/v1.16.0/docs/prod-host-setup.md). The jailer documentation requires a matching-version statically linked Firecracker binary. The production guidance makes host/kernel/microcode maintenance and host configuration part of the isolation requirements; successfully invoking jailer does not establish complete production-host compliance.

Acceptance must bind source, runner, profile and artifact hashes to an actual isolated-lab receipt. Verify clean boot/guest protocol, terminal cleanup, completed replay without relaunch, disabled operation without profile, and fail-closed ambiguous intent. Preserve any failed attempt and distinguish observed cleanup from assumed cleanup. The original independent-host, Android snapshot/cycle and broader M0 gates remain open.

## Current implementation contract

The request uses `Content-Type: application/json` and exactly one `operation_id`: 32 lowercase hexadecimal characters representing 16 bytes. Unknown fields, trailing JSON, query parameters and bodies above 1 KiB are rejected. An absent trusted smoke profile disables the endpoint. The current layered deadlines are 90 seconds for the runner, 120 seconds for the server operation and 125 seconds for the client; cleanup must still be observed separately.

The profile identifies a protected workspace, runtime UID/GID and digest-pinned Firecracker, jailer, kernel, root filesystem and data disk artifacts. The workspace lock serializes operations. Exclusive private intent and receipt files are synced; incomplete or inconsistent journals fail closed. Reusing an operation ID with a different profile conflicts. A completed failed smoke whose cleanup was verified can also replay its original failure receipt: transport success is not smoke success. Callers must inspect `receipt.success`, while `ready` remains false.

Success requires guest readiness, block-probe verification, verified cgroup/network-namespace/chroot isolation, the configured runtime UID, seccomp mode 2 and verified cleanup. The final integration receipt records these checks for its successful operation and separately records a clean failed operation after active cancellation. This no-NIC smoke does not establish egress policy, tenant networking or full Ready qualification.

## Optional restricted-network qualification

Trusted profiles may set `restricted_network: true` to require bounded DNS/public IPv4 egress and counter-backed isolation probes before receipt success. The default remains no NIC. See the [policy, preflight, cleanup and live acceptance report](../reports/m1-helper-network-2026-11-07.md). Systemd startup notification does not promote a node to Ready.

## Version-2 host-generation receipts

New receipts bind the observed boot, CPU/kernel, running helper, profile and workspace identity before and after the smoke. Exact replay requires that same generation; legacy version-1 records are historical only and require a new operation for qualification. Effective cgroup limits are recorded and required for success. See the [generation report and acceptance boundaries](../reports/m1-host-generation-2026-11-07.md). This local binding does not grant node readiness or migration compatibility.

## Fresh preflight binding

Helper qualification includes a stable preflight-policy digest and rechecks mandatory observations before allocation and after cleanup. Historical unbound smoke receipts remain readable but do not satisfy current control-plane qualification. [Exact binding and remaining gates](../reports/m1-preflight-binding-2026-11-07.md).

## Runtime storage evidence

Qualification requires the runtime workspace to share the observed writable XFS data mount. The helper probes FICLONE/write independence, uses checked reflinks for actual guest root/data images and verifies their source pins after exit. Unsupported cloning fails without full-copy fallback. [Implementation and live evidence](../reports/m1-runtime-storage-2026-11-07.md).
