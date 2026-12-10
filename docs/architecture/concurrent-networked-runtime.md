# Concurrent persistent networked runtimes — acceptance contract

Branch `codex/concurrent-networked-runtime` follows [PR #37](https://github.com/Shapehost/shapebox/pull/37), merged `b15ba0b`, reviewed `d11612c`. The target is two concurrent persistent Linux guests with restricted networking. Final product-path run `service-split-d8c326387dbc` passed cleanup and249 matching hashes; the [report](../reports/m2-concurrent-networked-runtime-2026-11-11.md) records the bounded two-guest qualification.

## Allocation and authority

The control plane binds an explicit network mode into immutable template/command identity and signed execution authorization, including generation and assignment. Existing no-NIC commands retain their semantics. The helper must reject unsupported mode/profile combinations and stale authority rather than silently adding networking.

A root-owned fleet manager performs atomic aggregate local admission for both guests: vCPU, guest memory plus overhead, disk growth and snapshot/cleanup headroom. Concurrent starts cannot each claim the same capacity. The control plane's operator budgets remain an independent admission layer, not proof of available local resources.

Network identity is durably allocated per runtime/generation: address range, namespace, links, MAC, routes and owned firewall table/rules. Allocation is exclusive and conflicts fail closed. A process-lifetime global smoke lock or shared fixed subnet cannot provide concurrent ownership. Serialize allocation briefly, then retain separate runtime/network ownership; never flush unrelated tables or change parent networking.

## Runtime lifecycle and cleanup

Each manager owns its child, disks and network resources independently. Stop removes the stopped guest's active network resources after verified exit while retaining disks. Cold restart gets fresh generation-bound network ownership without stealing the other guest's allocation. Delete removes only exact owned resources and keeps replay/tombstone evidence. Unknown ownership blocks reuse, cleanup and replacement launch; a vanished PID or lease is insufficient.

A helper shutdown must reconcile all owned guests within its bounded service lifetime. Historical status and disk handoff must remain available without confusing another active manager's locks. Existing no-NIC replay, stop, restart and delete remain compatible.

## Required live acceptance

Run two guests simultaneously with distinct owned network identities. In each, verify DNS and HTTP success plus TCP port-443 reachability and counter-backed denial of private networks, host/gateway services, metadata, disallowed ports, spoofed IP/MAC and IPv6 unless equivalently isolated. Verify inter-guest isolation explicitly; egress NAT must not create tenant-to-tenant access.

Write distinct data in both guests. Stop, cold restart and delete one while proving the other keeps the same PID/boot identity, connectivity and data. Confirm only the target guest's routes, links, namespace and firewall resources change. Test concurrent admission at capacity, address collision, lost start/stop reply, helper restart with uncertain ownership and cleanup failure. Uncertain allocations stay reserved until reconciled.

Bind final source/binaries/profile/network policy/harness to a receipt, retain failures and compare parent state before/after. Two nested guests are not independent physical hosts. Broader resource profiles, two-host scheduling, authenticated user access and original M0/M1/M3–M7 gates remain open.

Ownership: root integrates fleet/helper and lab harness; network worker owns reusable allocation/policy/cleanup; control-plane worker owns immutable template network mode and authority checks; coordinator owns documentation/evidence boundaries.

## Verified bounded implementation

The optional root helper `runtime_capacity` configuration declares `vcpus`, `memory_mib`, `disk_mib`, `uid_base` and `gid_base`. Each guest retains the fixed qualified shape: one vCPU, 256 MiB guest RAM, 512 MiB overhead, 256 MiB disk and 512 MiB headroom. Fleet CPU budget is capped at 16; the lab exercises two. This is aggregate budgeting, not arbitrary per-guest profile support.

A global fleet identity lock protects monotonic non-reused UID/GID allocations, bounded to 1,024 identities. Base ranges must be at least 65536 and absent from local passwd/group identities. Child workspaces are keyed by original create identity; the protected root profile remains the qualification source with the same generation binding. Clean stop frees local compute while disk stays allocated until verified delete. Unknown state blocks new work and retains the root lock. Opting into fleet mode with legacy retained or uncertain runtime state is rejected.

Migration 15 adds an optional signed template network mode; legacy empty mode retains no-NIC semantics. Network allocation has 32 slots and a monotonic journal bounded to 1,024 records, with no garbage collection. A shared short allocation lock protects ownership. Cleanup checks policy fingerprints, interface indexes/aliases and exact routes before removing owned resources. The implementation does not integrate arbitrary existing forwarding rules by overriding them.

Actual two-guest lifecycle, peer preservation, dual-child shutdown and no-resurrection checks passed. See the [verification report](../reports/m2-concurrent-networked-runtime-2026-11-11.md).

## Pinned upstream guidance

The [Firecracker v1.16.0 production host guidance](https://raw.githubusercontent.com/firecracker-microvm/firecracker/v1.16.0/docs/prod-host-setup.md) and [matching jailer documentation](https://raw.githubusercontent.com/firecracker-microvm/firecracker/v1.16.0/docs/jailer.md), verified by the integration owner, recommend distinct per-instance UID/GID identities and protected paths. The fleet identity/path contract follows those scoped recommendations; this is not a claim of complete production-host compliance.

Network probe boundary: implemented checks cover DNS, HTTP and TCP port-443 reachability. They do not perform a TLS handshake or certificate verification and must not be reported as HTTPS success. An actual TLS/HTTPS probe remains open for that stronger claim.
