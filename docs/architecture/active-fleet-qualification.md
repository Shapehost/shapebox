# Active-fleet qualification maintenance lane — bounded acceptance

Branch `codex/active-fleet-qualification` follows SSE endpoint PR #41, merged `d136129`, reviewed `ebd0146`. The reserved-lane implementation passed the bounded two-guest/two-renewal acceptance recorded below. Root alone owns lab mutations; runtime worker owns hostruntime/localhelper and reviewer inspects read-only.

## Capacity and ownership

The current fleet holds the root runtime workspace lock while guests are active, excluding independent qualification smoke. Keep this legacy exclusion. A maintenance lane must run under the fleet owner's authority with a separate protected workspace, unique UID/GID and owned network allocation, rather than bypassing the lock.

The approved configuration adds `qualification_reserve: {vcpus: 1, memory_mib: 768, disk_mib: 768}` outside the unchanged tenant budget. Aggregate virtual entitlement must remain within the lab's four vCPUs; the outer VM's existing parent-side one-CPU cap remains unchanged. The reserve covers qualification compute, memory overhead and disk/cleanup headroom. Tenant starts cannot consume it, and renewal cannot silently overcommit physical availability. The original smoke UID/GID is reserved distinctly from the fleet allocation range; no new Unix account is required.

## Hash and freshness semantics

The approved implementation uses the actual derived `<root>/qualification` Profile consistently for generation observation and Run/Lookup/Fence. Its profile hash and workspace inode honestly change, so enabling the lane requires a new full qualification. Runtime grants use the same generation closure. The tenant root child-profile hash remains unchanged. This is an explicit change in qualified identity, not preservation by rewriting hashes after execution. Root artifact/preflight changes still invalidate the derived generation.

Accept renewal only from a fresh challenge-bound full smoke receipt with verified cleanup. Do not extend prior validity, suppress expiry or reuse old acceptance as fresh evidence. Generation/policy change during smoke invalidates submission. If renewal is unavailable, heartbeat/lifecycle cleanup may continue while Ready expires and new starts remain blocked.

## Journal and network recovery

Persist maintenance intent before allocation/launch; exact challenge replay must not launch twice. A lost receipt response recovers the original completed evidence. Incomplete or uncertain lane journals hold their allocation and fail closed across helper restart. Missing-state recovery must use the established fence/retirement contract, not delete evidence or adopt a PID.

Network cleanup must validate the lane's exact namespace/link aliases/indexes, routes and firewall fingerprints independently of tenant networks. Existing tenant-owned residue is not foreign pollution, but unexplained or conflicting residue must still block. A maintenance lane cannot flush shared rules, reuse active addresses or remove another manager's resources.

## Required evidence before credit

Run two actual persistent networked guests across at least two real qualification renewal windows. Show new challenges, new clean receipts and new accepted validity without manual drain/recovery or trust extension. Both guests must preserve PID/boot identity, root/data markers and connectivity; verify isolation counters and exact lane cleanup after each cycle.

Test renewal versus tenant admission, full aggregate capacity, renewal versus stop/delete, lost replies, helper restart with unfinished lane intent, generation/policy changes and network residue conflicts. Cleanup commands must not wait indefinitely behind a renewal lock or client mutex. Preserve an explicit failure case where qualification expires safely, new starts are denied and existing guests can still stop/delete.

Bind source/binaries/profile/hash mappings and resources to receipts; compare parent state. This closes only active-fleet renewal correctness. Guest access/terminal/files/desktop, retention, broader profiles/two-host scheduling and original M0–M7 gates remain open.

## Validation status

Final run `service-split-07a97dc1f24f` passed both real renewal windows with both guests' PID, boot identity, root/data markers and networking preserved, followed by deletion and verified cleanup. The [report](../reports/m2-active-fleet-qualification-2026-11-11.md) binds 272 matching source files, tests/builds, retained setup failures and the parent comparison. Opt-in helper concurrency has four runtime slots separate from serial smoke. This proves the bounded nested-lab scenario, not every failure-matrix item above or complete milestone readiness.
