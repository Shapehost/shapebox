# Idle suspension and wake orchestration

Status: proposed M5-04 contract, **not implemented or qualified**. This design builds on the bounded signed checkpoint lifecycle accepted in PR108. The current lost-ACK/node-crash run is a separate fault gate and remains pending its terminal result. Full M5 and M0–M7 remain open.

## Original plan requirements

The implementation plan §10, “Auto-suspend,” requires meaningful activity from active user commands, terminal input, application activity and optional workload keepalive leases. Passive viewers and background health probes must not keep a machine alive indefinitely. Maximum runtime is an independent policy.

Explicitly user-suspended machines remain asleep until explicitly resumed. Idle-suspended machines may wake on authenticated terminal or private-preview requests. Concurrent requests must coalesce into one operation. Lack of capacity is a normal resume error; suspended machines do not retain guaranteed RAM capacity unless a separate reserved-capacity policy is enabled.

## Proposed policy decisions

These are proposed implementation choices, not defaults already promised by the plan:

- Policy is explicit, versioned and opt-in; choose no production timeout or capacity default from lab measurements.
- Persist suspension reason `user`, `idle` or `max_runtime`. Conservatively require explicit resume after maximum-runtime suspension, as after user suspension, to prevent an automatic wake loop.
- Maximum runtime measures a documented running interval using CP database time. Keepalive renewal and routine activity cannot extend its deadline. Define restart/resume interval semantics before implementation rather than silently resetting the deadline.
- Authorized users can acquire bounded, expiring keepalive leases. Bind leases to user/auth session, project, machine and relevant generation; membership/session revocation prevents renewal. No indefinite leases.
- Count accepted actions, not attempted unauthorized requests, inventory polling, passive display refresh, terminal output or background health traffic. Application activity needs an explicit authenticated reporting contract; arbitrary guest traffic is not automatically trusted activity.
- Wake is a request to the authoritative coordinator, not a second resume implementation. Never cold-start as fallback or replay consumed memory state.

## Source and API map

Current `internal/machines/checkpoint.go` and `checkpoint_resume.go` already provide immutable suspend/resume commands, machine locking, quota admission and signed execution. Resume idempotency currently follows the caller's key; it is not a machine-wide wake cohort. Factor shared transactional helpers so idle admission and explicit mutations retain the same authority, accounting and ownership checks.

Add migration-backed policy, last meaningful activity, suspension reason, bounded lease records and a durable wake operation binding to the current machine/checkpoint generation. A CP reconciler evaluates deadlines and rechecks policy, activity, leases and lifecycle under the same transaction lock immediately before suspend admission. Activity arriving after a committed suspend intent must not reverse the ownership transaction.

Proposed interfaces are policy read/update, keepalive acquire/renew/release and authenticated `wake`. Exact paths and JSON remain to be agreed before coding. Wake must return the existing operation for concurrent eligible requests; a user-suspended machine returns an explicit-resume requirement, and capacity refusal leaves it suspended with its checkpoint/storage holds intact. Historical operation replay remains distinct from fresh admission authorization.

Terminal access must request wake before creating a fresh attachment and reauthorize against the resumed incarnation. Private preview uses the same coordinator but must create/rebind fresh authorized route and attachment identities; old epoch-bound routes or tickets cannot become valid again. A denied viewer or foreign-project request cannot wake a machine merely by reaching a gateway.

CLI and dashboard should expose policy, current suspension reason, idle/max-runtime deadlines, active keepalive expiry, wake operation and useful capacity errors. Show “Resume required” for explicit suspension and a clear capacity refusal rather than an endless spinner. Refreshing status must not itself count as activity.

## Required acceptance

- DB-time tests for idle admission racing accepted input, lease renewal and explicit user suspend; serialize decisions without generation mixing.
- Concurrent wake requests produce one immutable resume operation, one claim and one resource reservation; lost replies return the same operation.
- Revoked/expired leases cannot renew, passive viewers/probes do not extend activity, and a live lease cannot override maximum runtime.
- Capacity refusal preserves suspended state and checkpoint holds; later explicit retry may succeed after capacity becomes available without duplicate accounting.
- Natural installed idle suspension followed by terminal-triggered same-RAM continuation, with process/boot/disk/clock evidence.
- Live keepalive delays idle suspension until expiry; user suspension refuses automatic wake; authenticated private-preview wake obtains fresh authority and rejects stale tickets.
- Dashboard/CLI behavior, peer preservation and complete typed deletion/network teardown pass. Tests must not substitute shortened hidden deadlines or fabricated activity for the policy being qualified.

The first implementation should deliver a usable policy/lease/coalesced-wake vertical, not another protocol-only foundation. Terminal and preview integration may be staged, but the unimplemented access path must remain an explicit gate. Old-boot recovery, mixed cold-restart ancestry, active-I/O fault consistency, independent-host/storage and the prior unexplained VM hang remain separate unresolved obligations.
