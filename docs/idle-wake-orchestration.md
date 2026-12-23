# Idle suspension and wake orchestration

M5-04 passed for the bounded [terminal workflow](reports/m5-idle-wake-2026-11-15.md)
and [private preview warm wake](reports/m5-private-preview-idle-wake-2026-11-15.md).
Full M5 and public preview qualification remain open.

## Original plan requirements

The implementation plan §10, “Auto-suspend,” requires meaningful activity from active user commands, terminal input, application activity and optional workload keepalive leases. Passive viewers and background health probes must not keep a machine alive indefinitely. Maximum runtime is an independent policy.

Explicitly user-suspended machines remain asleep until explicitly resumed. Idle-suspended machines may wake on authenticated terminal or private-preview requests. Concurrent requests must coalesce into one operation. Lack of capacity is a normal resume error; suspended machines do not retain guaranteed RAM capacity unless a separate reserved-capacity policy is enabled.

## Implemented policy decisions

These are explicit product choices; enabling a policy remains opt-in:

- Policy is explicit, versioned and opt-in; choose no production timeout or capacity default from lab measurements.
- Persist suspension reason `user`, `idle` or `max_runtime`. Conservatively require explicit resume after maximum-runtime suspension, as after user suspension, to prevent an automatic wake loop.
- Maximum runtime measures a documented running interval using CP database time. Keepalive renewal and routine activity cannot extend its deadline. The interval starts at the first accepted running observation for a generation; replay cannot reset it. Existing running machines begin at migration time. Resume begins a new generation and interval.
- Authorized users can acquire bounded, expiring keepalive leases. Bind leases to user/auth session, project, machine and relevant generation; membership/session revocation prevents renewal. No indefinite leases.
- Count accepted actions, not attempted unauthorized requests, inventory polling, passive display refresh, terminal output or background health traffic. Application activity needs an explicit authenticated reporting contract; arbitrary guest traffic is not automatically trusted activity.
- Wake is a request to the authoritative coordinator, not a second resume implementation. Never cold-start as fallback or replay consumed memory state.

## Source and API map

Current `internal/machines/checkpoint.go` and `checkpoint_resume.go` already provide immutable suspend/resume commands, machine locking, quota admission and signed execution. Shared transactional helpers retain authority, accounting and ownership checks. Wake serializes on the machine and returns the current resume operation; explicit resume already in progress is also returned without another admission.

Migration 0035 stores policy, last meaningful activity, suspension reason, bounded leases, running intervals and wake operation bindings to the current machine/checkpoint generation. A CP reconciler evaluates deadlines and rechecks policy, activity, leases and lifecycle under the same transaction lock immediately before suspend admission. Activity arriving after a committed suspend intent must not reverse the ownership transaction.

Machine-scoped interfaces are GET/POST `idle-policy`, POST `keepalive-leases`, POST `keepalive-leases/{id}/renew` or `/release`, POST `activity`, and POST `wake`. Idle timeout accepts zero or 60–86400 seconds; maximum runtime accepts zero or 60–604800 seconds. Leases last 30–300 seconds, with at most 32 eligible live leases. Expired keys retain exact replay semantics for 24 hours, after which they may be collected. Explicit activity reports bind a stable reporter, current generation and monotonic sequence; replay does not advance activity. Wake must return the existing operation for concurrent eligible requests; a user-suspended machine returns an explicit-resume requirement, and capacity refusal leaves it suspended with its checkpoint/storage holds intact. Historical operation replay remains distinct from fresh admission authorization.

Terminal access must request wake before creating a fresh attachment and reauthorize against the resumed incarnation. Private preview uses the same coordinator but must create/rebind fresh authorized route and attachment identities; old epoch-bound routes or tickets cannot become valid again. A denied viewer or foreign-project request cannot wake a machine merely by reaching a gateway.

CLI and dashboard expose policy, current suspension reason, idle/max-runtime deadlines, active keepalive expiry, wake operation and useful capacity errors. Show “Resume required” for explicit suspension and a clear capacity refusal rather than an endless spinner. Refreshing status must not itself count as activity.

## Required acceptance

- DB-time tests for idle admission racing accepted input, lease renewal and explicit user suspend; serialize decisions without generation mixing.
- Concurrent wake requests produce one immutable resume operation, one claim and one resource reservation; lost replies return the same operation.
- Revoked/expired leases cannot renew, passive viewers/probes do not extend activity, and a live lease cannot override maximum runtime.
- Capacity refusal preserves suspended state and checkpoint holds; later explicit retry may succeed after capacity becomes available without duplicate accounting.
- Natural installed idle suspension followed by terminal-triggered same-RAM continuation, with process/boot/disk/clock evidence.
- Live keepalive delays idle suspension until expiry; user suspension refuses automatic wake; authenticated private-preview wake obtains fresh authority and rejects stale tickets.
- Dashboard/CLI behavior, peer preservation and complete typed deletion/network teardown pass. Tests must not substitute shortened hidden deadlines or fabricated activity for the policy being qualified.

The first implementation should deliver a usable policy/lease/coalesced-wake vertical, not another protocol-only foundation. Terminal and preview integration may be staged, but the unimplemented access path must remain an explicit gate. Old-boot recovery, mixed cold-restart ancestry, active-I/O fault consistency, independent-host/storage and the prior unexplained VM hang remain separate unresolved obligations.

## Keepalive confirmation and retry

A commit error leaves the lease outcome unknown. The store returns an
empty lease on error. Use the same session and machine to check the
outcome before starting another request.

| Action | After a lost reply |
|---|---|
| Acquire | Retry with the same request key and original TTL within the retention window. A committed request returns the same lease without extending it. A different TTL conflicts. |
| Renew | Read `idle-policy` and check the active lease ID and expiry. A further renewal can extend the expiry again. |
| Release | Retry release with the same lease ID. A committed release keeps its first timestamp. A released lease cannot renew. |

Active leases are visible even before an operator sets an idle policy.
Reading them creates no policy and starts no suspension deadline.

On 14 December 2026 the [database tests](../internal/machines/idle_integration_test.go)
used a [test driver](../internal/machines/release_commit_integration_test.go)
that rolls back or commits in PostgreSQL before returning an error.
Before `7be0d71b7`, seven commit errors and one conflicting retry returned
lease data. A separate test then reproduced a missing active lease on a
machine without a configured policy. After both fixes, 13 idle tests
passed three times with race detection on disposable PostgreSQL 16.16,
including warm resume and rejection of the old generation. These local tests do not establish
installed behavior for a new build or cross-host continuity.

With `SHAPEBOX_TEST_DATABASE_URL` set to a disposable database, run

```sh
go test -p 1 -race -count=3 -tags integration -timeout=5m -run '^TestIdle' ./internal/machines
```

## Delayed wake and retry

A new idle wake binds the [audit transaction](../internal/machines/idle_wake.go)
to the time of its database session check and the stored expiry. If that
window closes while the recorder waits for the audit head, the transaction
rolls back the operation, wake binding and event together. A delayed
capacity refusal also rechecks expiry before returning machine state.
After an expiry refusal, authenticate again and request wake against the
same suspended checkpoint. A [PostgreSQL rehearsal](reports/idle-wake-commit-2026-12-14.md)
verified the retained storage hold and one fresh resume event. This does
not change explicit suspension or maximum-runtime policy.

## Private preview evidence review

On 14 December all 83 files matched the [archive index](reports/evidence/m5-preview-idle/archive-index.json).
At `21481528e` the accepted installed run passed six initial, nine suspended
and ten wake checks. The browser receipts recorded generations 1, 1 and 2.
The runtime result confirmed cleanup. Earlier attempts remain separate.
At `18d90b01d` both [explicit suspension and foreign project tests](../internal/httpapi/idle_preview_integration_test.go)
passed three times with the race detector on disposable PostgreSQL 16.16.
BRW-15 covers the installed private flow only. A fresh candidate, public
exposure and cross-host continuity still need their own evidence.

## Expiry while waiting for a database row

Keepalive renewal locks the matching lease before checking its deadline
against the database clock. If the lease expires while the caller waits,
renewal returns a conflict even when the session remains valid. Acquire a
new lease if the workload still needs one. A successful renewal cannot
extend the session or the machine's maximum runtime.

Idle policy and activity transactions recheck session expiry before
commit. Expired terminal input is ignored. If its deadline passes while
the transaction waits, neither the input sequence nor the last activity
timestamp advances.

On 23 December 2026, twelve integration tests passed at `a8f183d68` with
PostgreSQL 16.16 and the Go race detector. The [queued renewal test](../internal/machines/idle_authority_integration_test.go)
held the lease past its deadline with the session still live. The
[row wait tests](../internal/machines/idle_timing_integration_test.go)
checked four session deadlines and two terminal deadlines and verified
that the rejected writes left stored state unchanged. These were local
database fixtures. Installed suspension and wake still require separate
evidence.
