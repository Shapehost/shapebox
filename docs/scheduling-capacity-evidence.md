# Scheduling, capacity and interrupted-create evidence (M2-01 / M2-03)

This is control-plane evidence only. It runs on real PostgreSQL 16 (a disposable container) with enrolled fake nodes, real row locks and real node RPCs (`NextCommand`, `AckCommand`, `ObserveRuntime`, `CompleteDelete`, `Suspend`). It does not exercise a Firecracker host, a host-side capacity check or a second physical machine.

## Defect found and fixed: node RPC overlap reported `no_capacity`

`Create` picked a node with `SELECT ... FROM nodes WHERE id=$1 FOR UPDATE SKIP LOCKED`, then returned `ErrNoCapacity` (HTTP 409 `no_capacity`) as soon as every candidate was full *or locked*. Every authenticated node RPC (`enrollment.lockIdentity`: poll, ack, observation, heartbeat) holds `FOR UPDATE` on the same row for its whole transaction, and so does every concurrent admission. A create that overlapped any of these was rejected even though the node had free capacity. There was no overcommit; this was false exhaustion.

Measured on the unmodified code:

- `TestSchedulingNodeRPCLockDoesNotFakeNoCapacity` (one open identity lock on a node with two free slots) returned `no eligible node capacity` immediately.
- `TestSchedulingParallelCreatesFillExactCapacity` (8 creates from 8 projects for 8 free slots on two nodes, agents polling) rejected 6 of 8 in both observed rounds.

Fix in `internal/machines/admission.go`: placement still uses `SKIP LOCKED`, so admission never waits on a node row and adds no lock-order edge. When no node is reservable and a skipped node would fit according to a latest-committed read (maintenance, Ready/artifact/generation, runtime profile, network evidence and full `usage` accounting), the attempt returns an internal `errPlacementContended`. `Create` then retries the whole transaction with short jittered pauses. A retry releases every lock and re-checks idempotency. The caller's context bounds each attempt. The 5 s `createPlacementBudget` controls when another transaction can start. A skipped node that is full, cordoned or ineligible does not trigger a retry. The unlocked read is only a hint. Admission still needs both row locks and the locked re-evaluation.

Publication restore admission (`internal/machines/publication_restore.go`, an M4 path) had the same `SKIP LOCKED` pattern ([SNP-19](security/findings-register.md#snp-19)). It now uses the same retry: `RestorePublication` runs `restorePublicationOnce` through the shared `retryContendedPlacement` loop with its own `restorePlacementBudget` (5 s). The latest-committed hint for a skipped node repeats every restore placement check, including the 40 MiB staging hold and the one-unfinished-import-per-node limit, so a node that is full or already importing is still refused at once. Evidence is in `publication_restore_capacity_integration_test.go`: a held node row lock is waited out, an unreleased lock is bounded by the context and the budget, six genuine no_capacity causes are refused promptly with and without the lock, eight restores race for one import slot (exactly one wins), a restore races a create from another project for the last memory slot (exactly one wins), and two restores fill two nodes while both agents poll. Review of #662 added a network-qualified restore (an incomplete network proof is refused at once while the node row is locked; a full proof waits the lock out and is admitted), a pinned-resource-policy refusal for the runtime-profile rule, and a case where only the second skipped node fits.

## Retry deadline checks on 16 December 2026

A retry could start after the placement budget expired during backoff.
The [simulated clock tests](../internal/machines/admission_retry_test.go)
reproduced a second admission after 11.15 ms with a 1 ms budget. The
old loop also retried when the first attempt returned contention exactly
at the deadline, including with a zero budget.

Create and publication restore now cap the pause at the remaining budget
and recheck the deadline before starting another transaction. A zero
budget permits the initial attempt only. A canceled caller starts no new
attempt. If both cancellation and exhausted budget are observed after
contention, the caller receives its context error. A completed admission
or replay still returns its actual result even if the budget elapsed
during the transaction. This budget gives no end-to-end latency guarantee.

The focused tests passed 20 times under the race detector. They exercise
the shared retry loop with callbacks and simulated time. The PostgreSQL
tests below cover row locks and reservations separately.

## Proven locally

Placement is **first-fit in node-id order** among eligible nodes. There is no load spreading, and nothing in M2 requires it. Tests are in `internal/machines/scheduling_capacity_integration_test.go` and `create_retry_integration_test.go`. Each test checks the following after it runs (`assertCapacityInvariant`):

- No node is above its configured vCPU, memory or disk capacity.
- No project is above its machine, vCPU, memory or disk quota.
- Every machine has exactly one live reservation on its node.
- Every create operation has exactly one `operation.requested` command.

The usage figures are recomputed from one snapshot using the admission `usage` function (machine, snapshot, publication, checkpoint, cold-recovery and resume holds).

- **Multi-node placement:** a full first node spills to the next. The total admitted equals the two-node capacity, and one more create gets `no_capacity`.
- **Filters:** none of these nodes, all sorted before the eligible node and all with spare capacity, ever receives a reservation:
  - cordoned
  - expired certificate
  - expired qualification
  - revoked
  - stale heartbeat
  - wrong artifacts
  - wrong reported generation
  - a node that is Ready in another pool
- **Checkpoint headroom:** a pending checkpoint's `3*(memory+disk+64)` MiB disk hold blocks a create that would otherwise fit. The create spills to another node, and fits exactly at `capacity = used + slot`. Capacity cannot be lowered beneath the hold.
- **64-way race:** 64 goroutines across 4 projects compete for 6 slots on 2 nodes, with a cordoned third node and both agents polling. Over 3 rounds, exactly 6 are admitted every time, the quota-1 project never gets more than 1, and each node holds exactly 3. Losers get only `no_capacity`, or `quota_exceeded` for the quota-bound project.
- **Exact-fit race:** 4 rounds of 8 of 8 admitted. A ninth create gets `no_capacity`.
- **Create vs delete completion:** the delete request and the delete authorization both leave capacity held. A create racing `CompleteDelete` either gets `no_capacity` with nothing persisted, or is admitted. Both orders were observed. Retrying the same key afterwards gives exactly one live reservation.
- **Create vs checkpoint reservation:** the node has room for one or the other. Exactly one wins in each of 6 iterations; both outcomes were observed and the loser gets `no_capacity`.
- **Interrupted create:**
  - *Crash before commit:* the backend is terminated (`pg_terminate_backend`) while the outbox insert is stalled, after the operation, machine and reservation rows were written. Nothing is left behind, and a retry with the same key is a fresh admission.
  - *Lost response or no ack after commit:* 16 concurrent same-key retries replay the identical machine. A changed body gets `conflict`. The unacknowledged command is redelivered byte-identical.
  - *Ack recorded, no observation yet:* a retry replays, nothing is redelivered, and an ack replay returns the identical receipt.
  - *Rejected commands:* commands with a stale generation, a foreign assignment or a changed epoch are rejected at ack, observation and delivery authority. A second enrolled node cannot ack or observe the command.
- **Release only on proven terminal state:** none of the following releases the reservation or lets the slot be reused:
  - 30 days of ageing
  - a stale node
  - a `canceled` operation status
  - deletion attempts on the unobserved assignment, which are refused
  - an attempt to lower capacity

  A host-verified failed start releases compute only, and disk stays held. Only an exact host delete receipt releases the reservation. A search of `internal/` found no timer-, age- or lease-based reservation release path. Every reservation update is in `internal/machines`. The source search did not audit each non-create release path (checkpoint, publication abort) individually.

## Still requires two physical hosts (M2 gate)

- **Host-side capacity check:** the `MemAvailable` re-check before launch in `hostruntime` (Linux only) has to be exercised under real memory pressure.
- **Real Firecracker lifecycle on two enrolled hosts:** create, start, stop and delete; isolation between projects on separate hosts; and runtime, TAP/network and disk cleanup with no leaks after delete and after an interrupted create. Here the host's ack and observation are simulated by the test.
- **Agent crash and restart:** the agent's durable journal and runtime rediscovery between ack and observation (plan §13).
- **Serial diagnostics and bounded cancellation of a running launch:** these need a real host. M2-03 serial diagnostics are not covered here.

## Validation

See the PR description for the exact commands, counts and runtimes.

## Large pools and concurrent start grants on 27 December

Create and publication restore used to return no capacity as soon as the
candidate list reached 1,001 rows. Even stale identities counted. The
[shared selector](../internal/machines/placement.go) at `0edfebf8d` walks
128 Ready Linux identities at a time in ID order. Each path still checks
capacity and eligibility under locks. A skipped row can trigger a retry
only if it could fit. The restore check includes staging and import limits.

A separate race could leave a start request waiting for the node lock
while an observation changed pending to running. A running machine still
holds compute, so the reservation alone could pass. At `463209a27` the
store locks and checks the same pending assignment after authenticating
the node. At `fe44e43d6` it also refreshes identity and readiness before
signing. An existing exact acknowledgement remains replayable.

The PostgreSQL machines job requires these named passes. Execution is pending.

- [TestSchedulingLargePoolStalePrefix](../internal/machines/scheduling_large_pool_integration_test.go)
  puts 1,001 stale identities ahead of the only target for create. It
  brings 128 undersized identities back for restore. Both operations must
  reach the target once and replay without duplicate holds.
- [TestStartGrantWaitsForRunningObservation](../internal/machines/authorization_integration_test.go)
  checks both PostgreSQL wait edges before releasing the observation.
  The running receipt must commit with reservations held. The grant must
  be empty with a conflict. The observation and acknowledgement must replay.

L04 still needs installed host capacity and checkpoint headroom evidence.
L18 still needs two independent hosts for spill, interruption and cleanup.
