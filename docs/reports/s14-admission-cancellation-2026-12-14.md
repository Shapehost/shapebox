# S14 admission cancellation and placement after deletion · 14 December 2026

The [PostgreSQL fixture](../../internal/machines/admission_waiter_integration_test.go)
extends the [queued retry matrix](s14-queued-placement-2026-12-14.md).
It pauses admission on node A inside an after-insert trigger for the
request event. PostgreSQL's wait graph confirms that the writer is blocked
and that the same project's second request waits behind it. A peer project
using the same key commits on B. Each project and node has one slot.

| Cancellation while A is blocked | Original request | Queued request | Peer on B |
| --- | --- | --- | --- |
| Cancel original | Canceled, empty machine, no replay flag | One fresh assignment on A | Original event and assignment preserved |
| Cancel queued request | One fresh assignment on A | Canceled, empty machine, no replay flag | Original event and assignment preserved |

Before the fixture unlocks the gate, only the peer's admission and audit
rows are visible. After settlement, each project has a single accepted
audit event, reservation and request. The authenticated operation reader
returns revision zero once and no events beyond that cursor. Replaying
each key preserves the assignment and outbox ID. A new key exceeds quota.

## Two-node sequence for L18

1. Stop A's machine. Compute is released while disk is held through deletion
   authorization. Confirm deletion and check that both holds are released.
2. Mark A under maintenance. A replacement gets `no_capacity` while the
   peer still occupies B.
3. Stop and delete the peer. The same replacement key now succeeds on B
   with B's generation and fresh machine, operation and assignment IDs.
4. Retry the original key from A. It replays A's retired assignment. Its
   request ID and terminal history stay unchanged and the terminal cursor
   returns no further event.

Each cancellation case ends with three machines, three incarnations,
three reservations, five operations, two command receipts, six transitions
and fifteen outbox events. Only the replacement holds compute and disk.
The [capacity checks](../../internal/machines/scheduling_capacity_integration_test.go)
reconcile charged resources by project and node.

## Verification

A source export at `222a019dc` with the test from `08feaf6d3` passed four top-level tests and eight subtests
three times each under race detection. Integration vet passed. The local
PostgreSQL 16.16 cluster used a private Unix socket, had no fixture schemas
left after the run and was removed. Go 1.27.3 ran on macOS ARM64.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^Test(AdmissionQueuedRetryAcrossNodes|AdmissionInterruptedTwoNodePlacement|AdmissionCommitUncertain|SchedulingRepeatedClaimsAndDrain)$' ./internal/machines
go vet -p 1 -tags integration ./internal/machines
```

The test uses simulated node identities and the authenticated event store.
It leaves scheduler behavior unchanged. [L18](../runbooks/lw18-two-host-lab.md)
still requires two installed hosts, actual launch and release evidence
and observation of the running services.
