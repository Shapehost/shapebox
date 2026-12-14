# Queued admission retry during two-node placement, 14 December 2026

**Project B can claim a free node before project A knows whether its
admission committed.** The [PostgreSQL test](../../internal/machines/admission_waiter_integration_test.go)
places an identical request key in two projects. Each project has one
machine slot, one vCPU, 768 MiB of memory and 768 MiB of disk. Each
simulated node has room for a single template and a distinct qualified
generation.

## Transaction order

A test trigger pauses the first project's transaction after it inserts
the request event for node A. The fixture confirms through
`pg_blocking_pids` that this transaction is waiting on the test gate
and that a second request from the same project with the same key is
waiting on that transaction. Only then does the peer project submit its
request. The peer commits on node B while A's rows are still invisible
to a separate reader.

After releasing the test gate, the
[fixture driver](../../internal/machines/release_commit_integration_test.go)
returns the same error after either a real rollback or a real commit.

| First transaction on A | First caller sees | Queued request on A | Peer on B |
| --- | --- | --- | --- |
| Rollback | Error, empty machine, no replay confirmation | Fresh admission | Original assignment and event preserved |
| Commit with missing acknowledgement | Error, empty machine, no replay confirmation | Replay of the durable admission | Original assignment and event preserved |

Both outcomes leave two operations, two machines, two incarnations,
two charged reservations and two request events. Each machine has a
matching admission audit record. Neither command has been acknowledged,
and neither operation has transitioned. For each project, replay returns
the same assignment and event ID. The authenticated event reader sees
one revision-zero request and no events after that cursor. Another key
hits the project's quota. A separate read-only snapshot reconciles
the project and node charges.

The fixture shows progress for this specific interleaving. It does not
establish fairness over sustained contention or automatic reassignment.
The [interrupted placement tests](lnx17-interrupted-placement-2026-12-14.md)
cover release after verified deletion. [L18](../runbooks/lw18-two-host-lab.md)
still requires two independent hosts and observation of actual resources.

## Verification

A clean archive of `efaf428cf` passed all six tests three times under the
race detector with Go 1.27.3 on macOS ARM64. The disposable PostgreSQL
16.16 instance accepted only local Unix socket connections. No
`machines_test_%` schemas remained after the suite.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^Test(AdmissionQueuedRetryAcrossNodes|AdmissionCommitUncertain|AdmissionInterruptedTwoNodePlacement|InterruptedCreateAcrossNodes|SchedulingParallelCreatesFillExactCapacity|SchedulingContendedPlacementIsBounded)$' \
  ./internal/machines
go vet -tags integration ./internal/machines
```

Vet passed. As a control, removing `SKIP LOCKED` from the node row lock
in a separate temporary copy caused both queued retry cases to fail.
The peer reached its ten-second deadline waiting for placement while
node B was still free. Both disposable clusters were shut down and
removed. The scheduler and its defaults are unchanged.
