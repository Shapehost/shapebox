# A competing admission between placement attempts, 16 December 2026

The [earlier queue test](s14-queued-placement-2026-12-14.md) held a
writer open while another request waited for its key. The
[new test](../../internal/machines/placement_retry_interleaving_integration_test.go)
at `48f5af91f` lets the original caller release every admission lock
before another request takes the project's only slot.

Two separate transactions lock the identities of two qualified node
fixtures. The first call to `Create` skips both rows. A pgx trace on
that caller's connection pauses it when PostgreSQL confirms the first
rollback. A separate reader sees zero machines, reservations, operations
and outbox events. The test releases node B and submits a second request
through a separate pool. Node A becomes available only after B commits.
The original caller then resumes with A free.

| Intervening request or change | Original caller's result |
| --- | --- |
| Same key and template | Replay of the complete admission on B |
| Same key, another template | Conflict |
| Different key, same template | Project quota exceeded |
| Same key and template, then operator becomes viewer | Unauthorized even for replay |

Every refusal returned an empty machine and no replay confirmation.
Each case retained one operation, one machine, one charged reservation
and one request event. The event ID, incarnation, assignment, generation,
stored response and project and node charges matched the winning claim.
The audit count increased by one. The authenticated reader saw the same
revision-zero history and no additional events after that cursor.

## Verification

Go 1.27.3 on macOS ARM64 ran all four tests three times under the race
detector with PostgreSQL 16.16 over a private Unix socket. All 12 runs
passed without skips, including all four interleavings on each run.
Integration vet passed. The disposable cluster was stopped and removed.

```sh
go test -tags integration -race -count=3 -v \
  -run '^Test(PlacementRetryAfterInterveningClaim|AdmissionQueuedRetryAcrossNodes|AdmissionReplayConflictAndAuthorization|SchedulingContendedPlacementIsBounded)$' \
  ./internal/machines
go vet -tags integration ./internal/machines
```

The test changes no scheduler settings. It checks a controlled
interleaving within the existing retry budget. Sustained contention,
physical resource usage and [two-host placement](../runbooks/lw18-two-host-lab.md)
still require separate evidence.
