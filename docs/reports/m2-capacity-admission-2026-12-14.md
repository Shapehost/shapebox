# M2-01 capacity during a queued resume, 14 December 2026

The [new integration test](../../internal/machines/scheduling_resume_capacity_integration_test.go)
checks a create from one project while a second project resumes a
suspended machine on its original node. Earlier [scheduler tests](../../internal/machines/scheduling_capacity_integration_test.go)
covered competing creates and a create racing checkpoint capture.

The test used the production store at `8a367e98c`, PostgreSQL 16.16 on
a private Unix socket, Go 1.27.3 and macOS ARM64. The two qualified
node records, runtime and suspend receipts were synthetic. No guest ran.

## Capacity boundaries

Each machine reserves one vCPU, 768 MiB of memory including overhead and
768 MiB of disk including snapshot headroom. Once the source exits, node A
still holds the machine's disk and a 1,728 MiB checkpoint reservation.
Node B has one free slot. Only node A can resume this checkpoint.

A PostgreSQL table lock delays the create's outbox insert after placement.
The test observes the create waiting for that lock and the resume waiting
for the create before releasing the lock. The driver reports a missing
commit acknowledgement after either committing or rolling back the create.
The caller retries with the same key.

| Node A memory / disk, MiB | Create outcome | Resume outcome | Create retry |
| --- | --- | --- | --- |
| 1,536 / 3,264 | Committed on A | Admitted on A | Replayed A |
| 1,535 / 3,264 | Committed on A | Refused until A gained 1 MiB | Replayed A |
| 1,535 / 3,264 | Rolled back | Admitted on A | New placement on B |
| 1,536 / 3,263 | Committed on B | Admitted on A | Replayed B |

The refused resume left the checkpoint suspended, both disk holds intact
and no resume attempt. Adding 1 MiB allowed a fresh admission with the
original key. Every successful resume produced generation two on A and
replayed the same command. The test checks both nodes' final resource
totals and the project and node limits.

## Reproduction

Set `SHAPEBOX_TEST_DATABASE_URL` to a disposable PostgreSQL 16 database
with permission to create schemas. From the repository root run

```sh
go test -tags=integration -race -v -shuffle=on -count=3 \
  -run '^TestScheduling(ResumeBehindUnconfirmedCreate|CountsCheckpointHeadroom|CreateRacesCheckpointReservation)$' \
  ./internal/machines
```

All three tests passed three times with the race detector and shuffle
seed `1797266303848318000`. All 12 queued resume cases passed. Integration
vet passed, no fixture schemas remained and the disposable cluster was
stopped and removed.

This verifies transactional decisions against declared capacities.
M2-01 remains open for measured capacity and installed host enforcement.
