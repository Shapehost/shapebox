# Checkpoint damage diagnosis and fence confirmation, 14 December 2026

At `cc5a69d83`, a commit error could accompany a populated probe, grant,
observation, fence operation, operator report or replay flag. The
[diagnosis](../../internal/httpapi/checkpoint_damage.go) and
[fence](../../internal/httpapi/checkpoint_damage_fence.go) handlers
already checked for errors before writing a successful response.

At `55acad7da`, the [diagnosis store](../../internal/machines/checkpoint_damage.go)
and [fence store](../../internal/machines/checkpoint_damage_fence.go)
withhold results on a failed commit. The operator report also discards
partial data if reading either diagnoses or fences fails. Retry the
original probe request, observation or fence key to learn the outcome.
An acknowledgement can be lost after the database commits.

## Recovery checks

The [integration fixture](../../internal/machines/checkpoint_damage_commit_integration_test.go)
uses a [driver wrapper](../../internal/machines/release_commit_integration_test.go)
to return an error after rollback or commit. One simulated D4 diagnosis
follows a resume attempt through fencing.

- An unanswered challenge survives a lost acknowledgement with its
  original ID. Replaying a diagnosis retains one record. The diagnosis
  alone leaves machine state and reservations unchanged.
- A rolled-back fence admission leaves the checkpoint resuming. After a
  successful commit and an interrupted replay, the same key recovers one
  operation, one request event and one audit entry.
- An unconfirmed node read or signing transaction delivers no work or grant.
  A confirmed retry delivers the command and verifies its grant.
- The tenant machine list and operator report agree on `fencing` before
  completion and `fenced` afterward. The confirmed terminal operation
  releases compute and retains the disk and checkpoint reservations.

The regression test failed before the change. A clean export of
`eb38d916c` with the changes in `55acad7da` passed 33 top-level runs
under race detection in 32.522 seconds. Integration vet passed. The
runs used macOS ARM64, Go 1.27.3 and PostgreSQL 16.16. Both disposable
clusters stopped.

Set `SHAPEBOX_TEST_DATABASE_URL` to an isolated test database.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^TestCheckpointDamage' ./internal/machines
go vet -p 1 -tags integration ./internal/machines
```

This checks database behavior with simulated damage and a synthetic
helper receipt. It cannot establish physical disk recovery or independent
host fencing.
