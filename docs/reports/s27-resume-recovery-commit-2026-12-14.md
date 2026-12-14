# Resume recovery after a missing commit acknowledgement, 14 December 2026

At `0c53ba078`, recovery methods could return a probe, signed grant,
operation, replay flag, preparation request or result with a commit error.
Both recovery and repair returned provisional data after PostgreSQL rolled
back. A commit can also succeed while its acknowledgement is lost.

The [probe and observation](../../internal/machines/checkpoint_recovery.go),
[ordinary admission](../../internal/machines/checkpoint_ordinary_recovery.go),
[delivery](../../internal/machines/checkpoint_ordinary_recovery_delivery.go)
and [repair](../../internal/machines/checkpoint_ordinary_recovery_repair.go)
methods now withhold these values on commit errors. Retry admission with
the same key. Resubmit an identical terminal receipt to learn whether the
original write succeeded. Each successful authorization writes its own
grant record, even when the previous acknowledgement was lost.

## PostgreSQL checks

The [recovery tests](../../internal/machines/checkpoint_recovery_commit_integration_test.go)
use a [driver fixture](../../internal/machines/release_commit_integration_test.go)
that completes a real rollback or commit before returning an error.

- A confirmed observation preserves the running intent and compute hold.
  The observed state changes to `recovery_required` with exactly one new
  revision and one runtime observation event.
- A rolled-back preparation stores no request. A committed one survives a
  missing acknowledgement. The tests wait out the full 35-second grant
  drain before preparing each recovery and repair.
- A rolled-back authorization leaves zero grant records. A committed
  authorization with a lost reply leaves one. A successful retry leaves
  two. The store returns a grant only after confirmation.
- The recovery and any completing repair each record one transition event
  after receipt replay. The original operation, resume attempts, machine
  and reservations retain their pre-completion values.

## Reproduction

On macOS ARM64, Go 1.27.3 and PostgreSQL 16.16 passed both new
race-enabled tests and integration vet. This run took 111.711 seconds
using a clean export of `0c53ba078` with the changes in `de89f93ae`.
The original regression run failed for the post-resume probe, ordinary
recovery and repair. Both disposable clusters stopped.

Use an isolated PostgreSQL database for `SHAPEBOX_TEST_DATABASE_URL`.

```sh
go test -p 1 -race -v -count=1 -tags integration -timeout=10m \
  -run '^Test(CheckpointRecovery|OrdinaryRecovery|OrdinaryResumeRecovery|OrdinaryRepairExplicit)' ./internal/machines
go vet -p 1 -tags integration ./internal/machines
```

These store tests use simulated runtime evidence. They do not establish
independent host fencing, actual recovery on a second machine or L18.
