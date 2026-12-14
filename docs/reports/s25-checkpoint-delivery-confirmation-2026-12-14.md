# Checkpoint delivery across transaction failures

At `f723b35e7` the [checkpoint store](../../internal/machines/checkpoint_delivery.go)
withholds pending work and signed grants when the database cannot confirm
the delivery transaction. Discovery and resume completion also return an
empty operation and a false replay flag on commit error. The caller must
retry the same receipt to distinguish rollback from a lost reply.

The [fixture](../../internal/machines/checkpoint_delivery_commit_integration_test.go)
first reproduced nonempty results with injected commit errors for all
three delivery states. It then exercised the corrected store on disposable
PostgreSQL databases.

- Discovery, suspension and resume each returned no command or grant after
  rollback and after a lost commit response. Confirmed retries returned
  the same pending operation and a nonempty grant.
- A discovery rollback left the original discovering state. After a lost
  acknowledgement the checkpoint was suspending. Repeating the receipt
  confirmed the saved result.
- Resume rollback left the runtime observation and audit counts unchanged.
  A lost reply followed by further retries left exactly one new observation
  and one new audit event.

The focused race test passed three times. After tightening the rollback
state assertion, all 14 selected top-level tests passed without skips.
Integration vet passed. The broader selection was:

```sh
go test -p 1 -race -v -count=1 -tags integration -timeout=12m \
  -run '^Test(ManagedCheckpoint|CheckpointDelivery|CheckpointDiscovery|CheckpointNetwork|AuditCheckpoint)' ./internal/machines
```

This is store evidence with synthetic node receipts. It does not show
installed helper delivery or guest continuity. See the separate
[admission](s28-idle-lifecycle-confirmation-2026-12-14.md) and
[collection](s25-checkpoint-collection-confirmation-2026-12-14.md) checks.

## Transition delivery

The [transition regression](../../internal/machines/checkpoint_transition_delivery_commit_integration_test.go)
reproduced a provisional preparation, grant and completion result on
commit failures. At `d2d130614` the public store methods return empty
results in these cases. The fixture checks the stored preparation, grant
count and operation state during rollback, lost acknowledgement and
repeated delivery. A confirmed retry must return the receipt for the
same execution. The grant count remains one.

Both `TestCheckpointTransitionDeliveryCommitConfirmation` and
`TestNodeMaintenancePlanTransitionStopObservationCleanup` passed three
times each under the race detector in a fresh PostgreSQL cluster.
The maintenance test covers the normal path through observation and
cleanup. No physical host transition ran.

## Selection, observation and cleanup

At `64f00bb52` the [selection and lookup test](../../internal/machines/checkpoint_transition_delivery_commit_integration_test.go)
checks that a failed read transaction returns neither the selected
command nor a positive grant lookup. Confirmed recovery reads preserve
the recorded authorization interval. The observation test checks both
challenge delivery and the replay flag. Each passed three times with
race detection against a disposable database.

The previous [source guard](../../internal/machines/multi_generation_guards_test.go)
required the signed grant and the commit error in the same return
statement. It now checks the full sequence after signing, including an
empty result on commit error. The clean source test passed all 24
mutation cases. The native machines race suite and integration vet passed.
A direct scan of the shared directory also found copies of source code
in temporary build trees. The clean test used tracked sources plus the
changes being tested.

At `e330e0dac`, cleanup and collection admission also withhold the
operation and replay flag on commit error. Both rollback cases returned
a provisional operation before the fix. Each updated fixture passed
three times under race detection. A lost acknowledgement and repeated
admission with the original key produced one audit event. The fixtures
also check that a failed delivery transaction exposes no execution or
grant, then complete cleanup or collection with a confirmed delivery.
