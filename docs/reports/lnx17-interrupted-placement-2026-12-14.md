# LNX-17 interrupted placement on two simulated nodes

On 14 December 2026, [TestInterruptedCreateAcrossNodes](../../internal/machines/interrupted_placement_integration_test.go)
exercised the control plane with two enrolled node identities, distinct generation
hashes, one slot per node and a one-machine project quota. The test changes
heartbeat freshness in PostgreSQL to make B unavailable and A eligible.

| Interruption on B | Original request when only A is eligible | When B returns |
| --- | --- | --- |
| Before admission commits | A trigger rejects B's outbox insert. The transaction leaves no operation, machine, reservation, incarnation, command receipt, transition or outbox row. The same key admits once on A. | B receives no command. A keeps the assignment. |
| After fetching the command, before acknowledgement | The original key returns B's committed response. A receives no command and cannot acknowledge or report B's cleanup. | B receives the same command digest and acknowledges it. |
| After acknowledgement, before observation | The original key still returns B's response. A fresh key cannot bypass the held quota. | B gets no duplicate delivery and can report the verified stop. |

In both committed cases, the verified stop releases compute and retains the
disk. A cannot complete B's deletion. After B supplies the exact deletion
receipt, a **new request** starts a distinct machine on A. A late running
report from B stays historical and replaying its deletion releases nothing
again. The original operation ends at revision 1 with `failed`. A's operation
reaches revision 2 through `running` and `succeeded`. The test compares event
cursor tails, durable request results, outbox references and both reservations.

## Reproduction

The run used Go 1.27.3 and PostgreSQL 16.16 on Linux ARM64. The test executable
and disposable PostgreSQL cluster shared a container with external networking
disabled. Each case used a fresh migrated schema. All five tests passed three
times. Integration-tagged `go vet` passed for `internal/machines`.

With `SHAPEBOX_TEST_DATABASE_URL` set to a disposable local PostgreSQL database,
run the following from the repository root.

```sh
go test -tags integration -count=3 -v ./internal/machines \
  -run '^Test(InterruptedCreateAcrossNodes|AdmissionInterruptedTwoNodePlacement|N3InterruptedCreateDeleteReplay|CreateRetryAfterCommitBeforeAck|CreateRetryAfterAckBeforeObservationAndStaleCommands)$'
```

## Rollback during deletion settlement

A further run on 14 December forced the audit head lock to time out as B
submitted its exact deletion receipt, with only A ready for new work. This
happened after the transaction had written the release, transitions and
outbox records. Before the fix, in both acknowledgement windows,
[`CompleteDelete`](../../internal/machines/deletion.go) returned
`ResourcesReleased=true` alongside `audit.ErrHeadBusy`. PostgreSQL rolled
back and the [HTTP handler](../../internal/httpapi/nodes.go) already
discarded the result on error. No premature placement was observed.

The store now returns an empty result and no replay flag on settlement
failure. The two-node regression checks the following in both windows.

- The source still holds disk, the project quota rejects the replacement,
  and row counts, audit count and the pending deletion cursor stay unchanged.
- The exact receipt then commits once. A can accept the replacement.
  The deletion reaches revision 2 and a reconnect from revision 0 returns
  precisely the two committed transitions.
- Repeating the receipt after A has started preserves the same completion,
  one node audit event and an identical event history.

The first pooled three-pass run lost the PostgreSQL connection during
migration 59 in the third pass. The server entered recovery. Its cause was
unverified. Six tests then passed in each of three fresh PostgreSQL 16.16
clusters with networking disabled outside the container, a 460 MiB temporary
filesystem and `max_wal_size=96MB`. Each cluster ended with 160 MiB used.
Run this selection once per disposable database.

```sh
go test -tags integration -count=1 -v ./internal/machines \
  -run '^Test(InterruptedCreateAcrossNodes|AdmissionInterruptedTwoNodePlacement|SchedulingCreateRacesDeleteCompletion|AuditCompletionRollsBackWithItsReceipt|AuditMixedProducersConcurrently|DeletionAuthorizationReceiptAndRelease)$'
```

## Unconfirmed stop and publication releases

The [commit fixture](../../internal/machines/release_commit_integration_test.go)
uses a second connection pool on the same disposable PostgreSQL schema.
Its test driver performs a real rollback or commit, then returns an error
to the store. This tests the caller's response to a missing acknowledgement
without interrupting a live network.

Before `6f2d1ebd3`, stop completion returned `ComputeReleased=true` on
rollback, after a commit with a lost acknowledgement and on a failed replay.
The [stop test](../../internal/machines/audit_integration_test.go) checks that
rollback keeps the compute reservation, the successful commit leaves one
completion audit event and an exact retry recovers the committed result.

Before `6b83bc902`, publication delivery, cancellation and restore abort
each returned `released` with an error on rollback and failed replay.
All four completion methods now withhold the result on commit errors.
Retry the same receipt to learn the outcome. The publication tests check
staging, transfer and restore holds and the retained remote charge.

On macOS arm64 with Go 1.27.3 and PostgreSQL 16.16, seven stop and placement
tests and eight publication tests passed three times each with race detection.
Run each selection with `SHAPEBOX_TEST_DATABASE_URL` set to a disposable
database. Both local clusters stopped after the tests.

```sh
go test -p 1 -race -count=3 -tags integration -timeout=5m ./internal/machines \
  -run '^Test(AuditActorlessAdministrationAndLifecycle|AuditCompletionRollsBackWithItsReceipt|InterruptedCreateAcrossNodes|Stop)'
go test -p 1 -race -count=3 -tags integration -timeout=5m ./internal/machines \
  -run '^TestPublication(DispatchVerifiedReleaseRetainsRemoteCharge|CancellationDrainReleaseRetainsDebt|RestoreAbortDrainReceiptReleasesExactHolds|RestoreAbortOldStartWinnerPreservesNormalCleanup|CancellationOutboxFailuresRollbackEveryBoundary|DispatchAndCompletionOutboxFailureRollback|RestoreAbortTransactionRollbackAndStartRace|RestoreTerminalFailureReleasesThroughAbort)$'
```

## Runtime observation retries

At `dc3b42713`, runtime observations return a receipt only on a confirmed
commit. Five checks previously exposed incorrect results on rollback,
lost commit acknowledgement, replay commit failure and two delayed
reports for an earlier incarnation. A failed boot releases compute once
and retains disk. Exact retries leave observation, transition and outbox
counts unchanged. Historical retries leave a restarted machine untouched.

Nine PostgreSQL tests passed three times with race detection in 18.005
seconds, with no skips. Use a disposable database as above.

```sh
go test -p 1 -race -count=3 -tags integration -timeout=5m ./internal/machines \
  -run '^Test(Observation.*|RuntimeObservation.*|MachineListProjectsCurrentLifecycleOperation|StoppedFirstCreationOutcomeAndTerminalOperation|ConcurrentRuntimeReportsCannotReviveStopped|OlderRunningObservationDoesNotRefreshLiveness)$'
```

## Replacement during deletion on 26 December

For both interruption windows around command acknowledgment, an
`AFTER UPDATE` trigger paused deletion after the disk reservation changed
but before commit. PostgreSQL reported the same backend blocked by the
fixture transaction before and after the independent admission check.
With only A eligible, the replacement returned a quota error and no
machine. The durable row counts, original assignment, deletion cursor,
audit count and disk charge remained unchanged. After commit the
replacement ran on A and the original completion replayed once.

The one-machine limit and a separate 768 MiB disk limit each produced
the refusal. The disk case allowed two machines with sufficient CPU and
memory. PostgreSQL 16.16 passed `before_commit`, `before_ack`, `after_ack`,
`before_ack_disk_quota` and `after_ack_disk_quota` three times under the
race detector in 10.214 seconds. The disposable cluster was removed.

## Compute reuse after interrupted stop on 26 December

The [placement test](../../internal/machines/placement_interrupted_stop_integration_test.go)
gives the project two machine and disk slots but only one compute slot.
After successful boot on B, the stopped observation alone keeps compute
reserved until stop completion. After failed boot the verified stopped
observation itself releases compute.

Rolling back either release kept the replacement over quota. Committing
and losing the reply let A take the compute slot before B retried.
Repeating settlement preserved the release timestamp, assignments,
event history and both disk charges. The replacement request replayed
the same machine. Both boot outcomes and the five interrupted-create
cases passed three times with PostgreSQL 16.16 and the race detector
in 12.877 seconds. The nodes were simulated.

## Remaining installed evidence

[LNX-17](../security/findings-register.md#lnx-17) remains open. This test
simulates node reports and the loss of heartbeat. It gives no evidence that a
committed machine can move automatically while its source is unreachable.
[The two-host drill](../runbooks/lw18-two-host-lab.md) still needs an actual
host fault and [LW4 absence checks](../runbooks/lw4-create-family-kills.md) on
both hosts, including the runtime, network and disk resources.
