# Retention history after an interrupted pass, 14 December 2026

**A deleted machine now counts once across competing maintenance passes.**
The [session worker](../../internal/machines/session_retention.go) checks the
reboot hold in a fresh database statement after locking the machine. It
counts a retirement only after a transaction changes records and commits.
The [30-day session retention default](../session-record-retention.md),
publication grace period and manual publication deletion policy are unchanged.

## Session history and cleanup

At `988c6cc8c`, two maintenance workers that selected the same deleted
machine reported two retirements. In a separate case a reboot hold
appeared during the row lock wait. The database refused the stale write
with SQLSTATE 23514, preserving the records but failing the pass.

The [regression test](../../internal/machines/session_retention_retry_integration_test.go)
at `48ee27052` waits for PostgreSQL to confirm both workers are blocked
before releasing the lock. With no hold, the workers together count one
retirement and end all four live records. With the new reboot hold, both
passes succeed, report zero retirements and leave all four records live.
The synthetic hold tests the retention worker independently of reboot
admission.

A separate test ages terminal, desktop, transfer and preview records by
32 days. Terminal and desktop pruning commit first. The driver reports a
missing acknowledgement for the transfer and preview transactions.

| Database outcome | Operator history after the interruption | Next pass |
| --- | --- | --- |
| Rollback | Two tombstones. Both remaining records and their dependent rows stay intact. | Prunes the two remaining records. |
| Committed with lost replies | Four tombstones. All four records and dependent rows are gone. | Prunes zero records. |

Both interrupted calls report only the two confirmed counts. A further
pass reports zero. The test verifies owner, project, machine, record ID
and request key digest on each tombstone. No pruned key can create a
replacement. The event count stays fixed and the audit chain verifies
throughout.

## Publication history and charges

The [canceled upload sweep](s24-canceled-sweep-reassignment-2026-12-14.md)
now compares the operator recovery view with the tombstone at each stage.
At `d366393c9`, only the initial tombstone permits revocation. After one
orphan deletion and a collector change, the view reports `collecting`
and retains the full remote reservation. A short completion and a rolled
back completion leave it unchanged. When the complete report commits but
its reply is lost, the operator can already see `collected`, zero charge,
the matching release time and a receipt counting two deleted and two
protected chunks. Replays preserve that history. A separate run verifies
ordinary completion and replay without the injected fault.

## Verification

Go 1.27.3 on ARM64 macOS ran ten session tests and four publication
tests three times each under the race detector. All 42 top-level
executions passed against disposable PostgreSQL 16.16. Integration vet
passed. Each cluster was stopped and removed. The publication objects
were in memory. Installed workers, cloud billing and physical object
retention remain outside this evidence.

With `SHAPEBOX_TEST_DATABASE_URL` selecting an isolated database, run

```sh
go test -p 1 -race -count=3 -tags integration -timeout=5m \
  -run '^Test(SessionPruneRetryAfterPartialPass|SessionRetentionRechecksWaitingCandidates|SessionPruneInterruptedLeavesNoPartialBatch|DeletedMachine.*|RetireMachineSessions.*|SessionPruneTombstonesRecordsPastRetention|SessionPruneWaitsForProjectAdmissionLock)$' ./internal/machines
go test -p 1 -race -count=3 -tags integration -timeout=5m \
  -run '^Test(CanceledSweepResumesAfterReassignment|PublicationCollectionCommitConfirmation|PublicationCollectionProgressSurvivesReassignment|PublicationCollectionDispatchCommitConfirmation)$' ./internal/machines
```
