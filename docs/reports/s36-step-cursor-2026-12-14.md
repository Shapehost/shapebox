# S36 operation metrics during runtime cleanup · 14 December 2026

The [cursor test](../../internal/machines/outbox_retention_cursor_integration_test.go)
runs the [step reader](../../internal/machines/observability.go) alongside
[opt-in runtime event cleanup](../../internal/operations/outbox_retention.go).
It seeds 4,097 operations with two settled transitions each. All 8,194
transitions have the same timestamp. Each operation starts a different
number of seconds earlier. The expected queue and total durations therefore
identify each operation independently of the ordering query.

## Page boundaries

A saved cursor before the fixture timestamp reads 12,291 samples across
four pages. Each running transition produces one queue sample. Each
successful transition produces an execution sample and a total sample.

| Page | Requested transition limit | Transitions read | Last operation | Last key |
| --- | ---: | ---: | --- | --- |
| 1 | 2,047 | 2,047 | 00001024 | running |
| 2 | 2,048 | 2,048 | 00002048 | running |
| 3 | 4,096 | 4,096 | 00004096 | running |
| 4 | 2,048 | 3 | 00004097 | succeeded |

A separate transaction locks 257 superseded runtime events. Cleanup commits
three batches of 1,000 deletions and one of 840, then reports zero.
Rolling back the lock holder allows a further 257 deletions. The final
pass returns zero. In both directions a full-row comparison confirms that
the 16,388 remaining events match the saved requests, transitions and
highest runtime revisions. Operation and transition counts are unchanged.

Each page is retried after cleanup using its incoming cursor. A canceled
context returns no samples and preserves that cursor. The successful retry
returns identical ordered samples and the same outgoing cursor. Reading
the tail returns no additional samples.

In a temporary source copy, omitting the transition key from the cursor
predicate skipped operation 00001024's success on page two.
The altered reader still returned 3,072 samples for that page but ended
at the success of operation 00002048. The test detected the wrong page.

## Verification and limits

A source export of `5f5595803` with test revision `8ffc98a66` ran six tests
three times each under race detection on macOS ARM64, Go 1.27.3 and
PostgreSQL 16.16. Integration vet passed. The disposable cluster used a
private Unix socket. No machine or operation fixture schemas remained
before shutdown. Set `SHAPEBOX_TEST_DATABASE_URL` to an isolated test
database to reproduce.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^Test(RuntimeRetentionSettledStepCursor|RuntimeRetentionDuringObservation|OperationStepSamplesFromTransitions|SeededOperationHistoryPlans|RuntimeRetentionFleetRollback|RuntimeRetentionPreservesReplay)$' \
  ./internal/machines ./internal/operations
go vet -p 1 -tags integration ./internal/machines ./internal/operations
```

This tests a supplied cursor over committed rows. The live metrics process
initializes a zero cursor at the settled time. Transactions that commit
later than the settling delay can still be missed. The [retention policy
questions](../design/outbox-retention.md#7-human-questions) remain open.
No production setting, schema or reader changed.
