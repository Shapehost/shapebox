# Runtime cleanup when cancellation or confirmation is lost, 14 December 2026

A [blocked deletion test](../../internal/operations/outbox_retention_timeout_integration_test.go)
reproduced a database wait that outlived its client at `8f17ae1e2`.
PostgreSQL was still waiting with the batch locked more than a second
after the client reported failure. The test held a table needed by an
after-delete trigger and prevented the fixture's driver from opening a
second connection for cancellation. PostgreSQL's blocking process IDs
confirmed that the deletion reached the trigger.

At `089665b1e`, [runtime cleanup](../../internal/operations/outbox_retention.go)
uses the remaining client deadline to set a transaction-local PostgreSQL
statement timeout before deleting rows. A shorter database timeout still
applies. The setting does not persist in the connection pool. A caller
without a deadline keeps the existing database behavior. The control
plane already supplies a five-second deadline for each pass.

The timeout bounds an individual server statement. It does not impose a
single end-to-end deadline on network delivery, rollback or commit.
The test uses a two-second client deadline. The server stopped waiting
without the fixture releasing its gate. The failed pass counted zero
deletions. Retrying removed 1,000 rows, then one, then zero. The same
operation could still be replayed. A second fixture checked original
session timeouts of zero, one second and one minute with a five-second
client deadline.

## Lost commit reply

The [scheduler test](../../cmd/control-plane/outbox_prune_integration_test.go)
at `4928b84bb` starts with 2,002 old runtime observations. It runs the
control plane's immediate cleanup pass four times with the same metrics
registry. A driver wrapper commits the first transaction before returning
an error. Each subsequent pass uses the normal driver.

| Pass | Runtime rows left | Confirmed deletions in the counter | Loop failures |
| --- | ---: | ---: | ---: |
| Lost reply | 1,002 | 0 | 1 |
| First retry | 2 | 1,000 | 1 |
| Second retry | 1 | 1,001 | 1 |
| No more eligible rows | 1 | 1,001 | 1 |

The highest runtime revision survives. The counter reports confirmed
deletions only. It cannot reconstruct rows deleted by an earlier
transaction whose reply was lost.

## Verification

Go 1.27.3 on macOS ARM64 ran both selections three times against
disposable PostgreSQL 16.16 clusters on private Unix sockets. All 24
operation checks and 12 scheduler checks passed under race detection
without skips. To repeat, set `SHAPEBOX_TEST_DATABASE_URL` to an isolated
test database supporting the split-role fixture.

```sh
go test -p 1 -race -count=3 -tags integration \
  -run '^Test(RuntimeRetention.*|SeededOperationHistoryPlans)$' ./internal/operations
go test -p 1 -race -count=3 -tags integration \
  -run '^TestOutboxPruning' ./cmd/control-plane
```

Cleanup remains opt-in. The [retention decisions](../design/outbox-retention.md#7-human-questions)
for operation history, idempotency and separate runtime observations
remain open. These local checks provide no production performance estimate.
