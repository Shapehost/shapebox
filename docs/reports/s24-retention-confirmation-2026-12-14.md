# Independent retention review, 14 December 2026

The [retirement changes](s24-retention-retry-2026-12-14.md) at
`48ee27052` and the publication accounting checks at `d366393c9`
passed an independent rerun. No product or retention policy changes
were needed.

## A missing commit reply during a two-machine pass

The [new test](../../internal/machines/session_retention_confirmation_integration_test.go)
at `df127ec99` gives each deleted machine a terminal, desktop, preview
and undispatched file transfer. The first machine commits normally.
The driver reports a commit error for the second machine. In all three
cases the worker returns the error and counts just the first machine.

| Second transaction | Records immediately after interruption | Retirements on two successive retries with limit one |
| --- | --- | --- |
| Rollback | Four records still live | 1 then 0 |
| Rollback followed by a reboot hold before retry | Four records still live | 0 then 0 |
| Committed but reply lost | All four records ended | 0 then 0 |

The test reads the database phases, revocation and end times directly.
PostgreSQL row versions confirm that retries leave the first machine
untouched and avoid rewriting held or already retired records on the
second. The reboot hold is synthetic. The existing lock-wait test
separately verifies that the worker sees a hold committed while it waits
for the machine lock.

## Reproduction and limits

On ARM64 macOS with Go 1.27.3 and disposable PostgreSQL 16.16, both
[original selections](s24-retention-retry-2026-12-14.md#verification)
passed three times at `08d354f2d` under the race detector. All 42
top-level executions passed with no skips. This includes publication
reassignment, reservation release and replay against the in-memory
object fixture. The new test passed three times on `d195aa716` with
the test file added. Both standard and integration vet passed for
`internal/machines` at `df127ec99`.

All four tests in the combined selection passed without skips on a clean
archive of `df127ec99`. Each temporary cluster was stopped and removed.
To repeat the check, point `SHAPEBOX_TEST_DATABASE_URL` to an isolated
test database and run

```sh
go test -p 1 -race -v -count=1 -tags integration -timeout=5m \
  -run '^Test(SessionRetirementUnconfirmedSecondMachine|SessionRetentionRechecksWaitingCandidates|CanceledSweepResumesAfterReassignment|SessionPruneRetryAfterPartialPass)$' ./internal/machines
```

These fixtures exercise database state and worker responses. They do
not establish installed reboot behavior, physical object deletion or
external billing. Retention duration and legal approval remain separate.
