# Runtime event cleanup across 64 operations, 14 December 2026

**A zero-row cleanup pass can leave eligible work behind.** In the
[fleet test](../../internal/operations/outbox_retention_scale_integration_test.go),
PostgreSQL skipped three transactions' locked rows. Rolling one transaction
back made its entire 257-row batch available to the following pass.
A caller can report committed deletions, but a single zero count cannot
establish that every worker finished.

## Workload and observed sequence

At `30fbb1dd2`, the store admitted 64 operations and committed running
and succeeded transitions for each. The fixture aged all 192 request and
transition events by seven days and marked them delivered. It added
12,256 runtime observations across the operations, with a different
highest revision for each operation, ranging from 160 through 223.
The highest revision was older than its predecessors. Revision 1 had
an active lease, revision 2 had an expired lease and revision 3 was recent.
The remaining eligible timestamps were equal.

1. With a one-hour test window, three open transactions each deleted 257
   of the 12,064 eligible observations and held their changes uncommitted.
2. A fourth connection committed eleven batches of 1,000 and one of 293.
   The next pass returned zero. All 64 admissions and 128 transitions
   replayed while all three transactions remained open.
3. Two transactions committed. Cleanup again returned zero. Rolling back
   the first transaction allowed cleanup to remove exactly 257 rows.
   The next pass returned zero.
4. Admissions and transitions replayed again. A comparison in both
   directions against saved rows matched every column of the 384
   remaining events. Each operation retained its request, two transitions,
   active lease, recent observation and highest runtime revision.

In a temporary archive, removing the operation ID comparison from the
supersession query made the last partial batch delete 356 rows instead of
293. The test detected all 63 excess deletions. The repository query and
[disabled default](outbox-retention-2026-12-14.md) are unchanged.

## Verification

Go 1.27.3 on macOS ARM64 ran the following against a clean archive and
a disposable PostgreSQL 16.16 cluster over a private Unix socket. Set
`SHAPEBOX_TEST_DATABASE_URL` to an isolated test administrator URL for
the role fixture.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^Test(RuntimeRetention.*|SeededOperationHistoryPlans)$' ./internal/operations
go vet -tags integration ./internal/operations
```

All 18 test executions and vet passed. No operation test schemas remained
before the server stopped. The seeded plan comparison again showed lower
estimated cost with the age index (2,176.06 to 679.08) and more shared
blocks accessed (959 to 1,351). Installed throughput and the
[retention decisions](../design/outbox-retention.md#7-human-questions)
remain open. The fixture adds no scheduler or migration.
