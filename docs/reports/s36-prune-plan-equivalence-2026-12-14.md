# Runtime cleanup under two query plans · 14 December 2026

The [seeded growth test](../../internal/operations/growth_integration_test.go)
now checks the rows affected by each cleanup trial before rolling back.
PostgreSQL reported zero rows at the root of both plans because the
[delete statement](../../internal/operations/outbox_retention.go) returns
no tuples. Both executions removed the same 100 superseded events.

## Fixture and result

The fixture creates 8,192 operations with two runtime revisions each.
Sixteen operations share each first revision timestamp. The 100th deletion
therefore falls four rows into a group of sixteen. A saved table contains
all second revisions and all first revisions after operation 100. Each
trial compares every column of the remaining 16,284 events against this
table in both directions. The test restores the index and all 16,384
events after each trial.

| Plan | Estimated cost | Shared blocks hit or read | Verified survivors |
| --- | ---: | ---: | ---: |
| Without the age index | 2,176.07 | 959 | 16,284 |
| Using the age index | 689.59 | 1,083 | 16,284 |

The repeated timestamps change the distribution from the [earlier
trial](outbox-retention-2026-12-14.md). Compare only the two plans in
this table. These figures do not establish installed throughput. No
retention window, migration or production query changed.

A temporary Go overlay reversed the event ID ordering within ties.
The first trial still left 16,284 events and the full comparison failed,
detecting the wrong batch despite the correct size.

## Verification

Go 1.27.3 on macOS ARM64 ran against a disposable PostgreSQL 16.16 cluster
on a private Unix socket. All 18 integration executions and vet passed.
The three plan comparisons returned identical measurements. Zero operation
test schemas remained before shutdown. To reproduce, set
`SHAPEBOX_TEST_DATABASE_URL` to a disposable database with an administrator
role for the split-role fixture.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^Test(RuntimeRetention.*|SeededOperationHistoryPlans)$' ./internal/operations
go vet -p 1 -tags integration ./internal/operations
```

The separate unit suite (`go test -p 1 -count=1 ./internal/operations`)
passed in a clean source export with the updated fixture. In the shared
checkout the source guards also scanned duplicate sources under
`.claude/worktrees` and `output` and failed. The guard rules are unchanged.
