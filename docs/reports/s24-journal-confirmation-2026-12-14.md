# Publication journal and collection retries, 14 December 2026

At `719e7a5aa` two [PostgreSQL regressions](../../internal/machines/publication_journal_commit_integration_test.go)
reproduced a provisional journal retirement and a cancellation refusal
returned alongside commit errors. In `f54a064ea` the
[journal store](../../internal/machines/publication_journal_retention.go)
withholds both results and the retirement replay flag until confirmation.

## Observable effects

A node needs the retirement confirmation before it can discard its journal
record. A rollback leaves no retirement. Losing the acknowledgement on the
first write and on replay leaves one retirement with its original timestamp.
The confirmed retry matches the stored receipt. The remote reservation
remains held.

A cancellation refusal counts observations. Rollback leaves no visible
refusal. One committed report with a lost reply and another with a confirmed
reply count as two observations, retaining the first refusal time and the
same cancellation operation. The publication stays canceling and holds
its remote reservation.

The [collector](../../internal/machines/publication_collection_scale.go)
already withheld the plan on failure. The additional test interrupts each
transaction separately. A committed collector report can remain visible
without starting work. Selection consumes no attempt. Only the committed
handout starts a lease and records one run. After losing that response,
the next paged handout returns attempt two. This extends the earlier
[progress and reassignment checks](s24-collection-confirmation-2026-12-14.md).

## Verification

All 26 tests matching `^TestPublication(Journal|CancellationRefusal|Collection|Stranded)`
passed without skips under the Go 1.27.3 race detector on macOS ARM64.
The three focused tests passed three additional times each. The two
runs used separate disposable PostgreSQL 16.16 clusters on private Unix
sockets with fresh migrated schemas.

Run the focused checks against a disposable `SHAPEBOX_TEST_DATABASE_URL`.

```sh
go test -p 1 -race -count=3 -tags integration \
  -run '^TestPublication(JournalRetirement|CancellationRefusal|CollectionSelection)CommitConfirmation$' \
  ./internal/machines
```

These fixtures simulate node reports and database commit errors. They do
not exercise an installed node journal or remove objects from a live backend.
