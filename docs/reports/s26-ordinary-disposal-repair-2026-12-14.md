# Ordinary disposal repair retries, 14 December 2026

The [repair regression](../../internal/machines/checkpoint_ordinary_disposal_repair_integration_test.go)
uses one initial disposal and three repair generations. Before the fix,
losing the first repair authorization acknowledgement and its replay
acknowledgement left six grants in the shared history. Repair admission,
selection, preparation and authorization returned populated results on
commit error.

The [repair store](../../internal/machines/checkpoint_ordinary_disposal_repair.go)
now withholds the results on commit errors. After checking that a repair is
still current and its issuer still authorized, it can reuse an existing
grant that verifies for the same execution and repair operation under the
current key. This preserves the signature and expiry across exact retries.

The fixture checks the following outcomes.

- Rollback leaves no repair row. Reusing the request key after a lost
  acknowledgement retains one repair row and one additional audit event.
- A rollback leaves no preparation. A committed request remains available
  after a lost acknowledgement.
- The initial execution and three repair generations use four entries in
  the 16-entry history. An older generation cannot obtain new authority.
- A terminal receipt from the original execution can still settle the
  disposal. Completion releases one copy and preserves predecessor and
  machine allocations.

## Verification

At `4e58982f5` the three-generation retry regression passed with four grants
on two disposable PostgreSQL 16.16 clusters. Go 1.27.3 ran the tests under
the race detector on macOS ARM64. Each fixture used a fresh migrated schema
and a private Unix socket.

Run the two repair cases with `SHAPEBOX_TEST_DATABASE_URL` set to a disposable database.

```sh
go test -p 1 -race -count=1 -tags integration \
  -run '^TestOrdinaryDisposal(ExplicitRepair|PriorTerminal)' ./internal/machines
```

The [initial disposal checks](s26-ordinary-disposal-confirmation-2026-12-14.md)
cover the first grant. These fixtures use synthetic receipts and do not
establish installed object removal or guest recovery.
