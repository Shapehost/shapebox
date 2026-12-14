# Operation streams during runtime event cleanup, 14 December 2026

**An authenticated stream delivered both operation transitions while the
first cleanup transaction still held its deletion lock.** Reconnecting
after cleanup returned the exact remaining event frames at each cursor.
The [new integration test](../../internal/httpapi/operation_events_retention_integration_test.go)
exercises the [O3 preservation constraints](../design/outbox-retention.md#2-constraints)
with the HTTP handler, the operation store and PostgreSQL on schema 0102.

## Transaction order

1. Admit one operation. Age its revision-zero request by five days and
   mark it delivered. Insert four three-day-old runtime observations with
   independent revisions 1 through 4. Claim observation 2 with a one-minute
   lease. The fixture uses Claim and Ack only to exercise lease behavior.
2. Open the authenticated server-sent event stream and read the request.
   Begin a one-row cleanup with a one-hour test window. A fixture trigger
   pauses the transaction after deleting observation 1. The test verifies
   the wait through PostgreSQL's blocking process IDs.
3. Run a second cleanup with a ten-row limit. It removes only observation
   3. The first transaction still holds observation 1, the lease protects
   observation 2 and observation 4 has the highest runtime revision.
   Acknowledge observation 2 while the first cleanup remains blocked.
4. Commit the running and succeeded transitions. The open stream delivers
   revisions 1 and 2 and closes normally before the test releases the
   first transaction. The first cleanup then confirms exactly one deletion.
5. The next two cleanup passes remove one row and zero rows. The acknowledged
   runtime observation is gone. Its stale acknowledgement fails. Runtime
   revision 4 remains. The full request and transition rows compare equal
   before and after the final passes. Both transition retries return the
   original revisions without a new write.

The HTTP client reconnects with no cursor and after revisions 0, 1 and 2.
It receives respectively three, two, one and zero event frames. Each frame
matches the original bytes. Neither runtime notifications nor the fixture's
private payload marker appears in the stream. All stream slots are released.

## Verification

A clean archive of `00934c3a6` passed three runs of the new test with
race detection on macOS ARM64, Go 1.27.3 and disposable PostgreSQL 16.16
over a private Unix socket. Eleven related checks passed with race
detection across operations, auth, HTTP and machines. Integration-tagged
`go vet` passed for HTTP and operations.

Two separate changes to that temporary archive confirmed the test detects
loss of either protection. Removing the lease condition and allowing an
observation to count itself as a newer revision each caused the competing
cleanup to remove two rows when only one was eligible.

With `SHAPEBOX_TEST_DATABASE_URL` set to a disposable PostgreSQL database,
run the new check with

```sh
go test -p 1 -race -count=3 -tags integration \
  -run '^TestRuntimeRetentionOperationStream$' ./internal/httpapi
```

This extends the [earlier retention checks](outbox-retention-2026-12-14.md).
Cleanup stays disabled by default. The fixture supplies no installed
performance measurement. D-06 remains open for the
[owner decisions](../design/outbox-retention.md#7-human-questions)
on retention windows, operation history, idempotency and the separate
runtime observation table.
