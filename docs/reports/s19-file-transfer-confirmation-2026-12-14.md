# File transfer transaction confirmation, 14 December 2026

Both [regressions](../../internal/machines/file_stream_commit_integration_test.go)
failed against `45eb02cf2`. The store returned a transfer even on rollback.
Discovery, preparation and cleanup could return a signed grant alongside
a commit error. Ticket issuance also returned a provisional ticket when
an active attachment prevented the update.

At `865525def`, [transfer operations](../../internal/machines/file_stream.go),
[tickets](../../internal/machines/file_stream_ticket.go) and
[cleanup](../../internal/machines/file_stream_cleanup.go) withhold results
until the transaction succeeds. The test driver either rolls back or
commits the real transaction before reporting the same acknowledgement
error to the store.

## Observed retry behavior

- Creation leaves no row on rollback. Losing the acknowledgement on the
  original write and its replay leaves one live row. A confirmed retry
  returns its original ID and input with the replay flag.
- Rolling back ticket consumption leaves the ticket usable. A lost
  acknowledgement after consumption spends the ticket. At `50cfa0ba1`
  it also left the transfer busy until an unsent lease expired. The
  follow-up at `77998fd92` gives cleanup one second to end that exact
  lease independently of the caller's deadline. A new ticket can then
  attach immediately. Late cleanup cannot end the replacement lease.
  If cleanup fails, the original lease still expires within 30 seconds.
- Release clears the ticket and attachment expiry. Cleanup retries retain
  exactly the prepare and release scopes. Until the release receipt commits,
  the upload still occupies its machine slot.
- Retrying the terminal receipt preserves the first end timestamp and
  returns the exact receipt. Cleanup finds no further work and the next
  upload can claim the slot.

## Small files

At `50cfa0ba1` the [small-file tests](../../internal/machines/guest_file_commit_integration_test.go)
also reproduced unconfirmed admissions, completed replays, reads, grants
and receipts. [The store](../../internal/machines/guest_file.go) now
withholds each result on error. Discovery and private command delivery
already withheld the payload when either transaction failed.

The tests exercise the slot shared with guest commands. One pending file
blocks a command. After completion, a retry returns the original file and
result without redelivery, the stored receipt stays unchanged, and a
command can claim the slot.

## Verification

At `77998fd92`, all 20 tests matching `^TestFile` passed without skips under
the Go 1.27.3 race detector on macOS ARM64. All four focused tests passed three
additional times each on a second disposable PostgreSQL 16.16 cluster.
Each cluster used a private Unix socket and fresh migrated schemas.

To repeat the focused tests, set `SHAPEBOX_TEST_DATABASE_URL` to a
disposable PostgreSQL database and run

```sh
go test -p 1 -race -count=3 -tags integration \
  -run '^TestFile.*CommitConfirmation$' ./internal/machines
```

These local tests use synthetic guest reports. Installed file delivery,
guest content verification and network interruption remain separate checks.
