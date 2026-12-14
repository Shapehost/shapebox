# Desktop session and attachment confirmation, 14 December 2026

At `82a0f43fb`, the store could return a session, discovery result,
grant, ticket or attachment alongside a commit error. At `0abd1d569`,
[desktop sessions](../../internal/machines/desktop.go),
[tickets and leases](../../internal/machines/desktop_ticket.go) and
[grants](../../internal/machines/desktop_grants.go) withhold those values
on commit errors. The caller cannot tell from the error alone whether
the database rolled back or committed.

## What happens after a lost reply

- Reuse the original desktop creation key for an identical request.
  Six concurrent retries in the fixture recovered a single session ID
  and discovery challenge. Repeating discovery preserved its first
  authorization time and ready result.
- Ticket issuance is separate from session creation. A committed issue
  whose response was lost still occupies one ticket slot until expiry.
  A fresh issue can use the second slot. Neither issue starts a stream.
- Consuming a ticket and creating its attachment commit together.
  A rollback leaves neither a consumed ticket nor an attachment.
  A committed operation whose reply was lost leaves one of each. The
  [follow-up cleanup](s17-s18-unsent-attachments-2026-12-14.md) attempts
  to mark that attachment revoked so the next connection can proceed.
- A rolled-back renewal retains the prior expiry. A committed renewal
  preserves the attachment identity and advances the expiry. A confirmed
  read recovers that expiry. Retrying revocation leaves one session,
  one historical attachment and no live attachment.

## Results and reproduction

Both regression cases failed on the original code. On macOS ARM64 with
Go 1.27.3 and PostgreSQL 16.16, the desktop store suite passed 27 top-level
runs. After adding concurrent creation retries, the two focused cases
passed six further runs and the loopback HTTP suite passed 18 runs.
All used race detection. Integration vet passed. The three disposable
database clusters stopped.

The [store fixture](../../internal/machines/desktop_commit_integration_test.go)
uses a [PostgreSQL driver wrapper](../../internal/machines/release_commit_integration_test.go)
that returns an error after a real rollback or commit. Set
`SHAPEBOX_TEST_DATABASE_URL` to an isolated test database.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^TestDesktop' ./internal/machines ./internal/httpapi
go vet -p 1 -tags integration ./internal/machines
```

These tests use local fixtures. They do not measure installed display
quality or prove a remote desktop works on physical hardware.
