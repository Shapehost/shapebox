# Preview attachment confirmation, 14 December 2026

At `45eb02cf2`, a lost acknowledgement after a committed preview attach
left the gateway reservation released but the new database slot occupied.
A fixture starting with one active stream ended with two live attachment
rows. The caller also received an attachment and grant alongside the error.

At `0501e1261`, the [attachment store](../../internal/machines/preview_session.go)
withholds that result and tries to discard the unsent attachment. The
cleanup identifies the exact attachment, browser session and preview host.
It runs with its own one-second deadline because the original request may
have ended. The caller still receives the original commit error. The
[route](../../internal/machines/preview.go) and [grant](../../internal/machines/preview_grants.go)
methods also withhold provisional results.

## What the tests establish

The [integration fixture](../../internal/machines/preview_commit_integration_test.go)
uses a [driver wrapper](../../internal/machines/release_commit_integration_test.go)
to report an error after rollback or commit.

- Reusing the creation key recovers one route and its original challenge.
  A ticket issue with a lost reply can occupy a ticket slot. Committed
  consumption records one browser session and one consumed ticket.
- The gateway release callback runs exactly once for each failed attach.
  Rollback leaves no attachment or event for that attempt. On a committed
  attach with a lost reply the audit event remains, but the unsent row is
  removed. The original stream remains active and a fresh attach succeeds.
- A confirmed read distinguishes the original lease after rollback from
  the extended lease after commit. Revoking the route ends live attachments.

**Limit.** Cleanup is best effort. If the database is unavailable or the
row is still invisible, the slot may remain occupied until lease expiry.
The row can still count toward retained history. These tests use synthetic
hosts and local database records. They make no DNS or public preview changes.

Both new regression cases failed on the original code. A clean export
of `45eb02cf2` with the changes in `0501e1261` passed 45 top-level runs
under race detection in 67.745 seconds. Integration vet and the audit
suite passed. The runs used macOS ARM64, Go 1.27.3 and PostgreSQL 16.16.
Both disposable clusters stopped.

Set `SHAPEBOX_TEST_DATABASE_URL` to an isolated test database.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^Test(Preview|SEC08RevokedPreview)' ./internal/machines
go vet -p 1 -tags integration ./internal/machines
go test -p 1 -count=1 ./internal/audit
```
