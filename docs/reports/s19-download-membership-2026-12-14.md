# Download interruption and cleanup after membership changes, 14 December 2026

At `823970b35` the [gateway fixture](../../internal/httpapi/file_stream_integration_test.go)
covers a download stalled immediately after one full 64 KiB chunk.
The existing upload check covers the opposite direction. A separate
[store test](../../internal/machines/file_stream_membership_integration_test.go)
follows an authorized read through cleanup, membership restoration and
retention. The first runs of both scenarios passed on the existing
implementation. These changes extend test coverage only.

## Gateway

A synthetic node prepares a 384 KiB file. A browser-side WebSocket
client receives exactly the expected first frame, including its header
and payload. The node withholds the remaining chunks and the terminal
frame. The project owner removes the operator through the provisioning
service. The browser sends no additional application message.

The gateway closes the connection with `4401 unauthorized`. The user
remains logged in. Further ticket and release requests return HTTP 403.
The simulated node sees EOF. System cleanup selects the original transfer
in `releasing` with no terminal receipt. Already delivered bytes cannot be
recalled. The stalled fixture makes no claim about how much a continuously
sending node could deliver between authorization checks.

## Membership restoration and delayed results

1. Remove an operator after a read is authorized. The next authorization
   fails. System cleanup clears the ticket and attachment expiry and keeps
   the transfer open pending the guest release.
2. Restore the operator's membership before that receipt arrives. The old
   attachment cannot renew and the transfer cannot issue another ticket.
   The machine slot stays occupied.
3. Submit the earlier read's delayed `streamed` report. The phase stays
   `releasing` with no release receipt. A cleanup retry supplies a release
   grant for the original command.
4. Submit the exact release receipt twice. The transfer remains released.
   A late read report is refused. Replaying the original request key
   returns the same record. A different key can claim the machine slot.
5. The default retention pass keeps the recent release. Age only its end
   timestamp by 31 days in the disposable fixture. The next two bounded
   passes prune one file transfer and zero file transfers. The original
   owner, machine, project and request key digest remain in the tombstone.
   The old key and a late release receipt are refused. The new transfer
   still replays with its original identity.

## Verification

Go 1.27.3 on macOS ARM64 ran both selections three times against
separate disposable PostgreSQL 16.16 clusters on private Unix sockets.
All 12 HTTP and 45 store executions passed under race detection without
skips. A temporary copy changed delayed stream handling to return the
transfer to `prepared` during release. The new store test failed at
the delayed report as expected.

Set `SHAPEBOX_TEST_DATABASE_URL` to an isolated test database and run

```sh
go test -p 1 -race -count=3 -tags integration \
  -run '^TestFileStreamHTTP' ./internal/httpapi
go test -p 1 -race -count=3 -tags integration \
  -run '^TestFileTransfer' ./internal/machines
```

These fixtures do not establish installed guest spool removal, guest
parser review, container behavior or elapsed production retention.
BRW-04 remains open for those independent checks.
