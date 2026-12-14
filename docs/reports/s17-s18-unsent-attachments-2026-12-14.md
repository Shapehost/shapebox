# Desktop and terminal connections after a lost reply, 14 December 2026

At `199890175`, both the [desktop](../../internal/httpapi/desktop.go)
and [terminal](../../internal/httpapi/terminal.go) gateways installed their
release callbacks only after receiving an attachment. When PostgreSQL
committed but the caller received an error, neither gateway had an
attachment to release. Each fixture found one consumed ticket and a live
lease. An immediate connection with a fresh ticket failed as busy.

At `35787ab66`, the [desktop store](../../internal/machines/desktop_ticket.go)
and [terminal store](../../internal/machines/terminal_ticket.go) try to
release the exact unsent attachment before returning the original error.
The release has an independent one-second deadline. It cannot clear a
replacement attachment with a different ID. No ticket is reactivated.

## Accounting and retry

The [desktop](../../internal/machines/desktop_commit_integration_test.go)
and [terminal](../../internal/machines/terminal_attachment_commit_integration_test.go)
fixtures check PostgreSQL after either a real rollback or a successful
commit with an injected acknowledgement error.

| Outcome | Desktop | Terminal |
|---|---|---|
| Rollback | No consumed ticket or attachment row | No consumed ticket, audit entry or active lease |
| Commit with lost reply and successful release | One consumed ticket, one retained revoked row, no live attachment | One consumed ticket, one audit entry, no attachment ID or expiry |
| Fresh ticket after either outcome | One live attachment until revocation | One live lease until release, one additional audit entry |

The retained desktop history still counts toward its storage limit.
Cleanup is best effort. If the database cannot confirm a release or
authority has changed, a fresh connection may remain busy until the lease
expires. These checks cover local storage and accounting. No remote
desktop or terminal was opened.

Both regression tests failed on the original code. A clean export of
`199890175` with the changes in `35787ab66` passed 42 top-level runs
under race detection in 66.156 seconds. Integration vet and the audit
suite passed. The runs used Go 1.27.3 and PostgreSQL 16.16 on macOS ARM64.
Both temporary clusters stopped.

Set `SHAPEBOX_TEST_DATABASE_URL` to an isolated test database.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^Test(Desktop|TerminalAttachmentCommitConfirmation|TerminalTicket)' ./internal/machines
go vet -p 1 -tags integration ./internal/machines
go test -p 1 -count=1 ./internal/audit
```
