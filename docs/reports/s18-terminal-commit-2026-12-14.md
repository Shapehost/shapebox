# Terminal transaction results, 14 December 2026

A caller that receives a commit error cannot determine whether PostgreSQL
applied the transaction. The [terminal store](../../internal/machines/terminal_session.go)
now returns an empty session and clears the creation replay flag on that
error. The [ticket purge](../../internal/machines/terminal_ticket.go)
reports zero confirmed deletions. A zero count with an error leaves the
database outcome unknown.

## Local verification

The [driver fixture](../../internal/machines/release_commit_integration_test.go)
performed a real rollback or commit and returned the same error to the
caller. Before the fix, both cases reported 256 deletions. Creation,
replay, lookup, epoch binding, phase changes and closure returned
unconfirmed session data. A failed replay also returned a positive
replay flag.

The [purge test](../../internal/machines/terminal_ticket_commit_integration_test.go)
started with 257 expired rows in each case. Each retry counted only the
rows removed in that confirmed transaction.

| First transaction | Rows left after the error | Counts on successful retries |
| --- | ---: | --- |
| Rolled back | 257 | 256, 1, 0 |
| Committed with lost acknowledgement | 1 | 1, 0 |

The [session test](../../internal/machines/terminal_session_commit_integration_test.go)
retried creation with the same key and found one durable row. For epoch
binding, transition to uncertain and closure, a rollback preserved the
entire prior session. A committed update advanced its revision once. The
test read back the current revision before retrying and verified that
the retry preserved the session and open IDs and the committed revision.

The terminal suite passed in 18.757 seconds on a disposable PostgreSQL
16.16 cluster using a private Unix socket, Go 1.27.3 and synthetic data.
The catalog contained no leftover test schemas. The server stopped and
its temporary directory was removed. To repeat, set
`SHAPEBOX_TEST_DATABASE_URL` to an isolated disposable database.

```sh
go test -p 1 -race -v -count=1 -tags integration -run '^TestTerminal' ./internal/machines
go vet -p 1 -tags integration ./internal/machines
```

The exercise covers database results. Installed reconnect, failover and
guest cleanup remain separate [L02](../plans/completion/delegation.md#l02)
checks.
