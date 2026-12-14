# X07 operation feed continuity · 14 December 2026

The [HTTP fixtures](../../internal/httpapi/change_feed_continuity_integration_test.go)
exercise the existing [operation stream](../../internal/httpapi/operation_events.md)
with a real session, a local HTTP server and a disposable PostgreSQL database.
They cover two cases where a stream must withhold otherwise valid events.

## Retained history limit

Current writers produce at most three lifecycle notifications per operation.
The fixture directly seeds 64 notifications to exercise the protocol
limit. Transition timestamps run backwards with ties. The stream delivers
revisions 0 through 63 in order. Reopening after 0, 31, 62 and 63 returns
byte-identical suffixes of 63, 32, one and zero notifications respectively.
Every frame fits the 2 KiB limit. A cursor at 64 yields HTTP 409
`event_cursor_ahead`.

Adding a 65th row yields HTTP 409 `event_history_unavailable` before any
stream starts. This holds both while the recorded head remains at 63 and
after it advances to 64. Fresh connections, reconnects at 62 and reconnects
at the recorded head all receive the refusal. A temporary Go overlay
reduced the [reader](../../internal/auth/operation_events.go) query limit
from 65 to 64. The stale head then appeared valid and the test caught an
incorrect HTTP 200.

## Gap during an open stream

The client resumes after revision 0 and reads revision 1. One database
statement removes revision 0, advances the head and inserts the terminal
revision 2. The open stream closes without sending revision 2 and releases
its slot. Both a new request and a reconnect after revision 1 receive
HTTP 409 `event_history_unavailable`. Refreshing current operation state
remains separate from recovering missing history.

## Verification

Set `SHAPEBOX_TEST_DATABASE_URL` to an isolated test database.

```sh
go test -p 1 -race -v -count=1 -tags integration -timeout=5m \
  -run '^Test(ChangeFeed|OperationSSE|OperationEvents|OperationCursor|OperationStream)' \
  ./internal/httpapi ./internal/auth
go vet -p 1 -tags integration ./internal/httpapi
```

The race-enabled checks and integration vet passed on macOS ARM64 with
Go 1.27.3 and PostgreSQL 16.16 over a private Unix socket. No fixture
schemas remained before shutdown. The proposed project and pool feeds
remain disabled. This run establishes no restore epoch, cross-replica
budget or installed client behavior.
