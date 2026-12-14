# Operation status after disconnection, 14 December 2026

The [CLI watch](../../internal/userclient/events.go) and
[dashboard](../../internal/httpapi/assets.go) now compare operation GET
revisions after a stream interruption. Before this change, the local
fixtures could replace a running operation at revision 2 with a success
at revision 1. The CLI emitted that reply and exited successfully. The
dashboard marked the watch complete.

## L04 comparison cases

| Observation | CLI watch | Dashboard |
| --- | --- | --- |
| Older, negative or missing revision after revision 2 | Stops with a revision error before emitting the reply | Clears the unverified status and closes the stream |
| Same revision with a different status | Stops before emitting the reply | Leaves completion unconfirmed |
| Replayed event behind a current snapshot | Accepts a repeated GET with unchanged status and revision | Keeps the stream open |
| Newer successful GET | Emits the verified reply and finishes | A fresh read can confirm completion after the earlier error |
| Different operation | New watch starts independently | A new operation can start at revision zero |

The [notification cursor](../../internal/httpapi/operation_events.md)
tracks delivery separately. An operation read can already be ahead of
the replay. Revision comparisons are local to the current watch or
selection. They do not persist across process or page restarts.
Unnumbered replies from older servers remain usable until the first
numbered snapshot. An installed L04 comparison still needs to correlate
the selected operation and its current revision across clients.

## Local verification

The [CLI test](../../internal/userclient/events_test.go) closed a loopback
stream before the frame terminator. The [dashboard tests](../../internal/httpapi/assets_test.mjs)
used simulated EventSource, fetch and DOM objects. Node 22.22.3 passed
225 tests. The CLI cases passed three times with race detection. Four
separate HTTP integration cases passed on an isolated PostgreSQL 16.16
Unix socket cluster, removed afterward. Vet passed with Go 1.27.3 on
macOS ARM64.

```sh
node --test internal/httpapi/*test.mjs
go test -p 1 -race -count=3 -run '^Test(Watch|Operation|MachineDelete)' ./internal/userclient
go vet -p 1 ./internal/userclient ./internal/httpapi
go test -p 1 -race -count=1 -tags integration \
  -run '^TestOperationSSE(DurableReplayAndTerminalClose|HistoryIgnoresRuntimeRowsAndRefusesGaps|WriteFailureAndDatabaseFailureRelease|ViewerScopeCapAndCancellation)' \
  ./internal/httpapi
```
