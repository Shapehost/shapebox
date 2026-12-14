# S42 operation reads behind live notifications · 14 December 2026

A notification proves that its revision committed. The
[dashboard](../../internal/httpapi/assets.go) and [CLI](../../internal/userclient/events.go)
now require numbered operation reads to cover the highest verified event
for that selection. The operation read still supplies the status.
[Previous checks](s42-operation-revisions-2026-12-14.md) compared one
operation read with the previous read.

## L04 comparison matrix

| Interruption | Before | Verified behavior |
| --- | --- | --- |
| CLI resumes from event 0 and receives event 1 followed by another pending read at 0 | The watch emitted the stale read and later returned success | The fourth read stops the watch with a revision error. Only the first three reads were emitted. |
| Dashboard receives event 1 after reconnecting and the operation remains at 0 | The source stayed open with stale status | The source closes. Manual refresh still rejects revision 0. Revision 2 can confirm success. |
| Events 1 and 2 arrive during a dashboard read for event 0 | The older success at 1 ended the watch and suppressed the queued read | The dashboard discards the older reply, performs one queued refresh and displays the actual failure at 2. |
| A replacement source starts replay at 0 after the previous source reached 2 | The first numbered reply could confirm success at 1 | Revision 1 is rejected. A different lifecycle operation can start at 0. |

The [CLI fixture](../../internal/userclient/events_test.go) uses a loopback
test server. The [dashboard tests](../../internal/httpapi/assets_test.mjs)
use synthetic fetch, DOM and EventSource objects. A numbered snapshot may
be ahead of the event stream. Older servers without numbered responses
remain supported until the first numbered snapshot. Revision tracking is
local to the selection and does not persist across page or process restarts.

## Verification

A source export of `94a08fa63` with changes from `a2e8cc5cf` passed 260
Node 22.22.3 checks. Go 1.27.3 ran 15 CLI tests three times under
race detection, HTTP unit tests, four HTTP stream integration tests under
race detection and vet on macOS ARM64. The disposable PostgreSQL 16.16
cluster accepted only private Unix socket connections and was removed.
The integration run requires an isolated `SHAPEBOX_TEST_DATABASE_URL`.

```sh
node --test internal/httpapi/*test.mjs scripts/lab/persistent_workflow_browser_signals_test.mjs
go test -p 1 -race -v -count=3 -run '^Test(Watch|Operation|MachineDelete)' ./internal/userclient
go test -p 1 -count=1 ./internal/httpapi
go test -p 1 -race -v -count=1 -tags integration \
  -run '^TestOperationSSE(DurableReplayAndTerminalClose|HistoryIgnoresRuntimeRowsAndRefusesGaps|WriteFailureAndDatabaseFailureRelease|ViewerScopeCapAndCancellation)$' ./internal/httpapi
go vet -p 1 ./internal/userclient ./internal/httpapi
```

The [installed comparison](s42-machine-replay-2026-12-14.md#comparison-matrix-for-l04)
still requires real API, CLI and browser observations.
