# S42 operation watch reconnect · 14 December 2026

The [earlier revision checks](s42-operation-revisions-2026-12-14.md)
compare successive operation reads. These new fixtures exercise the
[notification cursor](../../internal/httpapi/operation_events.md#resume-protocol)
that triggers those reads.

The [CLI parser](../../internal/userclient/events.go) previously accepted
missing and null revisions as zero. Extra fields, an incorrectly cased
revision key, duplicate JSON revisions and repeated SSE fields following
an empty field also advanced the cursor. The [dashboard](../../internal/httpapi/assets.go)
ignored a return to any earlier revision. Both problems reproduced in
local tests before the changes.

## L04 comparison matrix

| Input | CLI | Dashboard |
| --- | --- | --- |
| Latest cursor repeated | No additional read | No additional read |
| Older cursor after a later event | Watch stops with history error | Source closes and the authoritative operation read refreshes the status |
| Missing or null revision zero | No cursor advance or read | Existing event shape and integer checks reject the notification |
| Duplicate revision key on reconnect | Stops before a new operation read | Source closes before cursor deduplication and the dashboard reads fresh status |
| New operation status | Only the operation read determines completion | Only the operation read determines completion |

The [loopback watch](../../internal/userclient/events_test.go) received
revision zero, reached EOF and resumed from the exact prior cursor.
A duplicate revision key in the next frame did not trigger a fourth read
or a terminal result. The [dashboard fixture](../../internal/httpapi/assets_test.mjs)
delivered revisions zero and one, interrupted the stream, repeated one,
then delivered zero. Success appeared only after a fresh operation read.

## Local verification

On macOS ARM64, Node 22.22.3 passed 250 dashboard and adapter tests.
The selected CLI tests passed three times with Go 1.27.3 race detection.
Vet and four PostgreSQL-backed event stream tests passed. The private
PostgreSQL 16.16 cluster stopped and its temporary directory was removed.
The integration command requires SHAPEBOX_TEST_DATABASE_URL pointing to
a disposable database. Check the verbose output for skipped tests.

```sh
node --test internal/httpapi/*test.mjs scripts/lab/persistent_workflow_browser_signals_test.mjs
go test -p 1 -race -count=3 -run '^Test(Watch|Operation|MachineDelete)' ./internal/userclient
go vet -p 1 ./internal/userclient ./internal/httpapi
go test -p 1 -race -count=1 -tags integration -v -run '^TestOperationSSE(DurableReplayAndTerminalClose|HistoryIgnoresRuntimeRowsAndRefusesGaps|WriteFailureAndDatabaseFailureRelease|ViewerScopeCapAndCancellation)' ./internal/httpapi
```

The dashboard used synthetic EventSource, fetch and DOM objects. The
[installed L04 comparison](s42-machine-replay-2026-12-14.md#comparison-matrix-for-l04)
remains open.

## Dashboard duplicate-key follow-up

With the dashboard from `301a0405b`, a repeated revision field that
collapsed to the last cursor was silently ignored. The new browser-side
check counts member separators in the original JSON after parsing succeeds.
This linear pass is limited to 2,048 JavaScript string units and assumes
exactly four scalar fields. It skips quoted text and escapes. Native
EventSource has already processed the stream framing, so this check
covers JSON data only. The server independently bounds the full encoded
frame to 2 KiB.

All six duplicate-field fixtures closed the stream and refreshed
authoritative status. Each manual Refresh opened one replacement source
and the subsequent read confirmed success. Reordered fields, escaped keys
and values, fractional timestamps with numeric offsets and a repeated
valid cursor remained usable. Malformed JSON and oversized data were
rejected. The new tests use a simulated EventSource and DOM.

The dashboard and adapter command above passed 252 tests after this
follow-up. The HTTP unit package and the CLI event parser and malformed
reconnect tests also passed.

```sh
go test -p 1 -count=1 ./internal/httpapi
go test -p 1 -race -count=1 -run '^Test(OperationEvent|WatchMalformedReconnect)' ./internal/userclient
```
