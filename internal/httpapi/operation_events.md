# Durable operation lifecycle notifications

`GET /v1/projects/{project}/operations/{operation}/events` is an authenticated,
project-scoped SSE feed. It uses the same browser session cookie and project
membership rules as operation GET; viewers can read their project. It has no
node credential, root-helper, or outbox-dispatch authority.

The stream includes **only** `operation.requested` and `operation.transitioned`.
It is not a machine-observation feed. Each `event: operation` frame contains:

```json
{"operation_id":"...","type":"operation.transitioned","revision":1,"created_at":"..."}
```

The notification is immutable evidence that a lifecycle change committed. Fetch
`GET /v1/projects/{project}/operations/{operation}` to refresh status, and fetch
the machine list separately for current runtime evidence. No outbox payload,
artifact manifest, command, token, or inferred per-event status is returned.

A direct CLI read and a watch both require an operation in the requested
project with a recognized status. A JSON null revision differs from a
legacy reply that omits the field. The dashboard and CLI reject null
revisions and conflicting project identity fields.

The CLI watch and dashboard compare successive operation GET revisions
for the selected operation, including after a disconnect. A lower revision,
a changed status at the same revision or a missing revision after a numbered
reply leaves completion unconfirmed. Repeating the same status and revision
is valid. Older responses without revision numbers remain usable until the
first numbered reply. A numbered snapshot may be ahead of replayed events,
but it must cover the highest verified notification for this operation.
The CLI stops before emitting a stale reply or advancing its cursor.
If a newer notification arrives during a dashboard read, a queued refresh
can supersede the outdated reply. A stale numbered reply without a queued
refresh closes the source and leaves status unverified. Restarting live
notifications for the same selection preserves the highest event revision.

## Resume protocol

The SSE `id` is `v1:<base64url-project>:<base64url-operation>:<decimal-revision>`.
Base64 is unpadded and decimal revisions are canonical nonnegative int64 values.
The parser accepts cursor syntax through `9223372036854775807`. The
durable reader requires contiguous history starting at zero with at most
64 events, so the only revisions it can emit are 0 through 63. Both
clients enforce this limit across reconnects. A new connection resets
the frame count and can replay the last verified cursor. It cannot add
revision 64. The [shared examples](testdata/operation_cursors.json)
include syntax-only values near the JavaScript precision boundary.
Treat the cursor as opaque and send it unchanged in `Last-Event-ID`. A cursor is
scoped to both project and operation. Without a cursor, replay begins with the
requested event at revision zero. With a cursor, only strictly later revisions
are returned; reconnecting with the same cursor may redeliver events the client
received but did not persist. Clients should deduplicate by cursor.

The CLI and dashboard ignore a repetition of the latest verified cursor.
An earlier cursor or a forward gap breaks continuity. The CLI stops the
watch. The dashboard closes the source and falls back to fresh operation
and machine reads until the user reconnects. A notification never supplies
the operation status.

The CLI expects one each of `id`, `event` and `data` in a notification
frame. The JSON payload requires exactly the four fields shown above,
with an explicit revision even for the first event. A malformed complete
frame leaves the last verified cursor unchanged. An incomplete frame at
EOF remains eligible for redelivery. The CLI counts the actual wire bytes
toward the 2 KiB frame limit, including both bytes of CRLF. A fragment
without a final newline carries no extra terminator charge.

The dashboard checks the original EventSource data before deduplicating
by cursor. For this flat four-field payload, it checks the decoded field
names and counts the four JSON member separators outside quoted strings.
This catches repeated names even when escaped. Both clients require the
original revision token to match the cursor's canonical decimal number.
For example, the dashboard rejects `1e-500` even though JavaScript converts
it to zero and could otherwise discard it as a replay of revision zero.
A change to nested payloads or extra fields requires updating both clients.
Native EventSource exposes
the parsed event, so the dashboard cannot inspect repeated SSE header
lines that the browser has already combined or discarded.

Malformed, noncanonical, multiple, or wrong-scope cursors return HTTP400
`invalid_event_cursor`. An authenticated cursor beyond the durable head returns
HTTP409 `event_cursor_ahead`. Missing history, duplicate revisions, head/event
mismatch, or more than 64 retained lifecycle events return HTTP409
`event_history_unavailable`; no partial history is emitted. This is a bounded
failure, not an instruction to skip a gap. Existing lifecycle operations have
at most three notifications. No retention or schema changes are introduced.

Streams drain terminal operation events and close. Nonterminal connections close
after 60 seconds; reconnect using the last durably consumed cursor. A client
should refresh the operation snapshot after EOF, stop reconnecting if terminal,
and apply bounded reconnect backoff otherwise. The server polls once a second,
authenticates on every poll, and sends a comment heartbeat every five seconds.
Logout, disabled account, membership removal, database error, or detected history
failure closes an already-open stream without additional event payloads once
observed. Reconnect exposes the applicable HTTP error. No claim of atomic
revocation simultaneous with an in-progress network write is made.

Limits: 32 active streams per handler, two per session, 64 events per history,
2 KiB per encoded frame, five-second query and write deadlines. Capacity denial
returns HTTP429 `too_many_streams` with `Retry-After: 2`. ResponseController resets
the write deadline before every frame/flush, overriding the server's initial
WriteTimeout for this bounded stream. Disconnect/cancellation releases capacity;
a blocked write can hold a slot for at most its five-second deadline. No database
transaction or cursor stays open while writing to a client. Notifications ignore
outbox delivery/lease flags and never call Claim/Ack or affect worker delivery.

## Writer audit and ordering argument

All current production writers were audited before selecting the cursor:

| Writer | Operation history behavior |
| --- | --- |
| `operations.Store.Admit` | Inserts operation and requested revision zero in the same transaction; replay appends nothing. |
| `machines.Create`, `Start`, `Stop`, `Delete` | Insert new operation and requested revision zero atomically; Delete's implicit Stop is a separate operation with its own zero event. |
| `operations.Store.Transition` | Locks the operation row with `FOR UPDATE`, validates expected revision, increments by one, and appends transition receipt and event in the same transaction. |
| `machines.ObserveRuntime` | Locks the same operation row, appends each operation revision increment, and never reopens terminal history. |
| `machines.CompleteStop`, `CompleteDelete` | Lock the same operation row and append running/succeeded increments and events inside one transaction. |
| `machine.runtime_observed` | Uses independent machine observed revision; explicitly excluded from this feed. |

Schema constraints make requested events revision zero and transitioned events
positive; unique `(operation_id,event_type,operation_revision)` therefore makes
these two event types unique per lifecycle revision. Operation-row locks serialize
writers through commit. No writer can commit a later revision ahead of an earlier
uncommitted revision. Rollback exposes neither head nor event. Dispatch changes
only lease/delivery metadata, leaving notification identity immutable. The reader
uses one MVCC statement for authenticated head plus ordered bounded history and
validates the complete chain before returning a batch. It does not order by event
UUID, timestamp, lease state, or a global sequence.

This guarantee depends on future writers preserving these invariants. Extending
operation transitions or outbox retention requires revisiting the explicit bound
and gap contract; adding independently versioned event types requires a different
cursor design.

## Verify native browser resume

With Node, Playwright and its Chromium installed, set
`SHAPEBOX_TEST_DATABASE_URL` to an isolated `shapebox_test` database on
literal `127.0.0.1` or `::1`. Set `SHAPEBOX_PLAYWRIGHT_MODULE` to an
absolute module entry point if Playwright is installed outside the project.
Run from the repository root.

```sh
SHAPEBOX_OPERATION_BROWSER=1 go test -race -count=1 -tags integration \
  -run '^TestOperationSSE(NativeBrowser|Dashboard)Replay$' -v ./internal/httpapi
```

The test ends the first stream after Chromium receives revision zero.
It commits two transitions in PostgreSQL before a fresh HTTP handler serves
the reconnect. One native EventSource must send the original cursor, receive
revisions one and two in order, and release both stream slots. A separate GET
must confirm success at revision two. Both handlers run in one test process.

The dashboard case selects a project and opens the operation from a
synthetic machine row and catalog. It runs the shipped dashboard script
and delays operation lookups while the real stream reconnects. The same
watch must accept two frames on the new stream and reach revision two.
The display must remain pending until the server confirms success, then
the browser must close the stream. Neither case restarts an installed
service or exercises a real machine.
