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

## Resume protocol

The SSE `id` is `v1:<base64url-project>:<base64url-operation>:<decimal-revision>`.
Base64 is unpadded and decimal revisions are canonical nonnegative int64 values.
Treat the cursor as opaque and send it unchanged in `Last-Event-ID`. A cursor is
scoped to both project and operation. Without a cursor, replay begins with the
requested event at revision zero. With a cursor, only strictly later revisions
are returned; reconnecting with the same cursor may redeliver events the client
received but did not persist. Clients should deduplicate by cursor.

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
