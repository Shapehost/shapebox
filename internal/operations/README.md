# Durable operation admission and outbox foundation

This package stores operation requests, transition receipts and outbox events. Callers provide a `*sql.DB`, authenticate the project scope and run the [embedded migrations](../../migrations) through `migrations.Apply`.

`Admit` atomically inserts a pending operation and an `operation.requested` outbox event. Uniqueness is scoped by project, action and idempotency key. Exact input JSON bytes define the SHA-256 identity. Callers that need equivalent requests to replay must canonicalize them before admission. Same-key replay returns the current operation. Different request bytes return `ErrIdempotencyConflict`. Retry ambiguous commit errors with the same key.

Admission and outbox delivery leave the nullable observed state unchanged. Machine assignment and runtime evidence belong to the [machine store](../machines).

`Claim` leases at most 100 events for 1 second–5 minutes using PostgreSQL time and `FOR UPDATE SKIP LOCKED`. A fresh claim increments its row's fencing token. `Ack` requires matching owner and token and an unexpired lease. Failed or abandoned delivery becomes claimable on expiry. Consumers must deduplicate event IDs and fence external effects independently.

## Runtime observation cleanup

[Cleanup](outbox_retention.go) is disabled by default. An explicit whole-second window of one hour through 365 days and a batch limit of 1–1,000 enable one bounded `PruneRuntimeEvents` call. Only old, superseded `machine.runtime_observed` events without an active lease qualify. Each operation retains its highest runtime revision. Requests, transitions, command payloads and the separate runtime observation table remain available.

The count covers committed deletions from one call. A zero count can mean that other transactions hold the eligible rows. A commit error can leave the outcome unknown. A later pass reevaluates eligibility. See the [retention design](../../docs/design/outbox-retention.md) and [cursor replay test](../machines/outbox_retention_cursor_integration_test.go).

Integration tests create a random schema in the explicitly supplied disposable database and drop only that schema. They exercise concurrent duplicate admission, independent scopes, request conflicts, transaction rollback on forced event-insert failure, row locking, lease expiry and stale acknowledgement rejection against real PostgreSQL.

```sh
# Root integration owns the module pin: github.com/jackc/pgx/v5 v5.11.0 (Go >=1.25).
# Supply SHAPEBOX_TEST_DATABASE_URL through the local lab environment.
go test -tags integration ./internal/operations -count=1
```

The official [pgx v5.11.0 release](https://github.com/jackc/pgx/releases/tag/v5.11.0) specifies minimum Go 1.25. No driver is imported by production code; the integration test imports pgx's database/sql adapter.

## Controller transition contract

`Transition` accepts authenticated `ProjectID`, `OperationID`, a per-operation transition `Key`, `ExpectedRevision`, target `Status` and optional `ObservedState`. Admission starts at revision zero. The legal edges are `pending -> running | failed | canceled` and `running -> succeeded | failed`; terminal states cannot reopen. Running cancellation and same-state progress updates are rejected because the package does not yet represent a safe runtime cancellation boundary or progress contract.

Each transition locks the scoped operation, checks an immutable receipt for replay, checks the expected revision and legal edge, then atomically updates status/observed state, increments revision, inserts the receipt and appends `operation.transitioned` to the outbox. `Event.EventType` and `Event.Revision` distinguish admission (revision zero) from transitions. Event ordering is not guaranteed by concurrent dispatch; consumers must use operation revisions and their own effect fencing.

An identical key/request replay returns the original transition result even if the operation has since advanced. `Admit` replay returns the current operation record, so callers must distinguish those APIs. A key reused with a different request returns `ErrIdempotencyConflict`; a new key with an obsolete revision returns `ErrRevisionConflict`. An unrelated project receives `ErrNotFound`, including when attempting to replay another project's transition. Request identity includes exact observed JSON bytes. Omitted observed state preserves its prior value; explicit JSON `null` stores JSON null. Desired state is never rewritten by transitions. PostgreSQL JSON normalization is reflected consistently in initial and replayed results.

Revisions fence these database writes only. They do not establish node assignment identity, machine generation, remote command fencing, authorization, execution success, cancellation safety, or event consumer exactly-once behavior. A caller declaring `succeeded` remains responsible for verified runtime evidence. Commit ambiguity is recovered by retrying the same transition key and request.
