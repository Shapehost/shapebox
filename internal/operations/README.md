# Durable operation admission and outbox foundation

This package is M1 groundwork, not an API, scheduler, authorization layer or runtime reconciler. `Store` accepts an existing `*sql.DB`. Use `migrations.Apply` to apply and verify the embedded migration history; database provisioning remains caller-owned.

`Admit` atomically inserts a pending operation and `operation.requested` outbox event. Uniqueness is scoped by project, action and idempotency key. Exact input JSON bytes define the SHA-256 identity, so the future API must canonicalize equivalent requests before admission and authenticate project scope. Same-key replay returns the existing operation; different request bytes return `ErrIdempotencyConflict`. A commit error is ambiguous: callers should retry with the same key, not invent another operation.

Desired state is retained independently from nullable observed state. Neither outbox delivery nor admission updates observed state or proves a machine exists. Project IDs have no foreign key until the project/auth schema is implemented. Generation fencing, assignments and runtime cancellation remain future work; controller-side transitions and observed-state snapshots are described below.

`Claim` leases at most 100 events for 1 second–5 minutes using PostgreSQL time and `FOR UPDATE SKIP LOCKED`. A fresh claim increments its row's fencing token. `Ack` requires matching owner/token and an unexpired lease. Failed/abandoned delivery becomes claimable on expiry. Dispatch is at least once; consumers must deduplicate event IDs and fence external effects. Lease tokens fence acknowledgements only, not remote node execution. No lease extension, retry backoff, dead-letter policy, event pruning or cross-project dispatch authorization exists yet.

Integration tests create a random schema in the explicitly supplied disposable database and drop only that schema. They exercise concurrent duplicate admission, independent scopes, request conflicts, transaction rollback on forced event-insert failure, row locking, lease expiry and stale acknowledgement rejection against real PostgreSQL.

```sh
# Root integration owns the module pin: github.com/jackc/pgx/v5 v5.11.0 (Go >=1.25).
# Supply AGENTS_CLOUD_TEST_DATABASE_URL through the local lab environment.
go test -tags integration ./internal/operations -count=1
```

The official [pgx v5.11.0 release](https://github.com/jackc/pgx/releases/tag/v5.11.0) specifies minimum Go 1.25. No driver is imported by production code; the integration test imports pgx's database/sql adapter. No database or migration has been provisioned or executed by this package's implementation agent.

## Controller transition contract

Apply both embedded migrations through `migrations.Apply` before using this package. `Transition` accepts authenticated `ProjectID`, `OperationID`, a per-operation transition `Key`, `ExpectedRevision`, target `Status` and optional `ObservedState`. Admission starts at revision zero. The legal edges are `pending -> running | failed | canceled` and `running -> succeeded | failed`; terminal states cannot reopen. Running cancellation and same-state progress updates are rejected because the package does not yet represent a safe runtime cancellation boundary or progress contract.

Each transition locks the scoped operation, checks an immutable receipt for replay, checks the expected revision and legal edge, then atomically updates status/observed state, increments revision, inserts the receipt and appends `operation.transitioned` to the outbox. `Event.EventType` and `Event.Revision` distinguish admission (revision zero) from transitions. Event ordering is not guaranteed by concurrent dispatch; consumers must use operation revisions and their own effect fencing.

An identical key/request replay returns the original transition result even if the operation has since advanced. `Admit` replay returns the current operation record, so callers must distinguish those APIs. A key reused with a different request returns `ErrIdempotencyConflict`; a new key with an obsolete revision returns `ErrRevisionConflict`. An unrelated project receives `ErrNotFound`, including when attempting to replay another project's transition. Request identity includes exact observed JSON bytes. Omitted observed state preserves its prior value; explicit JSON `null` stores JSON null. Desired state is never rewritten by transitions. PostgreSQL JSON normalization is reflected consistently in initial and replayed results.

Revisions fence these database writes only. They do not establish node assignment identity, machine generation, remote command fencing, authorization, execution success, cancellation safety, or event consumer exactly-once behavior. A caller declaring `succeeded` remains responsible for verified runtime evidence. Commit ambiguity is recovered by retrying the same transition key and request.
