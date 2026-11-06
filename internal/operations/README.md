# Durable operation admission and outbox foundation

This package is M1 groundwork, not an API, scheduler, authorization layer or runtime reconciler. `Store` accepts an existing `*sql.DB`. Apply `migrations/0001_operations.sql` once using an owning migration runner; migration tracking/rollback is not provided here.

`Admit` atomically inserts a pending operation and `operation.requested` outbox event. Uniqueness is scoped by project, action and idempotency key. Exact input JSON bytes define the SHA-256 identity, so the future API must canonicalize equivalent requests before admission and authenticate project scope. Same-key replay returns the existing operation; different request bytes return `ErrIdempotencyConflict`. A commit error is ambiguous: callers should retry with the same key, not invent another operation.

Desired state is retained independently from nullable observed state. Neither outbox delivery nor admission updates observed state or proves a machine exists. Project IDs have no foreign key until the project/auth schema is implemented. Operation transitions, generation fencing, assignments, cancellation and observed-state writes remain future work.

`Claim` leases at most 100 events for 1 second–5 minutes using PostgreSQL time and `FOR UPDATE SKIP LOCKED`. A fresh claim increments its row's fencing token. `Ack` requires matching owner/token and an unexpired lease. Failed/abandoned delivery becomes claimable on expiry. Dispatch is at least once; consumers must deduplicate event IDs and fence external effects. Lease tokens fence acknowledgements only, not remote node execution. No lease extension, retry backoff, dead-letter policy, event pruning or cross-project dispatch authorization exists yet.

Integration tests create a random schema in the explicitly supplied disposable database and drop only that schema. They exercise concurrent duplicate admission, independent scopes, request conflicts, transaction rollback on forced event-insert failure, row locking, lease expiry and stale acknowledgement rejection against real PostgreSQL.

```sh
# Root integration owns the module pin: github.com/jackc/pgx/v5 v5.11.0 (Go >=1.25).
# Supply AGENTS_CLOUD_TEST_DATABASE_URL through the local lab environment.
go test -tags integration ./internal/operations -count=1
```

The official [pgx v5.11.0 release](https://github.com/jackc/pgx/releases/tag/v5.11.0) specifies minimum Go 1.25. No driver is imported by production code; the integration test imports pgx's database/sql adapter. No database or migration has been provisioned or executed by this package's implementation agent.
