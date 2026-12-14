# Resumable project and pool activity

[X07](../plans/completion/integrations.md#x07) is a design and compatibility
review. A project dashboard needs to refresh changed resources after an outage.
A pool operator needs to reconcile node availability without learning who owns
a workload. Keep both feeds disabled. [X02](delegated-sessions.md) proposes
only a single operation status read. Neither that proposal nor a browser
session establishes a delegated feed grant. Pool authority still needs X10.

## What clients can use today

Use the [operation SSE protocol](../../internal/httpapi/operation_events.md)
for one known operation with an authorized browser session. Keep its v1
`Last-Event-ID` unchanged. The cursor encodes project, operation and revision.
Only requested and transitioned notifications participate. Runtime observations
have their own revision domain. The [reader](../../internal/auth/operation_events.go)
checks the entire chain on every poll, even when resuming at its head.

Commit a consumed cursor with local state. Retry from that cursor after an
interruption and tolerate duplicates. On 409, fetch the authorized operation
snapshot and reconcile current status. A snapshot cannot reconstruct missing
transitions or repair the stream. Stop replaying a broken history and report
the gap. The [snapshot](api-compatibility.md) can contain private desired and
observed state. Never forward the whole response as activity.

## Proposed capability boundary

Require two separately approved, versioned read scopes on the server listener.
Each connection names one immutable project or one immutable pool. No wildcard,
combined stream, query credential or implicit administrator fallback. Recheck
the authenticated client, audience, account link, person, grant, expiry, policy,
scope and current membership or operator assignment on connect, reconnect and
each poll. Check again before releasing each buffered frame. Revoke on any
binding change and stop on authority-store failure. Discard unsent frames.
An in-flight write might complete. Require a fresh authorized snapshot after
a change of identity or visibility.

| Projection | Allowed activity | Excluded |
|---|---|---|
| Project | Operation lifecycle change or machine inventory invalidation with a project-visible ID | Node, pool, placement, other projects and actual guest output |
| Pool | Node availability or maintenance invalidation with a pool-visible ID | Tenant, machine, operation, allocation details and other pools |

Build typed projections at commit. Include only version, kind, visible ID and
commit-record timestamp. Use cursor order for replay. A move emits a removal
in the old scope and an addition in the new scope without revealing the peer
scope. Require uniform visibility within each scope. If authority can narrow
to a subset, refuse the feed until separately scoped projections exist.
Keep privileged audit records, outbox payloads, actor details, command text,
tokens and diagnostics out of both projections. Record authorization denials
and administrative changes separately under existing audit controls.

## Proposed replay and resynchronization

1. Serialize writers on a durable head row per projection and scope. Lock
   multiple heads in canonical order. In the same transaction as the change,
   append contiguous positive int64 positions and advance each head. Rollback
   consumes no position. Never wrap. A plain sequence could commit position
   12 while 11 is uncommitted, permanently skipping 11 on reconnect.
2. Keep the latest 10,000 entries per scope at most, with a 24-hour age limit.
   Advance a durable floor through the last discarded position atomically
   with prefix deletion. Enforce age on reads even when pruning lags. Read
   authorized floor, head and up to 64 consecutive rows in one MVCC snapshot.
   Require exactly the expected count and sequence through the smaller of the
   batch limit and current head before writing. Never acknowledge or lease
   worker outbox rows.
3. Return a single opaque, authenticated, versioned cursor of at most 512
   bytes in the SSE ID. Bind installation and restore epoch, projection version,
   scope kind and ID, client, person, authority generation and last position.
   Keep the verification key durable across ordinary restarts. Rotate the
   epoch before serving restored history. A cursor confers no authority.
   Authenticate before disclosing history errors. Reject malformed, duplicate,
   tampered and wrong-binding cursors uniformly without scope details.
4. For initial sync or a retained-history gap, obtain a bounded snapshot of
   just the authorized projection and its head in one database snapshot.
   Materialize immutable pages under a short-lived, scope-bound handle,
   reauthorize every page and return the resume cursor only with the final
   page. Expiry or incomplete paging discards staging. Refuse oversize
   snapshots explicitly. Existing [keyset lists](api-compatibility.md) can
   change between pages and cannot provide this guarantee.
5. Atomically replace local state and cursor, then replay strictly after that
   head. A cursor equal to the floor is usable. Below the floor, ahead of the
   head, after epoch invalidation or on a discontinuity, return a resync
   refusal before streaming. Close an open stream without advancing over a
   gap. Reconnect for the refusal. If pruning overtook snapshot delivery,
   restart sync with bounded backoff. Report persistent gaps for repair.

## Limits and qualification

The [operation feed continuity tests](../reports/x07-operation-feed-continuity-2026-12-14.md)
verify exact replay at the 64-event limit. A 65th row causes a refusal even
when the recorded head still matches the first 64 rows. A gap behind a
live cursor closes the stream before the next notification can advance it.

Reuse the existing 60-second lifetime, one-second polling, 2 KiB frames and
five-second query and write deadlines. End sooner at grant expiry. Hold one
bounded batch and release database resources before network writes. Charge
[shared budgets](server-client-replay.md) for opens, concurrent leases, bytes
and snapshot work by registered client, person, scope and installation across
replicas. Reserve browser capacity separately. Reconnects and credential
rotation share the same client budget. Expire abandoned leases, release on
disconnect and refuse exhaustion with 429 and a bounded retry delay. Budget
store failure stops delivery.

The [compatibility tests](../../internal/httpapi/resumable_change_feeds_integration_test.go)
replace the HTTP server and auth service over the same PostgreSQL database,
replay twice, remove history behind a cursor, refresh current state, isolate
two sessions and deny real foreign history. Existing operation tests exercise
commit ordering, blocked writes, membership loss and disabled accounts. Run
with an isolated PostgreSQL database in `SHAPEBOX_TEST_DATABASE_URL`.

```sh
go test -p 1 -race -count=1 -tags=integration -run '^Test(ChangeFeed|OperationSSE|OperationEvents|OperationCursor|OperationStream)' ./internal/httpapi ./internal/auth
```

Before enabling either proposal, prove process and database restart, restore
epoch rotation, concurrent writers and pruning during paged sync. Race two
clients on separate replicas against stalled writes, budget exhaustion,
revocation and client-key rotation. Test two projects and two pools with
overlapping local identifiers, moves, wrong cursors and audit canaries.
Session isolation alone proves no registered-client or pool isolation.
Require reviewed schema migration, rollback with epoch invalidation, and
installed CLI and browser checks with optional capabilities off and on.
