# Session record retention

Register [BRW-05](security/findings-register.md#brw-05). Migration `0088`,
`internal/machines/session_retention.go`.

Terminal sessions, desktop sessions, file transfers and preview routes each
leave one control-plane record per request. Until this change a project could
create at most 1,024 records of each kind in its whole lifetime: admission
counted closed, revoked and released records too, and nothing deleted them.
Now admission counts only **live** records, and a maintenance pass ends a
deleted machine's records and prunes ended records once the retention window
has passed.

## What counts against the project bound

Each project may hold at most **1,024 live records of each kind**. The other
limits are unchanged: 4 live terminals, desktops or previews per machine and
per sign-in session, one open file transfer per machine and two per node.

| Record | Live until |
|---|---|
| Terminal session | it is closed, or its `expires_at` passes (at most one hour after creation) |
| Desktop session | it is revoked, or its `expires_at` passes (at most 30 minutes) |
| Preview route | it is revoked, or its `expires_at` passes (at most 30 minutes) |
| File transfer | it reaches `released`, `committed` or `canceled`, or its machine is deleted (`ended_at` set) |

An expired transfer that was never released stays live until the file-stream
cleanup releases or cancels it, because the guest may still hold its stage.
That is also what the per-machine and per-node transfer limits count.

A replay of an existing request key is not an admission: it returns the
original record, live or ended, until that record is pruned.

## Machine deletion

Once a machine's deletion completes (`observed_state` `deleted`), the next
maintenance pass, within about 30 seconds, ends every live record of that
machine in one transaction:

- terminal sessions are closed and their attachment is dropped;
- desktop sessions and preview routes are revoked, with their attachments;
- a file transfer that never received a guest command is `canceled`;
- any other open file transfer keeps its phase and gets `ended_at`. The guest
  that held its stage is gone, so it no longer counts against the project,
  machine or node bound. No release receipt is fabricated.

A machine under reboot retirement is skipped; its records are fenced and the
reboot flow owns them.

## Pruning

A record is pruned when it has been ended for the retention window. For
terminals, desktops and previews the window runs from `expires_at` (a close or
revocation comes earlier, so a record is kept at least the window). For file
transfers it runs from `ended_at`; transfers that ended before migration 0088
have no `ended_at` and age from their expiry or last cleanup attempt, whichever
is later.

| Setting | Value |
|---|---|
| `session_record_retention_seconds` (control-plane config, optional) | default 2,592,000 (30 days); 86,400 (one day) to 31,536,000 (one year) |
| Pass | every 30 seconds with the other maintenance loops, at most 256 records per kind |
| Database floor | a row ended less than 24 hours ago cannot be deleted at all |

Pruning deletes the record with its tickets and attachments and writes a
**tombstone** to `session_record_tombstones`: the surface, record ID, project,
machine, user, SHA-256 of the request key, request digest, creation, expiry
and end times, and when it was pruned. Tombstones are immutable and are never
removed. Afterwards:

- a create with the pruned request key answers `409` conflict, whatever its
  body; the key is never reused for a new record;
- the pruned record's ID answers like an unknown ID (`403`), as for any
  record the caller cannot see.
- a pruned preview route's host stays reserved: the tombstone holds it
  (`preview_host`, unique) and a create naming it answers `409`, so a host is
  never bound to another route (SEC-08).

The database enforces both rules, independently of the store code: an insert
or key change to a tombstoned ID or request key fails with constraint
`session_record_tombstoned`, and a delete of a live, recently ended or
untombstoned row fails at commit with constraint
`session_record_tombstone_required`. Binding a preview host and deleting a
preview route both take that host's advisory lock (`preview-host:<host>`), so a
create in another project that races the prune of the same host waits for it
and then meets the tombstone; it never takes the host as the route goes.

### Audit, billing and support evidence

- **Audit (SEC-07).** `terminal.attach` and `preview.attach` events name the
  terminal session or preview route in their details, without a foreign key.
  `shapebox audit verify` hashes `audit_events` only, so pruning changes no
  audited byte and never breaks the chain. The tombstone keeps the ID, owner,
  machine and times, so an event can still be joined to its record.
- **Billing.** These records carry no usage or billing data.
- **Support.** The full record (open spec, discovery, transfer body) is kept
  for the retention window; afterwards the tombstone remains. Lengthen
  `session_record_retention_seconds` if your support process needs the full
  record for longer.

## Concurrency and interruption

The prune takes the surface's project admission lock (the advisory lock
create already takes), then the record rows, and never a machine row. An
admission therefore either finishes its idempotency lookup, live count and
insert before a prune of its project, or sees the tombstones after it. The
live count cannot change through pruning, because only ended records are
pruned. Retirement of a deleted machine's records takes the machine row
`FOR SHARE`, then the record rows, the order every fresh writer uses.

Each project batch and each deleted machine is its own transaction. A pass
that is interrupted (deadline, restart, a killed database session) leaves each
record either untouched or pruned with its tombstone. The next pass continues.
A worker rechecks the reboot hold after acquiring the machine lock. Competing
workers count a retirement only when their own transaction changes records and
commits. A lost commit reply can leave more tombstones than the worker could
confirm. Check the tombstone count below for the durable history. See the
[interrupted pass and retry tests](reports/s24-retention-retry-2026-12-14.md).

## Troubleshooting

The loop is `session_record_retention` in
`shapebox_background_loop_duration_seconds` and
`shapebox_background_loop_failures_total`; a failed pass logs `Session
record retention deferred`
([ShapeboxBackgroundLoopFailing](runbooks/alerts.md#shapeboxbackgroundloopfailing)).

Live records of a project, by kind:

```sql
SELECT (SELECT count(*) FROM terminal_sessions WHERE project_id=$1 AND phase<>'closed' AND expires_at>clock_timestamp()) AS terminals,
       (SELECT count(*) FROM desktop_sessions WHERE project_id=$1 AND revoked_at IS NULL AND expires_at>clock_timestamp()) AS desktops,
       (SELECT count(*) FROM preview_routes WHERE project_id=$1 AND revoked_at IS NULL AND expires_at>clock_timestamp()) AS previews,
       (SELECT count(*) FROM file_transfers WHERE project_id=$1 AND ended_at IS NULL AND body->>'phase' NOT IN('released','committed','canceled')) AS transfers;
```

A project at 1,024 live file transfers has that many open transfers waiting
for release; check the node file-stream cleanup. Pruned records of a project:
`SELECT surface,count(*) FROM session_record_tombstones WHERE project_id=$1 GROUP BY surface`.

## Limits

- Tombstones grow by one small row per pruned record and are never collected.
- The pass is bounded (256 records per kind per 30 s, about 737,000 a day per
  kind); a backlog after a long outage drains over several passes.
- Not lab-qualified on an installed host; covered by PostgreSQL integration
  tests in `internal/machines/session_retention_integration_test.go` and
  `migrations/session_record_retention_integration_test.go`.
