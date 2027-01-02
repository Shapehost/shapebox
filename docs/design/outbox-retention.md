# Outbox growth: dispatcher or retention (design, OPS-12)

**O0 through O3 implemented locally.** Runtime event cleanup is disabled
unless configured. No deployment window has been selected. Operation
history retention and dispatcher decisions remain with the owner (§7).

Base: `codex/network-retention-integration` at `7c494421` (after #745).
Unpinned citations refer to current lines. Citations marked with a commit refer to that revision.

Finding: [OPS-12](../security/findings-register.md#ops-12) (medium), "No outbox dispatcher;
outbox backlog grows unbounded". Source: `docs/observability.md:125-127` at `7c494421`. Also read: every
`outbox_events` writer and reader in the CP, the SEC-07 audit log (#715,
`docs/design/audit-log.md`), CKP-29 (#737), the sibling finding
[OPS-14](../security/findings-register.md#ops-14) (operation-history retention) and D-06.

## Summary

- **Today.** `outbox_events` has three roles, and none of them is a queue being drained.
  It is (a) the durable **operation event history** that the operation events API replays,
  (b) the **command store** from which node delivery and checkpoint recovery read the
  original start command, and (c) a write-only log of `machine.runtime_observed` events
  that nobody reads. The claim and acknowledge API has no production caller, so nearly every
  row stays "pending" forever. Most of the growth comes from (c): about one row per running
  machine per node heartbeat (30 s), about 2,880 rows a day per machine at steady state.
  The twin table `machine_runtime_observations` grows at least as fast. It is read, and
  this note does not bound it (F9b).
- **Decision.** Do not ship a dispatcher now, because nothing would consume it (Q1). Ship a
  retention rule for the role (c) rows only. That rule is decision-free code with no default
  window, so it deletes nothing until an operator sets one (Q2, D-06). Rows of roles (a)
  and (b) are never pruned on their own. They may only go with their operation, under
  OPS-14.
- **Correction to the triage.** "Prune delivered rows older than X" is unsafe and also
  almost has no effect. Only two paths ever set `delivered_at`: `Ack`, which nothing calls,
  and publication cancel. Publication cancel sets it on a revision-0 history row, and the
  event API needs that row. Whether a row is delivered says nothing about whether it is
  safe to prune.
- **Decision-free slices.** O0 fixes the docs and pins these facts in tests. O1 adds cheap
  size metrics. O2 adds an opt-in size alert. O3 adds an opt-in prune of role (c) rows.
  O4 (operation history) and O5 (dispatcher) wait on human answers.

## 1. Facts

| # | Fact | Where |
| --- | --- | --- |
| F1 | `outbox_events` has an id, an operation FK, an event type, a JSON payload, timestamps, lease columns and `delivered_at`. A partial index covers the rows that are not delivered. No table has a foreign key to it. | `migrations/0001_operations.sql:15-29` |
| F2 | There are four event types. `operation.requested` has revision 0. `operation.transitioned`, `machine.runtime_observed` and `machine.checkpoint_damaged` have a revision > 0. `machine.checkpoint_damaged` (CKP-10 S2) is the tenant notice of a completed damage fence, written once beside the fence operation's `operation.transitioned` row at the same revision. Nothing reads it (the event stream lists only requested and transitioned rows), and it is history: role (a), never pruned by O3. `(operation_id, event_type, operation_revision)` is unique. | `migrations/0011_runtime_observations.sql:11-12`, `migrations/0002_operation_transitions.sql:19-26`, `migrations/0096_checkpoint_damage_fence.sql:45-46` |
| F3 | Writers. `operation.requested` comes from generic admission and from each machine, snapshot and publication admission. `operation.transitioned` comes from the generic transition and from `observationEvent` in 33 machine-lifecycle files. `machine.runtime_observed` comes from runtime observations and four lifecycle paths. Every write is in the transaction of the state change it records. | `internal/operations/store.go:106`, `internal/machines/admission.go:286`, `internal/operations/transitions.go:144`, `internal/machines/observations.go:310-324`, `internal/machines/deletion.go:399` |
| F4 | `Claim` and `Ack` give at-least-once leased delivery, and consumers must deduplicate event IDs. Only tests call them. `Ack` is the only general setter of `delivered_at`. | `internal/operations/store.go:117-119`, `:147-149`, `:168-169`, `internal/operations/store_integration_test.go:157`, `docs/development.md:33` |
| F5 | The only other write to `delivered_at` is publication cancel. It marks the publication's revision-0 `operation.requested` row as delivered, and that row stays part of the operation's event history. | `internal/machines/publication_cancel.go:141`, `:144-152` |
| F6 | **Reader (a), the operation event history.** The event API reads every `requested` and `transitioned` row of an operation. It requires them to be contiguous from revision 0 to the operation head, and it refuses a gap with 409 `event_history_unavailable`. It never returns the payload. It deliberately does not read runtime events, which have a separate counter. | `internal/auth/operation_events.go:13-14`, `:29-30`, `:44-55`, `:72-78`, `:87-89`, `internal/httpapi/operation_events.go:93-94` |
| F7 | **Reader (b), the command store.** [Checkpoint cleanup diagnosis](../../internal/machines/checkpoint_damage_cleanup.go) requires the pending delete’s revision-0 request payload to match the stored cleanup command. A missing request prevents diagnosis. `loadCommand` reads the payload of the revision-0 `operation.requested` row and decodes it as the node command. About 40 call sites in `internal/machines` use it. Node delivery and node authorization use it for the current operation, and so do resume, stop, restart, deletion and snapshot admission. Many callers load a **historical** operation instead: checkpoint recovery and file-stream cleanup load a manifest's start operation and compare its hash with the hash recorded in the manifest. Snapshot and publication delivery, publication admission and snapshot restore load a source start operation. Checkpoint transition lineage loads the previous operation, exec retirement loads an entry's start operation, and reboot ownership loads every operation of a registration. If the row is missing, the operation fails (unauthorized or conflict). | `internal/machines/delivery.go:62-80`, `:165`, `:192`, `internal/machines/authorization.go:31`, `internal/machines/checkpoint_resume.go:181`, `internal/machines/checkpoint_ordinary_recovery_accounting.go:126-129`, `internal/machines/file_stream_warm_cleanup.go:48-49`, `internal/machines/snapshot_delivery.go:191`, `internal/machines/publication_admission.go:109`, `internal/machines/snapshot_restore.go:96`, `internal/machines/checkpoint_transition_policy_lineage.go:51`, `internal/machines/exec_retirement.go:138`, `internal/machines/reboot_ownership.go:223` |
| F7a | **Teardown command checks.** Assignment review uses audit operation IDs to retrieve revision-0 `operation.requested` payloads for historical create and start commands. It reads completed delete receipts from `machine_deletions`. Inventory checks also use revision-0 requested rows for starts, forks and snapshots. The assignment reader validates the schema, locks all four tables with a zero-row query and compares their identities in the catalog. It reads no runtime event or lease state. The inventory table list supplies relation locks and catalog checks. Neither schema check reads event rows. | `internal/machines/teardown_assignment_read.go`, `teardown_inventory_schema.go`, `teardown_inventory_deletion.go`, `teardown_inventory_restore.go`, `teardown_inventory_snapshot.go` |
| F8 | Node delivery is pull-based, and it gets at-least-once delivery from `machine_command_receipts`, not from the outbox lease. `NextCommand` selects machines that have no receipt yet. | `internal/machines/delivery.go:182`, `:220` |
| F9 | **Role (c) has no reader.** Apart from the O3 maintenance query, tests and the pending gauge, no code reads `machine.runtime_observed` rows. The search covered the event API, delivery, recovery, metrics, the backup inventory, the restore checks, the audit log and the reboot fence. The backup inventory digests every table generically and reads no outbox row by type. The release-N build and staging checks in `scripts/lab/release_n_migrations.py` and `scripts/lab/release_n_lab02_install.py` and their tests name `outbox_events` only in migration 0101 report metadata. They compare catalog estimates without querying event rows. The O0 guard pins those references and the SQL in the lab SSE proof fixture `scripts/lab/operation_events_smoke.py`. It inserts synthetic requested and transitioned rows and reads the lease columns of every row, to show that the stream never leases. It is not product code, and the O0 guard allows it by name (found by that guard). The same observation is stored in full, with the report and the receipt, in `machine_runtime_observations`. That table's primary key `(operation_id, report_key)` makes a replayed report idempotent without the outbox row. The revision of a runtime row is the machine's `observed_revision`, which only ever increases. A pruned revision is therefore never written again, and the unique key of F2 cannot collide after a prune. | `internal/machines/observations.go:222-232`, `:306`, `:310-314`, `migrations/0011_runtime_observations.sql:8-9`, `internal/cprecovery/inventory.go:18` |
| F9b | **The twin table grows at least as fast, and it is read.** `machine_runtime_observations` gets one row for every new report key, whether or not the report is applied. So it grows at least as fast as role (c). Unlike role (c), it is load-bearing: the replay check, the first report of an operation, the boot ID check, the previous applied report, stop, deletion and checkpoint admission all read it. Neither O3 nor O3b bounds this table. Its retention belongs with OPS-14 (Q2). | `internal/machines/observations.go:85`, `:166`, `:190`, `:210`, `:306`, `internal/machines/stop.go:240`, `internal/machines/deletion.go:330`, `internal/machines/checkpoint.go:217` |
| F10 | **Growth of (c).** Each node-agent loop iteration (targeting 30 s between accepted attempt starts) looks up every assigned machine and re-reports an unchanged running status once 15 s have passed since the last report. The CP applies every report whose `observed_at` is newer and writes one outbox row for it. The 30 s target includes the heartbeat and reconciliation. At that steady rate one assigned running machine produces about 2,880 rows per day. Actual arrival times depend on the duration of each pass. Derived from the code, not measured: a lab measurement needs an enrolled node with mTLS, which this note did not set up. | `cmd/node-agent/main.go:30`, `:671-676`, `internal/nodeclient/runtime_reports.go:205`, `:264-284`, `internal/machines/observations.go:220`, `:310-314` |
| F11 | **Growth of (a) and (b).** Each operation writes one `requested` row, plus one `transitioned` row per revision. The event reader accepts at most 64 revisions. | `internal/auth/operation_events.go:54`, `:76` |
| F12 | O3 deletes only superseded runtime events from the outbox. It leaves operations, transitions and machine runtime observations intact. Operation history has no retention at all (OPS-14). | [OPS-14](../security/findings-register.md#ops-14), `docs/observability.md:124-129` |
| F13 | The pending gauges count rows with `delivered_at IS NULL` in every 30 s snapshot, which is almost every row ever written (F4, F5). The count visits every pending row, so its cost grows with the table. A Grafana panel shows the gauges. No alert rule uses them. | `internal/machines/observability.go:467`, `cmd/control-plane/metrics.go:137-140`, `packaging/grafana/control-plane.json:646`, `:689` |
| F14 | The `requested` payload holds privileged command and artifact information, which is why the event API leaves it out. | `internal/auth/operation_events.go:13-14` |
| F15 | **SEC-07.** `audit_events` is a separate append-only, hash-chained table, written in the action's transaction. It records the actor of admissions and of some completions. Outbox rows have no actor column, so they do not duplicate the audit log. Audit retention and `audit.prune` are the audit design's own question (its Q3). | `migrations/0078_audit_events.sql:1-8`, `migrations/0001_operations.sql:15-28`, `docs/design/audit-log.md:266`, `:680-681` |
| F16 | **CKP-29.** Its ack-loss test uses the outbox row count of an operation as evidence that a retry has "no double effect". Pruning old role (c) rows does not change what that test checks, which is the count at one point in time for one live operation. | `internal/machines/checkpoint_refusal_ack_loss_integration_test.go:17`, `:56`, `docs/checkpoint-prelaunch-refusal.md:34` |
| F17 | The existing CP background loops (the private purges, idle reconcile, metrics snapshot) run every 30 s, report failures as `shapebox_background_loop_failures_total{loop}`, and `ShapeboxBackgroundLoopFailing` alerts on those failures. | `cmd/control-plane/metrics.go:23`, `:106`, `packaging/prometheus/control-plane-alerts.yml:46-55` |
| F18 | Retention values are operator decisions (D-06), and the product ships without a default for them. The CP config refuses unknown keys. A new optional key has no default, and it is range-checked only when set. | `docs/security/findings-register.md:199`, `docs/runbooks/control-plane-backup-schedule.md:13-14`, `internal/config/config.go:66-73`, `:128`, `:175` |
| F19 | Migrations run in one transaction at control plane startup or separately under the owner role when roles are split. A binary refuses an unknown migration. The only way back after a schema upgrade is to restore a backup into a fresh installation. | `cmd/control-plane/database_role.go:38-50`, [`applyWith` and `ErrUnknownVersion`](../../migrations/migrate.go), [control-plane upgrade procedure](../operator/upgrade.md#control-plane) |
| F20 | The migration transaction has a 30 s ceiling. If a migration runs past it, it rolls back and the CP does not start. The OPS-14 index change (#733, migration 0080) handles this ceiling with `CREATE INDEX IF NOT EXISTS`, an operator `CONCURRENTLY` pre-build for large tables, and a check that refuses a pre-built index that is invalid or defined differently. | [`maxApplyDuration` and `applyWith`](../../migrations/migrate.go), `migrations/0080_operation_scan_indexes.sql:3-12` |
| F21 | No trigger is defined on `outbox_events`. The reboot-fence and retention triggers are on other tables. A delete from the outbox is not fenced, and it cascades nowhere (F1). | `migrations/0001_operations.sql:15-29`, `migrations/0062_reboot_fence_completeness.sql` |

## 2. Constraints

- C1. Never break the event history. For an operation, either every `requested` and
  `transitioned` row is present, or none is and the operation row is gone too (F6).
- C2. Never remove the revision-0 command row of an operation that anything still
  references (F7, F7a). That includes a machine, an incarnation, a checkpoint or file-stream
  manifest, a snapshot or publication source, a transition's previous operation, an exec
  retirement entry, a reboot registration and historical commands needed for teardown
  assignment or inventory review.
- C3. Do not treat `delivered_at` as permission to prune (F4, F5).
- C4. A prune must not change an idempotency answer. No writer decides idempotency from an
  outbox row: the unique keys are on `operations` and `machine_runtime_observations` (F2,
  F9). Removing an **operation**, on the other hand, frees its idempotency key. That is why
  operation history needs its own design (OPS-14, and see the exec precedent at
  `docs/exec-request-retention.md:17-21`).
- C5. No default retention window (F18, D-06).
- C6. Each step deletes a bounded batch and holds short locks, so that it never blocks the
  outbox inserts in admission and observation transactions.

## 3. Dispatcher or retention

**No dispatcher now.** A dispatcher is only useful if it has a consumer. Today:

- Node delivery is pull-based and has its own receipts (F8).
- The tenant event API reads the history directly (F6).
- Internal reconcilers read state tables, not events.
- No webhook or external bus exists.

A dispatcher with no sink would only set `delivered_at`. That would bring the pending gauge
to zero and remove nothing. It would also make "delivered" look like a pruning signal,
which C3 rules out. `Claim` and `Ack` stay as they are for a future consumer (Q1, slice O5).

**Retention, split by role.**

| Role | Rows | Rule |
| --- | --- | --- |
| (c) runtime log | `machine.runtime_observed` | May be pruned after a window X, which has no default (O3; Q2, D-06). The newest row of each operation is always kept |
| (a) history and (b) command | `operation.requested`, `operation.transitioned`, `machine.checkpoint_damaged` | Never pruned on their own (C1, C2). They go only in the same transaction as their `operations` row, under an OPS-14 design (O4, **HUMAN**) |

**Load-bearing rows**, which are never pruned by O3 or by any later rule unless C1 and C2
are met:

- every revision-0 `operation.requested` row (its payload is the node command, F7);
- every `operation.transitioned` row of an operation that still exists (F6);
- once a consumer exists (O5), every row a consumer has not acknowledged. O5 must add
  `delivered_at IS NOT NULL` to the O3 predicate in the same change.

## 4. Proposal

### 4.1 Size metrics (O1)

Read once per metrics snapshot from the catalog, at constant cost:

- `shapebox_outbox_table_bytes`: `pg_total_relation_size('outbox_events')`, which
  includes the indexes and TOAST;
- `shapebox_outbox_rows_estimated`: `pg_class.reltuples` for the table, or NaN before
  the first analyze.

The existing pending gauges keep their name and meaning. The docs say what they measure
today (F13). Counting rows per event type would scan the table, so it is left out, as in
OPS-14.

**Implemented as** (O1, #752). The twin table grows at least as fast (F9b), so both
tables are measured, under one family with the bounded label
`table` (`outbox_events`, `machine_runtime_observations`, `other`):

- `shapebox_database_table_bytes{table}`: `pg_total_relation_size`;
- `shapebox_database_table_rows_estimated{table}`: `pg_class.reltuples`. It is absent
  (not NaN) before the first analyze, because the registry drops NaN samples;
- `shapebox_database_table_stats_age_seconds{table}`: the time since the last
  `ANALYZE` or autoanalyze, so the age of the estimate. It is absent when the table was
  never analyzed.

An oldest-row age is not exported. For the outbox, the existing oldest-pending gauge
already gives it (F13). For `machine_runtime_observations` no index on `received_at`
exists, so it would need a scan. The query reads only `pg_class` and
`pg_stat_user_tables`, and a test pins that the estimate does not move without an
`ANALYZE`. `pg_total_relation_size` opens each table with `AccessShareLock`, the lock
the pending-count query already takes on `outbox_events`. Behind a migration's
`ACCESS EXCLUSIVE` lock it waits, and the 5 s snapshot timeout cancels it. That
snapshot fails and the metrics go stale. It never takes a lock that conflicts with
writers.

### 4.2 Opt-in alert (O2)

- New config key `outbox_alert_table_bytes`, with no default and a range check when set.
- It is exported as the gauge `shapebox_outbox_alert_table_bytes`, which is NaN when
  the key is unset.
- New rule `ShapeboxOutboxTableLarge`:
  `shapebox_database_table_bytes{table="outbox_events"} > ignoring(table) shapebox_outbox_alert_table_bytes`,
  for 1h, at warning level. The key is a top-level config key and takes values from 1 MiB
  to 64 TiB.
- A comparison with NaN yields no series, so the rule never fires until the operator sets
  a threshold.
- The slice adds a runbook entry and promtool cases for unset, below and above.

### 4.3 Opt-in prune of runtime events (O3)

- Set `outbox_runtime_observation_retention_seconds` in the control plane
  only after agreeing a window. Omission or zero disables cleanup. Positive
  values must be whole seconds from 3,600 through 31,536,000 inclusive.
  Removing the setting and restarting stops future pruning. Restoring
  deleted rows requires a backup.
- The [loop](../../cmd/control-plane/outbox_prune.go) runs immediately
  and every 30 seconds outside historical recovery. Each pass has five
  seconds and removes at most 1,000 rows per instance. The
  [transaction](../../internal/operations/outbox_retention.go) uses one
  statement timestamp for age and lease comparisons. All conditions apply.
  1. `r.event_type = 'machine.runtime_observed'`;
  2. `r.created_at < statement_timestamp() - window`;
  3. `r.lease_until IS NULL OR r.lease_until <= statement_timestamp()`;
  4. some row `n` has `n.operation_id = r.operation_id`,
     `n.event_type = 'machine.runtime_observed'` and
     `n.operation_revision > r.operation_revision`. So the step keeps the row with the
     highest runtime revision of each operation. This revision is the machine's
     `observed_revision` (F9), not the operation revision. The comparison is never made
     against `requested` or `transitioned` rows.

  Condition 4 can use the unique index of F2.
- **Why this is safe for every reader.**
  - The event API selects only `requested` and `transitioned` rows. Its cursor is the
    operation revision, not an outbox ID or a runtime revision (F6). A client in the middle
    of a stream cannot hold a cursor that points at a pruned row, and its gap check never
    sees one.
  - `loadCommand`, checkpoint cleanup diagnosis and teardown command checks read only revision-0 `requested` rows
    from the outbox (F7, F7a). The teardown schema checks depend on the relation alone.
  - Publication cancel writes `delivered_at` only on `requested` rows (F5).
  - Replay idempotency rests on `machine_runtime_observations` (F9).
  - No later insert reuses a pruned revision (F9).
  - Keeping the newest row is therefore not needed by any reader today. It is a
    conservative choice: a future machine event stream (Q2) still has the latest state
    for each operation.
- The rows are selected `FOR UPDATE SKIP LOCKED`. The event type is a constant in the
  statement, and a test pins that the step never deletes another type.
- `shapebox_outbox_pruned_total` counts confirmed commits in rows.
  A timeout or lost acknowledgement does not add to the counter.
- [Migration 0101](../operator/upgrade.md#runtime-event-age-index-0101)
  adds the partial age index and checks prebuilt indexes. The
  [local exercise](../reports/outbox-retention-2026-12-14.md) covers
  one million synthetic rows. Installed build costs still need verification.
- **Scope.** O3 removes only the duplicate in the outbox. `machine_runtime_observations`
  keeps growing at least as fast (F9b), so the heartbeat-driven growth of the database is
  not bounded until OPS-14 or Q2 decides that table's retention.
- **Audit.** By default a prune writes no per-row audit event. Whether it records a
  summary `system` event is Q4.

### 4.4 Later, HUMAN

- **O4, operation history (with OPS-14).** Delete a terminal operation, its transitions
  and its outbox rows in one transaction, and only when nothing references the operation
  (C2 lists the references). The window and the idempotency
  semantics after deletion are Q3.
- **O5, dispatcher.** Built only with a named consumer (Q1). That consumer must:
  - deduplicate by event ID (F4);
  - keep the runtime cursor separate from the operation cursor (F6);
  - never export the raw `requested` payload (F14), so a webhook gets a redacted
    projection.

  O5 also changes the O3 predicate (§3).

## 5. Slices

| Slice | Content | Decision needed |
| --- | --- | --- |
| O0 (done, #752) | Docs and tests only. Correct `docs/observability.md:125-127` at `7c494421` (it says what the backlog is, not that a dispatcher is missing). Pin F4 (no production `Claim` caller), F6 (a gap gives 409), F7 (a missing revision-0 row stops delivery and recovery) and F9 (no reader of runtime events) | none |
| O1 (done, #752) | Size metrics (§4.1) | none |
| O2 (done, #752) | Opt-in size alert and runbook (§4.2) | none to ship; the operator picks the threshold (Q5) |
| O3 (local) | Opt-in runtime event prune, its index migration and counter (§4.3) | none to ship; enabling it needs a window (Q2, D-06) |
| O3b | Stop writing `machine.runtime_observed` rows, or write them only when the state changes | **HUMAN** (Q2) |
| O4 | Operation history retention, together with OPS-14 | **HUMAN** (Q3, D-06) |
| O5 | Dispatcher and consumer | **HUMAN** (Q1) |

## 6. Compatibility

- **REV_S3 (`internal/revs3frozen`).** Nothing changes on the wire. Node reports, command
  delivery and receipts are unchanged. A REV_S3 node writes the same reports, and its
  replay idempotency rests on `machine_runtime_observations` (F9), not on outbox rows.
- **CP downgrade.** O3's migration makes the database unreadable to an older CP (F19), as
  any migration does. The way back is the documented restore. O0–O2 add no migration.
- **Config.** An older CP refuses the new keys (F18). Remove them before a restore into an
  older release.
- **Backup and restore.** The new index is part of the schema inventory. A backup taken
  after a prune has no pruned rows, and nothing reads those rows (F9).
- **Metrics and dashboards.** New series only. The existing gauges and panel are unchanged
  (F13).
- **Tests that count outbox rows** (F16, and the "no double effect" checks in the
  checkpoint docs) count rows of live operations. The prune leaves the newest row of an
  operation and only removes rows older than the window, so those tests are unaffected.

## 7. Human questions

1. **Consumer.** Is there a consumer for outbox events in beta: webhooks, an internal bus,
   or none? Proposal: none. Do not ship a dispatcher until one is named (O5).
2. **Runtime event rows (D-06).** Keep writing them and prune them after a window X (which
   value?), or stop writing them (O3b)? No reader exists today. The only reason to keep them
   is a future machine event stream. Either way, how long are `machine_runtime_observations`
   rows kept? They grow at the same rate, and replay and recovery read them (F9b), so this
   is decided with OPS-14.
3. **Operation history (D-06, OPS-14).** How long are terminal operations kept? What does a
   retried request with an expired idempotency key get?
4. **Audit.** Should a prune record a summary `system` audit event, or is the counter
   enough? This follows SEC-07 Q3.
5. **Alert threshold.** What table size should alert on a typical installation? This is the
   value for `outbox_alert_table_bytes`. Until the operator sets one, the alert stays off.
