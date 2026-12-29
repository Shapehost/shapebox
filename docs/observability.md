# Observability: bounded metrics and redacted diagnostics

This document covers the M7-04 work for tracker task M7-04 so far:

- Prometheus-compatible metrics on the control plane and the node agent,
  including the plan §14 operational metrics: operation step latency, VM
  readiness stages, snapshot/checkpoint outcomes and bytes, filesystem
  headroom, VMM exits and OOM kills, and session/tunnel counts.
- Leak-oriented process metrics.
- Operation-correlated structured logs across the CP → node → helper hops,
  with an optional W3C `traceparent` header as log-based
  [trace context](#trace-context) (no span exporter).
- Redacted diagnostics bundles.
- A [soak/load harness and report generator](runbooks/soak.md).
- The [alerting minimum](#alerting-minimum): checked-in Prometheus alert
  rules with a [runbook](runbooks/alerts.md) section per alert.
- [Grafana dashboards](#dashboards) for the control plane, the node agent and
  helper, and scheduled backups, checked against the registered families.

It does not add a tracing backend or span exporter, alert delivery to
people, or a multi-day soak run; see [Remaining work](#remaining-work).

Everything here is **off by default**. Without the new configuration fields,
neither binary opens an additional listener or changes behavior.

## Metrics implementation

`internal/metrics` is a small standard-library implementation of the
Prometheus text exposition format 0.0.4. It adds no third-party dependency.

- Counters, gauges, fixed-bucket histograms and scrape-time gauge functions.
- Every registry has a hard series cap (control plane 1024, node agent 512),
  and every labelled family has its own cap sized to its closed enumeration.
  If a new label combination would exceed a cap, or a label value is invalid
  (over 128 bytes, not UTF-8, or contains a control character), it is refused.
  The caller gets a nil handle whose methods do nothing, and
  `shapebox_metrics_series_refused_total` is incremented. A non-zero
  refusal count is a bug to investigate.
- Gauge families built from database snapshots are replaced as a whole in one
  operation, so a scrape never sees half of one snapshot and half of another,
  and stale series are dropped.
- Output is in a fixed order (families by name, then series by label values).

## Security

- **Do not expose metrics listeners publicly.** They use plain HTTP and have
  no authentication. They serve only `GET`/`HEAD /metrics`: no pprof, no
  debug endpoints and no cookies. They never read session state.
- Label values come only from fixed enumerations. Paths and project, user,
  machine, node and operation IDs are never label values. HTTP requests are
  grouped into fixed route classes, never raw paths.
- No metric value or label is a secret, path, URL, DSN or request payload.
  Database errors are counted and never logged verbatim.
- Database-derived values come from a background snapshot (every 30s, 5s
  timeout) in a read-only repeatable-read transaction. Scrapes never query
  PostgreSQL, so a scrape flood cannot add database load.

## Control plane

Optional configuration (strict JSON; unknown fields are rejected):

```json
"metrics": { "listen": "127.0.0.1:9464" }
```

`listen` must be a literal IP `host:port`. Its port must differ from the
dashboard and preview listener ports. Non-loopback addresses, including
`0.0.0.0`, are rejected unless `"allow_non_loopback": true` is set. That flag
is your explicit statement that the address is on a protected scrape network.
Read-only snapshots keep the listener available in `--historical-recovery` mode.

| Metric | Type | Labels |
| --- | --- | --- |
| `shapebox_http_requests_total` | counter | `route_class` (health, static, auth, node, admin, project, events, websocket, other), `status_class` (1xx–5xx, other) |
| `shapebox_http_request_duration_seconds` | histogram | `route_class`; the streaming classes `events` and `websocket` are counted but excluded, because their duration is a session lifetime |
| `shapebox_operations` | gauge | `type` (closed list `machines.OperationTypes`; `admin.*` → `admin`, unknown → `other`), `status` (pending, running, succeeded, failed, canceled, other) |
| `shapebox_nodes` | gauge | `state` from `node_inventory` (Ready, Validating, Revoked, other) |
| `shapebox_nodes_maintenance` | gauge | — |
| `shapebox_capacity_allocatable` | gauge | `resource` (vcpu, memory_mib, disk_mib); summed over non-revoked nodes that are not in maintenance |
| `shapebox_capacity_reserved` | gauge | `resource`; uses the same accounting as admission (`usageWhere`), summed over all nodes |
| `shapebox_capacity_reserved_machines` | gauge | — |
| `shapebox_outbox_pending_events` | gauge | —: rows with `delivered_at` unset, which is almost every row ever written (see below) |
| `shapebox_outbox_oldest_pending_age_seconds` | gauge | —: age of the oldest such row, about the age of the installation |
| `shapebox_database_table_bytes` | gauge | `table` (outbox_events, machine_runtime_observations, other): `pg_total_relation_size` of the table, with its indexes and TOAST (OPS-12) |
| `shapebox_database_table_rows_estimated` | gauge | `table`: planner row estimate `pg_class.reltuples`; absent before the table's first `ANALYZE` |
| `shapebox_database_table_stats_age_seconds` | gauge | `table`: seconds since the last `ANALYZE` or autoanalyze, so the age of the estimate; absent when never analyzed |
| `shapebox_outbox_alert_table_bytes` | gauge | —: the configured `outbox_alert_table_bytes`; NaN while unset, so `ShapeboxOutboxTableLarge` is off |
| `shapebox_background_loop_duration_seconds` | histogram | `loop` (exec_private_purge, exec_job_private_purge, file_private_purge, idle_reconcile, upgrade_expiry, session_record_retention, outbox_prune, metrics_snapshot) |
| `shapebox_background_loop_failures_total` | counter | `loop`; shutdown cancellation is not counted |
| `shapebox_observability_snapshot_timestamp_seconds` | gauge | Unix time of the last successful snapshot (0 until the first one) |
| `shapebox_build_info` | gauge | `component`, `version`, `revision`, `go_version` |
| `shapebox_http_streams_active` | gauge | `route_class` (events, websocket): open SSE/WebSocket sessions |
| `shapebox_operation_step_duration_seconds` | histogram | `op_class` (create, start, stop, delete, suspend, resume, restore, checkpoint_transition, checkpoint_maintenance, snapshot_create, snapshot_delete, publication, admin, other), `step` (queue, progress, execute, direct, total), `outcome` (running, succeeded, failed, canceled) |
| `shapebox_machines` | gauge | `state`: closed list of observed states (`machines.MachineStates`) plus `other` |
| `shapebox_checkpoints` | gauge | `state`: managed checkpoint states. `suspend_recovery_required` (migration 0091) is a failed suspend the probe found cannot be aborted; it is held (CKP-105, alert `ShapeboxCheckpointSuspendRecoveryRequired`). `suspend_aborting` and `suspend_aborted` (migration 0094) are a project writer's abort of such a suspend in flight and settled (CKP-105 S4, off by default). `damage_fencing` and `damage_fenced` (migration 0096) are a damaged checkpoint's fence in flight and done (CKP-10 S2, [checkpoint damage](operator/checkpoint-damage.md)) |
| `shapebox_snapshots` | gauge | `state`: capturing, ready, deleting, deleted |
| `shapebox_storage_holds` | gauge | `kind` (machine, snapshot, publication_staging, restore_staging, checkpoint, cold_source, resume_copy): unreleased holds |
| `shapebox_storage_holds_disk_mib` | gauge | `kind`: disk MiB held by those holds |
| `shapebox_sessions_active` | gauge | `kind` (desktop, preview, file_transfer): unexpired, unrevoked sessions |
| `shapebox_publication_tombstones_stranded` | gauge | `reason` (collector_revoked, collector_not_reporting, collector_identity_unreported, collector_identity_mismatch; with `publication_collector_holders` "enforce" also no_collector_holder, collector_not_holder, collector_role_mismatch): live, uncollected publication tombstones past grace that the collection hand-out will not give their collector |
| `shapebox_publication_credential_rotation_due` | gauge | —: publication credential holder rows of revoked nodes whose bucket credential is not recorded as rotated ([rotation report](operator/publications.md#credential-rotation-report)). A positive count for one minute triggers a warning |
| `shapebox_publication_cancellations_refused` | gauge | `reason` (node_journal_full): canceling publications whose node refused to journal the cancellation |
| `shapebox_publication_restore_failures_terminal_recent` | gauge | `class` (integrity_mismatch, store_missing, other): publication restores that turned terminal in the last hour, at the fifth counted import failure ([SNP-56](security/findings-register.md#snp-56), migration 0089) |
| `shapebox_publication_restore_terminal_unreleased` | gauge | —: terminal publication restores whose automatic abort is neither released nor superseded |
| `shapebox_publication_restore_terminal_unreleased_oldest_age_seconds` | gauge | —: age of the oldest of those, from its terminal report; 0 when none |
| `shapebox_nodes_heartbeat_stale` | gauge | —: non-revoked nodes whose last heartbeat is missing, in the future or at least 2 minutes old (the `node_inventory` bound) |
| `shapebox_nodes_certificate_min_remaining_seconds` | gauge | —: smallest certificate remaining lifetime over non-revoked nodes, negative when one has expired; NaN with no such node and before the first snapshot |
| `shapebox_node_ca_not_after_timestamp_seconds` | gauge | —: Unix time at which the loaded node CA expires; NaN when no node CA is configured (OPS-05 K0) |
| `shapebox_node_ca_remaining_seconds` | gauge | —: seconds until the loaded node CA expires, computed at scrape time, negative once expired; NaN without a node CA. Node certificate issuance stops one hour (one node-certificate lifetime) before 0 |
| `shapebox_node_ca_can_issue_node_certificate` | gauge | —: 1 when the loaded node CA can cover a full one-hour node certificate issued now (the issuer's own rule, `nodepki.Issuer.CanCover`), else 0; NaN without a node CA. At 0 enrollment, certificate rotation and expired-certificate recovery all fail |
| `shapebox_node_ca_rotation_phase` | gauge | `phase` (`steady`, `staged`, `cut_over`): 1 for the control plane's current node CA rotation phase, 0 for the others; no series without a node CA. Read at startup and after every `shapebox user node-ca-rotation` command or status read (OPS-05 K2b, [nodes](operator/nodes.md#node-ca-rotation)). No alert yet: the stall threshold is open (Q3) |
| `shapebox_authority_rotation_due` | gauge | No labels. A validated takeover with a retained node CA or execution signing key reports 1. Other installations report 0. Before startup validation the value is NaN. |
| `shapebox_authority_key_info` | gauge | `authority` (node_ca, execution_signing), `sha256_prefix` (first 12 hex characters of a public SHA-256: the node CA PEM file hash nodes pin as `node_ca_sha256` in `identity.json`, and the execution `key_id`): 1 per loaded authority. The execution signing key is a bare Ed25519 key with no validity period, so it has no expiry gauge. Read once at startup: authority material has no in-process reload (only the preview certificate reloads, SEC-74) |
| `shapebox_preview_certificate_not_after_timestamp_seconds` | gauge | —: Unix time at which the preview gateway's served TLS certificate expires; NaN when the preview gateway is disabled (SEC-74) |
| `shapebox_preview_certificate_remaining_seconds` | gauge | —: seconds until the served preview certificate expires, computed at scrape time, negative once expired; NaN without the preview gateway |
| `shapebox_customer_preview_end_timestamp_seconds` | gauge | Reviewed customer cutoff in Unix seconds. Retained after expiry, early retirement or listener failure. NaN without a customer publication |
| `shapebox_customer_preview_listener_failed` | gauge | 1 after unexpected listener failure. Expiry and [retirement after approval loss](runbooks/alerts.md#shapeboxpreviewcertificateexpiring) leave 0 and both served certificate gauges return NaN. NaN without a customer publication |
| `shapebox_preview_certificate_last_reload_success_timestamp_seconds` | gauge | —: Unix time the served preview certificate and key were loaded, at startup or by the one-minute reload; NaN outside shared preview mode |
| `shapebox_preview_certificate_last_reload_failure_timestamp_seconds` | gauge | —: Unix time changed preview TLS files were last refused (the previous pair stays served); 0 when none since startup, NaN outside shared preview mode |
| `shapebox_preview_certificate_reload_failing` | gauge | —: 1 while the preview TLS files on disk differ from the served pair and fail a startup check, else 0; NaN outside shared preview mode |
| `shapebox_nodes_host_stack` | gauge | `state` (unbaselined, sanctioned, changed, unverified, other): non-revoked nodes by reported CKP-22 guard state; a stored value that no longer parses counts as `unverified`, as the resume guard treats it; nodes that report none are not counted |
| `shapebox_release_security_epoch` | gauge | —: the release security epoch compiled into this control plane (REL-05, `internal/securityepoch`) |
| `shapebox_release_security_floor` | gauge | —: the control plane's release security floor (migration 0083) as of the last snapshot; it rises at start to the compiled epoch and never falls (REL-05 A3, report only) |
| `shapebox_nodes_security_epoch` | gauge | `state` (at_or_above_floor, below_floor, unknown): non-revoked nodes by the epoch in their optional `security_epoch` heartbeat report against the control-plane floor; no report (a REV_S3-era agent) or one that does not parse is `unknown` |
| `shapebox_nodes_below_security_floor` | gauge | —: non-revoked nodes below the control-plane floor, counting `unknown` as epoch 0 (so below any floor of 1 or more). Report only: nothing refuses such a node (REL-05 design §6 Q3) |
| `shapebox_checkpoint_resume_failures_recent` | gauge | `class` (the `hostruntime.FailureCause` classes, other): typed resume failure causes recorded in the last hour (CKP-12) |
| `shapebox_database_read_only` | gauge | —: 1 when the snapshot session found PostgreSQL in recovery or defaulting transactions to read-only (every mutation fails; the `/readyz` condition), else 0; 0 before the first snapshot. The snapshot itself is read-only and keeps succeeding then |
| `shapebox_checkpoint_resume_retirements_pending` | gauge | —: admitted resume retirements not yet settled: neither completed (`result`) nor refused (`refusal`, CKP-103 since migration 0075) |
| `shapebox_checkpoint_resume_retirement_oldest_pending_age_seconds` | gauge | —: age of the oldest of those, 0 when none (CKP-103) |
| `shapebox_checkpoint_suspending_oldest_age_seconds` | gauge | —: age of the oldest checkpoint still `suspending`, from its admission; 0 when none. A suspend grant lasts at most 30 s (CKP-105) |
| `shapebox_checkpoint_suspend_failures_recorded` | gauge | —: `suspending` checkpoints with a recorded typed suspend failure (`suspend-failure`, migration 0087): the suspend can no longer succeed and stays held (CKP-105) |
| `shapebox_storage_holds_revoked_node`, `shapebox_storage_holds_revoked_node_disk_mib` | gauge | `kind` (checkpoint, resume_copy): unreleased checkpoint reservations and retry resume copies on revoked nodes, and their disk MiB (CKP-104) |
| `shapebox_go_*`, `shapebox_process_*` | gauge/counter | see [process metrics](#process-metrics) |

How to read some of these:

- **Operation counts** cover the whole `operations` table. The query is one
  `GROUP BY`, read from the `operations_action_status` index (migration
  `0080`) as an index-only scan. It still reads every row, so its cost grows
  with table size: about 49 ms at 1M operations on the lab host (84 ms
  without the index). That is acceptable at 30s intervals; operation-history
  retention is decision D-06 (OPS-14).
- **Outbox "pending" is not a queue backlog.** `outbox_events` is the
  operation event history the events API replays, the store of each
  operation's original node command, and a log of `machine.runtime_observed`
  rows with no application consumer ([OPS-12 design](design/outbox-retention.md) §1).
  No production code claims or acknowledges rows, so almost every retained
  row counts as pending, and the oldest pending age is about the age of
  the installation. Rising values are expected and are not a fault. A row's
  `delivered_at` does not mean it can be pruned. The count visits every
  pending row, so its cost grows with the table. For size, use
  `shapebox_database_table_bytes` (below).
- **Table size** (`shapebox_database_table_*`) is read from the
  PostgreSQL catalog at constant cost for the two tables that grow without
  bound: `outbox_events` and `machine_runtime_observations` (one row per
  runtime report, at most about 2,880 rows a day per running machine). The
  row count is the planner estimate (`pg_class.reltuples`), absent before the
  first `ANALYZE`, and `..._stats_age_seconds` says how old that estimate is.
  The optional `outbox_prune` loop removes only superseded runtime
  events after the configured window. It leaves the separate observations
  table intact. See [retention](design/outbox-retention.md#43-opt-in-prune-of-runtime-events-o3).
- **Reserved vs. allocatable:** reserved capacity on maintenance or revoked
  nodes still counts as reserved, so reserved can exceed allocatable.
- **Holds** follow admission accounting (`usageWhere`) table by table. The
  `disk_mib` values summed over all kinds equal
  `shapebox_capacity_reserved{resource="disk_mib"}`; this is covered by an
  integration test. After a drain, a hold kind that stays above its pre-load
  value is a leak.
- **Stranded tombstones** are derived when the snapshot is taken from each
  collector's last collection request
  (`snapshot_publication_collector_reports`), with the same expression
  `publication-retention` shows as `stranded_reason`. Any non-zero value
  needs an operator: a revoked collector or one reporting another
  destination identity never collects on its own; reassign the collection
  ([publications](operator/publications.md#stranded-tombstones)).
  `collector_not_reporting` means no collection request for an hour, which
  includes a node that is down or whose publication worker is off.
- **Refused cancellations** are the typed `node_journal_full` refusals a
  node reported for a cancellation it could not journal. The publication
  stays `canceling` and keeps its holds. A value that stays non-zero means the
  node's journal cannot shrink
  ([publications](operator/publications.md#node-publication-journal-retention)).
  Both gauges alert on `> 0` for an hour
  ([alerting minimum](#alerting-minimum)).
- **`resume_copy` holds** count only resume attempts that charged an
  additional copy (retries, `additional_disk_mib > 0`). A first attempt's
  target copy is part of the checkpoint reservation and never gets a release
  row. Before OPS-04 the `shapebox_storage_holds{kind="resume_copy"}`
  count also included every first attempt ever made (its disk MiB was
  already right), so that count drops after the upgrade.
- **Checkpoint states** list every state of the `machine_checkpoints` CHECK
  constraint (17 since migration 0052). Before OPS-04 only the first seven
  had their own series and the rest, including `resume_retiring` and the
  transition states, were exported as `other`.
- **Alerting gauges** (`shapebox_nodes_heartbeat_stale` and the rows
  after it in the table) are read in the same snapshot transaction. They are
  aggregates over all nodes and never carry a node, machine or project
  identifier. A stopped node agent cannot report its own state, so the
  control plane's view is what detects a dead node.
- **Snapshot, checkpoint and restore durations and outcomes** are the
  `total` step of the corresponding `op_class` (`snapshot_create`, `suspend`,
  `resume`, `restore`, `publication`). The `outcome` label carries
  success/failure, and the histogram `_count` is the outcome count.

### Operation step latency

Step durations come from `operation_transitions`, which every lifecycle path
already writes. They are read by the same background loop as the snapshot (in
a separate read-only transaction, at most 2048 rows per refresh), never at
scrape time:

| Step | Measured interval |
| --- | --- |
| `queue` | admission → first `running` transition (dispatch, node pickup) |
| `progress` | `running` → a further `running` observation |
| `execute` | `running` → terminal status |
| `direct` | admission → terminal without a `running` transition |
| `total` | admission → terminal (API acceptance → completion) |

Limits:

- After a restart, only transitions created after the control plane started
  are observed. History is never replayed into histograms.
- Rows are read once they are 10s old (`machines.StepSettle`). A transaction
  that commits more than 10s after its rows' `created_at` can be missed, so
  the histograms are approximate, not an audit record.
- The `operation_transitions_created` index (migration `0080`) supports
  [both bounds](reports/operation-step-cutoff-2026-12-14.md) from the cursor
  through the cutoff fixed at statement start. The earlier lab measurement
  at 5M transitions was 0.3 ms with the index and 137 ms without it.
  Table growth remains unbounded pending retention decision D-06 (OPS-17).
- Some paths bump an operation's revision without a transition row. In that
  case the step falls back to admission time and overstates the step.

## Node agent

Optional field in the protected node configuration:

```json
"metrics_listen": "127.0.0.1:9465"
```

It applies only to `node-agent run`. Loopback is mandatory; there is no
override. If the listener stops later, node work continues.

| Metric | Type | Labels |
| --- | --- | --- |
| `shapebox_node_heartbeats_total` | counter | `result` (success, degraded = accepted while qualification is unavailable, failure) |
| `shapebox_node_heartbeat_duration_seconds` | histogram | — |
| `shapebox_node_worker_errors_total` | counter | `worker` (publication, publication_restore, snapshot, checkpoint, resume_disposal, exec, exec_job, file, file_stream_relay, preview_relay, desktop_relay, terminal_relay, lifecycle_reconcile, runtime_reconcile) |
| `shapebox_node_publication_storage_full_total` | counter | No labels. Subset of publication worker errors with [explicit write capacity refusals](runbooks/alerts.md#object-store-capacity-during-publication). |
| `shapebox_node_command_inbox_records` | gauge | `record` (command, receipt); counted from file names only, never opened |
| `shapebox_node_publication_journal_records` | gauge | `record` (journal: publication journal records; retire_refused: records whose retirement the control plane refused within the last hour), as of the last publication poll; absent before it. A `retire_refused` above 0 for more than an hour, or `journal` near 1,024, needs an operator ([journal retention](operator/publications.md#node-publication-journal-retention)) |
| `shapebox_node_publication_bucket_protection` | gauge | `control` (versioning; object_lock = object lock with a default retention rule): 1 enabled, 0 not enabled, -1 unknown (not readable). Exported only with `publication_bucket_check` or `require_bucket_versioning`, after the first check at start; refreshed hourly ([bucket protection](operator/bucket-protection.md), SEC-04) |
| `shapebox_node_certificate_expiry_seconds` | gauge | seconds until the node certificate expires (NaN until first read) |
| `shapebox_node_certificate_not_after_timestamp_seconds` | gauge | — |
| `shapebox_build_info` | gauge | `component="node-agent"`, … |
| `shapebox_node_helper_call_duration_seconds` | histogram | `call` (runtime_start, runtime_stop, runtime_delete, snapshot, checkpoint_suspend, checkpoint_resume, checkpoint_collect, checkpoint_cleanup, publication_export_begin, publication_export_release, publication_restore_begin, publication_restore_seal, exec, exec_job, file, heartbeat_preflight, heartbeat_generation, qualification_smoke), `outcome` (success, failure, canceled) |
| `shapebox_node_vm_readiness_seconds` | histogram | `path` (start, resume), `stage` (helper_admission, boot_to_ready, restore_to_running, total) |
| `shapebox_node_vmm_exits_total` | counter | `outcome` (guest_shutdown_observed, forced_termination, unconfirmed_exit, canceled, verified, other), one per distinct stop receipt |
| `shapebox_node_vmm_exit_observations_total` | counter | `class` (oom_killed_own_limit, oom_killed_ancestor, requested_stop, signaled, exited, unknown), one per new helper lookup classification while the operation stays in the node inbox. Delivery retries do not count. A node restart resets this history. A stop receipt can overlap an observation. See the [verification report](reports/node-exit-observations-2026-12-14.md). |
| `shapebox_node_artifact_bytes_total`, `shapebox_node_artifacts_total` | counter | `kind` (snapshot, checkpoint): logical bytes and count produced |
| `shapebox_node_relay_tunnels` | gauge | `relay` (terminal, desktop, preview, file_stream): established control tunnels |
| `shapebox_node_filesystem_{free_bytes,size_bytes,free_inodes,readable}` | gauge | `volume` (state, runtime, checkpoint, snapshot, publication, scratch) |
| `shapebox_node_helper_cgroup_{oom_events_total,oom_kills_total}` | counter | helper service cgroup subtree `memory.events` (includes every VMM) |
| `shapebox_node_helper_cgroup_pids`, `shapebox_node_helper_cgroup_memory_bytes` | gauge | `pids.current` / `memory.current` of the helper service cgroup subtree |
| `shapebox_node_host_oom_kills_total` | counter | kernel-wide `oom_kill` from `/proc/vmstat` |
| `shapebox_node_helper_open_fds`, `shapebox_node_helper_max_fds` | gauge | open fds and soft `RLIMIT_NOFILE` of the helper process, from the [helper poll](#helper-side-metrics) (NaN when unknown) |
| `shapebox_node_helper_goroutines` | gauge | goroutines of the helper process, from the helper poll (NaN when unknown) |
| `shapebox_node_helper_process_metrics_up` | gauge | 1 when the last helper poll succeeded, 0 when it failed or the helper predates the route (REV_S3); NaN before the first poll or without `helper_socket`. While it is 0 the helper gauges are NaN and `ShapeboxNodeHelperFDsNearLimit` cannot fire |
| `shapebox_node_helper_launch_stage_seconds` | histogram | `path` (start, resume), `stage` (runtime_cgroup, runtime_workspace, runtime_artifacts, runtime_network, runtime_preparation, runtime_spawn, runtime_api, runtime_launch_receipt, snapshot_load, guest_ready, clock_sync, guest_identity, network_rebind, block_probe, network_probe, runtime_inspect): completed host-observed launch stages, timed by the helper |
| `shapebox_node_helper_launch_stage_failures_total` | counter | `path`, `stage` (as above): launches that failed in that stage (cancellations excluded) |
| `shapebox_node_helper_launches_total` | counter | `path`, `outcome` (success, failure, canceled) |
| `shapebox_node_relay_bytes_total` | counter | `relay` (terminal, desktop, preview, file_stream), `direction` (received, sent): bytes on the relay connections to the control plane, TLS and WebSocket framing included |
| `shapebox_node_relay_connections` | gauge | `relay`: open relay connections to the control plane, control tunnels and data streams |
| `shapebox_go_*`, `shapebox_process_*` | gauge/counter | see [process metrics](#process-metrics) |

The inbox count, certificate expiry, filesystem headroom and cgroup counters
are refreshed once per run-loop iteration, at most every 30s. If a refresh
fails, the previous values are kept; a value that has never been read is
exported as NaN. A failed `statfs` drops all three headroom readings for
that volume and sets `shapebox_node_filesystem_readable` to 0 until success (1).

Notes on the node metrics:

- **Helper calls** are timed in the node agent around each privileged helper
  call. The heartbeat preflight and generation probes have separate labels
  so operators can distinguish them from lifecycle work. Reconciliation
  lookups and probes stay excluded.
- **Readiness stages** use the helper's recorded start time.
  `helper_admission` runs from node call start to helper start;
  `boot_to_ready` (start path) and `restore_to_running` (resume path) run from
  helper start to the receipt. Replayed receipts are ignored: if the helper's
  start time is before the call began, the call is a replay, not a launch.
  The helper also times each host-side launch stage
  ([helper-side metrics](#helper-side-metrics)). Terminal and desktop session
  readiness inside the guest is not measured: that needs a guest agent change
  and a desktop image rebuild.
- **VMM exits** count helper stop receipts with `process_exited`, deduped by
  operation and stop ID in a bounded 4096-entry set. A separate counter
  records classified lookup failures when the helper finds an exited VMM.
  **OOM kills** are visible through the helper cgroup counters regardless of
  which VMM was killed.
- **Filesystems:** `state` is always the node state directory. Add helper
  storage roots with the optional, closed-name configuration below. Paths
  are never label values, and diagnostics bundles redact the map.

```json
"metrics_filesystems": {"runtime": "/var/lib/shapebox-helper", "checkpoint": "/srv/shapebox/checkpoints"}
```

`metrics_filesystems` requires `metrics_listen`. Keys must be one of
`runtime`, `checkpoint`, `snapshot`, `publication` or `scratch`, and values
must be absolute clean paths.

### Helper-side metrics

[OPS-10](security/findings-register.md#ops-10). The privileged helper has no
metrics listener. It serves its own counts on its UID-checked socket instead
(`GET /v1/helper/process-metrics`): open fds, its soft `RLIMIT_NOFILE`,
goroutines and cumulative launch stage counts since the helper started. When
`metrics_listen` and `helper_socket` are both set, `node-agent run` polls the
route at start and then every 30 s (5 s timeout) and re-exports the values
with the `shapebox_node_helper_*` families above. No new configuration
field is needed. The reply carries only counts: no path, machine, operation,
project or other identifier.

- **Launch stages** are the host-side stages of the boot sequence that fresh
  starts and checkpoint restores share. They are the same stage names
  `CheckpointResumeFailure` already reports. A stage is timed from entering
  it until entering the next one; the last one (`runtime_inspect`) ends when
  the launch succeeds. A failed launch counts one
  `…_launch_stage_failures_total` in the stage it failed in, and that partial
  stage stays out of the histogram. See [artifact failures](#artifact-failures). A canceled launch counts only
  `outcome="canceled"`. On the start path, `snapshot_load` covers VM
  configuration and `InstanceStart`, and `clock_sync` and `network_rebind`
  are no-ops. `guest_ready` is the host waiting for the guest agent's ready
  reply over vsock; nothing is measured inside the guest.
- **Deltas.** The node keeps the last helper reply. The first reply after the
  node agent starts only sets the baseline, so the helper's history does not
  show up as one burst. When the helper's start time changes (a helper
  restart), all of the new helper's counts are added. A reply whose counts
  went down without a restart is ignored. Launches that finish between a
  helper start and the node's first poll after its own start are not counted.
- **Unknown values.** If a poll fails or the reply is invalid, the three
  process gauges become NaN and the counters keep their values. A helper
  without the route (REV_S3 or any older release) answers 400, so on such a
  node these families stay NaN or at 0. A REV_S3 node agent never calls the
  route.
- **Relay traffic** is counted in the node agent itself, on the connections
  each relay dials to the control plane (control tunnel and per-stream data
  connections). The counts are wire bytes below TLS, and the only label is
  the relay kind. Per-session counts are deliberately not kept.

## Process metrics

Both binaries export the following families, read at scrape time from the Go
runtime and `/proc/self`:

- `shapebox_go_goroutines`
- `shapebox_go_heap_objects_bytes`
- `shapebox_go_memory_total_bytes`
- `shapebox_go_gc_cycles_total`
- `shapebox_go_gc_pause_p99_seconds` and `shapebox_go_gc_pause_max_seconds`
  (lifetime stop-the-world GC pause distribution, reported as bucket upper bounds)
- `shapebox_process_open_fds`
- `shapebox_process_resident_memory_bytes` (Linux only; NaN elsewhere)
- `shapebox_process_start_time_seconds`

These support plan §17's agent memory-growth and GC-pause measurements and the
soak leak checks. The open-fd count reads a bounded directory listing, and the
runtime sample is cached for one second, so concurrent scrapes stay cheap.

## Log correlation

Correlation uses only opaque identifiers: the operation ID (32 lowercase
hex), machine ID, node ID and machine generation. Project and user IDs,
paths, payloads, tickets and credentials are never added. The package is
`internal/telemetry`; it uses only the standard library.

- **CP → node:** commands already carry the operation ID. The node agent
  attaches each assignment's correlation (`operation_id`, `machine_id`,
  `node_id`, `generation`) to the request context.
- **node → CP:** node API requests made on behalf of an assignment send the
  `X-Shapebox-Operation` header. The control plane accepts it only on a
  request whose client certificate verified against the node CA (the same
  check as for `traceparent` below). On browser, tenant API and enrollment
  requests it is ignored, so their events carry only the operation a handler
  records ([SEC-70](security/findings-register.md#sec-70)).
- **node → helper:** helper requests send the same header. The helper accepts
  it only when it is a valid 32-hex ID; anything else is ignored and never
  echoed. Helper runtime failure lines append ` operation_id=<id>`.
- **Control plane:** every response carries `X-Shapebox-Request` (a random
  per-request ID). The CP logs one `api_request` event when a handler admits
  a lifecycle, snapshot or checkpoint operation, when a verified node call
  carrying an operation header is refused (4xx), and on every 5xx. The event carries the
  request ID, the correlation fields, route class, method, status, duration
  and operation type. It never contains paths, query strings, bodies or
  cookies.
  For snapshot and checkpoint recovery, match the operation ID to the
  admitted action. A repeated request can return a record containing
  several earlier commands. For example, a cold disposal uses its own
  operation ID, even when the response also includes the original cold
  launch. Repair, cancellation and revocation also have distinct IDs.
  Discovery refresh creates no operation and keeps the request trace.
- **Node agent:** each timed helper call logs one `helper_call` event with the
  correlation, call, outcome and duration. Error text is not logged.
  `heartbeat_preflight` times the local helper probe. A successful response
  can still report Blocked or NeedsReboot. `heartbeat_generation` times the
  fresh generation request for automatic qualification after preflight
  passes. Neither event includes the socket path or generation digest.
  For `qualification_smoke`, the duration covers the entire helper request,
  including profile validation before the journal intent. The event omits
  the challenge identifier and socket path. A successful call means a
  response arrived without a client error. Check the receipt for the smoke
  result and the control plane for current readiness. A replay can return an
  older receipt. Never subtract its duration from a later request.

### Trace context

[OPS-04](security/findings-register.md#ops-04) tracing minimum. It names no
vendor and exports nothing. Every hop logs `trace_id`, its own `span_id` and
the caller's `parent_span_id`, so one call tree can be rebuilt from the
control-plane, node-agent and helper logs (journal) alone.

- **Header.** The optional W3C Trace Context header `traceparent`, version
  `00` only: exactly 55 bytes, lowercase hex, trace ID and parent span ID
  not all zeros, exactly one header value. Anything else (oversize,
  uppercase, another version, a duplicate, a control character) is ignored
  and the receiver starts a new trace. The flags sent are always `00`
  (nothing records spans). The value is never echoed in a response, and
  `tracestate` is not read.
- **Who may continue a trace.** The control plane continues an inbound
  `traceparent` only on a request whose client certificate verified against
  the node CA, which is the server's only `ClientCAs`, so only node agents can
  continue one. Browser, tenant API and enrollment requests always start a new
  trace, whatever they send. The helper continues it because its socket
  accepts only the node agent's UID. No guest-supplied value reaches a
  header: guests have no HTTP path to these servers.
- **CP → node.** Commands carry no new field. The node agent's span for one
  assignment takes the CP-issued operation ID as its trace ID. When a request
  that started its own trace admits an operation, its `api_request` event is
  re-rooted on the operation ID the handler named (its own `span_id` is kept;
  an inbound `X-Shapebox-Operation` is never used). So the admission event
  and every node and helper record of the operation log the operation ID as
  `trace_id` (`TestAdmissionToAssignmentShareTrace`). Earlier handler events
  keep the first trace ID. A trace continued from a node is never re-rooted.
- **node → CP, node → helper.** Requests made inside an assignment send
  `traceparent` next to `X-Shapebox-Operation`. Each timed helper call
  has its own span: the `helper_call` event's `span_id` is the
  `parent_span_id` of the helper's records. Heartbeat preflight,
  generation and smoke helper calls start separate traces without an
  operation ID. The heartbeat POST to the control plane carries no
  assignment context.
- **Where it is logged.** Every `telemetry.Event` (`api_request`,
  `helper_call`) adds `trace_id`, `span_id` and `parent_span_id`. The helper's
  plain-text runtime failure lines append
  ` operation_id=… trace_id=… span_id=… parent_span_id=…` (validated hex
  only). Durable on-disk journals (command inbox, publication journal,
  qualification history) are not changed; their formats are frozen for REV_S3
  readers.
- **REV_S3 compatibility.** The header is optional in both directions. A
  REV_S3 helper or control plane ignores it (its only inbound reader is the
  operation header). The added bytes fit the helper's 4096-byte header
  limit. A REV_S3 node agent sends none and is served unchanged with a fresh
  root span. `TestREVS3PeersInteroperate` pins both directions.

OpenTelemetry is not linked in. The header is the W3C format OpenTelemetry
propagates, so an exporter can be added later behind an option that is off
by default. The choice of exporter and backend is left to a human
([Remaining work](#remaining-work)).

`SHAPEBOX_LOG_FORMAT=json` (or `text`) switches the control plane and the
node agent to structured slog output tagged with `component`. That also
captures existing `log.Printf` lines. The default leaves the current output
format unchanged; correlated events then appear as ordinary slog text lines
that still carry their attributes.

## Diagnostics bundles

```sh
shapebox diagnostics --config /etc/shapebox/control-plane.json [--operations 50] [--offline | --require-reads]
node-agent diagnostics --config /etc/shapebox/node.json
```

Both commands print one JSON document (`format: shapebox-diagnostics/v1`)
to stdout. Both are read-only. `shapebox` never runs migrations. It checks the
schema with `migrations.Verify`. `node-agent diagnostics` does not open the
node identity, does not take the node lock and does not contact the control
plane.

Each bundle contains:

- **Versions:** build version, VCS revision, Go version, OS/arch and CPU count.
  The control-plane bundle also includes the PostgreSQL server version (numeric
  part only).
- **Kernel settings:** a fixed allow-list of sysctl keys
  (`diagnostics.KernelKeys`). Values that are missing, not regular files,
  oversized or non-printable are left out.
- **Configuration**, redacted by allow-list:
  - Strings appear only if they are listed in `ControlPlaneConfigAllow` or
    `NodeConfigAllow`. Today that means listener addresses and the
    publication-scope enum.
  - Booleans and numbers appear as-is.
  - Everything else, including every path, origin, issuer, client ID, backend
    identity, server URL and any field added later, becomes `[redacted]`.
- **Control-plane aggregates:** the same snapshot the metrics use.
- **Recent operation summaries:** up to 200, each with exactly five fields:
  opaque 32-hex `id`, bounded `type`, `status`, `revision` and `created_at`.
  Project and user identifiers, idempotency keys, desired/observed state and
  request digests are never selected. IDs that are not opaque hex are withheld.
- **Node facts:** whether the KVM device, helper socket and state directory are
  present, and command-inbox record counts.

Database problems use fixed [read statuses](#partial-control-plane-diagnostics) and categories
(`credential_unreadable`, `configuration_invalid`, `unavailable`, plus
`schema: current|incomplete|drift|unknown`). Raw driver errors and DSNs are
never printed.

Tests seed sentinel values into every secret-bearing configuration field, the
DSN, operation payloads, project and admin identifiers, and inbox record
contents. They then assert that no sentinel appears in any bundle or metrics
output. See `internal/diagnostics`, `cmd/shapebox/diagnostics*_test.go`,
`cmd/node-agent/diagnostics_test.go`, `cmd/control-plane/metrics*_test.go` and
`internal/machines/observability_integration_test.go`.

## Alerting minimum

[OPS-04](security/findings-register.md#ops-04). The rule files are
[`packaging/prometheus/control-plane-alerts.yml`](../packaging/prometheus/control-plane-alerts.yml)
(scrape job `shapebox-control-plane`) and
[`packaging/prometheus/node-agent-alerts.yml`](../packaging/prometheus/node-agent-alerts.yml)
(job `shapebox-node-agent`, scraped on the node host because the node
listener is loopback-only). Setup, the operator action for every alert, what
is not covered and an ad hoc query set are in the [alerts runbook](runbooks/alerts.md);
the [dashboards](#dashboards) chart the same families.

The M7-04 minimum follows the incident classes in the runbooks and register.
Thresholds still need tuning on an installed system.

| Incident class | Alert | Signal (source) | Threshold | Severity |
| --- | --- | --- | --- | --- |
| Control plane down; migration drift (refused start) | [`ShapeboxControlPlaneDown`](runbooks/alerts.md#shapeboxcontrolplanedown) | `up` (Prometheus) | 0 or absent for 2m | critical |
| PostgreSQL unreachable | [`ShapeboxDatabaseSnapshotStale`](runbooks/alerts.md#shapeboxdatabasesnapshotstale) | `shapebox_observability_snapshot_timestamp_seconds` (CP) | older than 180 s for 2m | critical |
| PostgreSQL read-only (OPS-07 condition) | [`ShapeboxDatabaseReadOnly`](runbooks/alerts.md#shapeboxdatabasereadonly) | `shapebox_database_read_only` (CP) | = 1 for 2m | critical |
| Outbox table size (OPS-12, opt-in) | [`ShapeboxOutboxTableLarge`](runbooks/alerts.md#shapeboxoutboxtablelarge) | `shapebox_database_table_bytes{table="outbox_events"}` vs `shapebox_outbox_alert_table_bytes` (CP) | above the configured `outbox_alert_table_bytes` for 1h; never while unset (no default) | warning |
| | [`ShapeboxBackgroundLoopFailing`](runbooks/alerts.md#shapeboxbackgroundloopfailing) | `shapebox_background_loop_failures_total` (CP) | > 2 in 15m (30 s loops), for 5m | warning |
| API 5xx rate | [`ShapeboxAPIErrorRateHigh`](runbooks/alerts.md#shapeboxapierrorratehigh) | `shapebox_http_requests_total` (CP) | 5xx > 5 % and > 0.02/s for 10m | warning |
| | `ShapeboxAPIErrorRateCritical` (same section) | same | 5xx > 25 % and > 0.1/s for 5m | critical |
| Node not heartbeating, crash-looping | [`ShapeboxFleetNodeHeartbeatStale`](runbooks/alerts.md#shapeboxfleetnodeheartbeatstale) | `shapebox_nodes_heartbeat_stale` (CP) | > 0 for 5m | critical |
| | [`ShapeboxNodeAgentDown`](runbooks/alerts.md#shapeboxnodeagentdown) | `up` (node scraper) | 0 or absent for 2m | critical |
| | [`ShapeboxNodeAgentRestarting`](runbooks/alerts.md#shapeboxnodeagentrestarting) | `changes(shapebox_process_start_time_seconds)` (node) | ≥ 3 starts in 30m | warning |
| | [`ShapeboxNodeHeartbeatFailing`](runbooks/alerts.md#shapeboxnodeheartbeatfailing) | `shapebox_node_heartbeats_total{result="failure"}` (node) | > 50 % over 10m, for 5m | critical |
| Node revoked | [`ShapeboxFleetNodeRevoked`](runbooks/alerts.md#shapeboxfleetnoderevoked) | `shapebox_nodes{state="Revoked"}` (CP) | increased in 15m | warning |
| Certificate expiry (M-B run 2) | [`ShapeboxFleetNodeCertificateExpiring`](runbooks/alerts.md#shapeboxfleetnodecertificateexpiring) | `shapebox_nodes_certificate_min_remaining_seconds` (CP) | < 600 s for 2m (renewal starts at 900 s) | critical |
| | [`ShapeboxNodeCertificateExpiring`](runbooks/alerts.md#shapeboxnodecertificateexpiring) | `shapebox_node_certificate_expiry_seconds` (node) | < 600 s for 2m | critical |
| Authority rotation after takeover (OPS-05 K6) | [`ShapeboxAuthorityRotationDue`](runbooks/alerts.md#shapeboxauthorityrotationdue) | `shapebox_authority_rotation_due` (CP) | 1 for 2m | warning |
| Node CA expiry (OPS-05 K0: the CA cliff, three years by default, one year for CAs made before K3) | [`ShapeboxNodeCAExpiring`](runbooks/alerts.md#shapeboxnodecaexpiring) | `shapebox_node_ca_remaining_seconds` (CP) | < 60 days for 10m | warning |
| | `ShapeboxNodeCAExpiryCritical` (same section) | same | < 14 days for 10m | critical |
| | [`ShapeboxNodeCACannotIssue`](runbooks/alerts.md#shapeboxnodecacannotissue) | `shapebox_node_ca_can_issue_node_certificate` (CP) | = 0 for 1m | critical |
| Preview certificate expiry (SEC-74) | [`ShapeboxPreviewCertificateExpiring`](runbooks/alerts.md#shapeboxpreviewcertificateexpiring) | `shapebox_preview_certificate_remaining_seconds` (CP) | < 21 days for 10m | warning |
| | `ShapeboxPreviewCertificateExpiryCritical` (same section) | same | < 7 days for 10m | critical |
| | [`ShapeboxPreviewCertificateReloadFailing`](runbooks/alerts.md#shapeboxpreviewcertificatereloadfailing) | `shapebox_preview_certificate_reload_failing` (CP) | = 1 for 15m | warning |
| Qualification failures | [`ShapeboxFleetNodeNotReady`](runbooks/alerts.md#shapeboxfleetnodenotready) | `shapebox_nodes{state="Validating"}` − stale (CP) | > 0 for 30m | warning |
| | [`ShapeboxNodeQualificationDegraded`](runbooks/alerts.md#shapeboxnodequalificationdegraded) | `shapebox_node_heartbeats_total{result="degraded"}` (node) | any for 30m | warning |
| | [`ShapeboxNodeQualificationAllowRetryFailed`](runbooks/alerts.md#shapeboxnodequalificationallowretryfailed) | `shapebox_node_qualification_allow_retries_total{result="failed"}` (node) | any in 1h | warning |
| `host_stack_changed` (#664) | [`ShapeboxFleetHostStackUnsanctioned`](runbooks/alerts.md#shapeboxfleethoststackunsanctioned) | `shapebox_nodes_host_stack` (CP) | changed/unverified > 0 for 5m | warning |
| Helper probe rejections, resume failures (CKP-12) | [`ShapeboxCheckpointResumeFailed`](runbooks/alerts.md#shapeboxcheckpointresumefailed) | `shapebox_checkpoint_resume_failures_recent` (CP) | > 0 | warning |
| | `ShapeboxNodeCheckpointResumeFailed` (same section) | `shapebox_node_helper_call_duration_seconds_count{call="checkpoint_resume",outcome="failure"}` (node) | any in 1h | warning |
| | [`ShapeboxMachinesNeedRecovery`](runbooks/alerts.md#shapeboxmachinesneedrecovery) | `shapebox_machines{state=~"recovery_required\|resume_refused"}` (CP) | > 0 for 10m | warning |
| Stuck suspend (CKP-105) | [`ShapeboxCheckpointSuspendUnsettled`](runbooks/alerts.md#shapeboxcheckpointsuspendunsettled) | `shapebox_checkpoint_suspending_oldest_age_seconds` (CP) | > 5 min | warning |
| | [`ShapeboxCheckpointSuspendRecoveryRequired`](runbooks/alerts.md#shapeboxcheckpointsuspendrecoveryrequired) | `shapebox_checkpoints{state="suspend_recovery_required"}` (CP) | > 0 for 1m | warning |
| | [`ShapeboxCheckpointSuspendAbortStuck`](runbooks/alerts.md#shapeboxcheckpointsuspendabortstuck) | `shapebox_checkpoints{state="suspend_aborting"}` (CP) | > 0 for 10m | warning |
| Damage fence queue (CKP-10) | [`ShapeboxCheckpointDamageFencePending`](runbooks/alerts.md#shapeboxcheckpointdamagefencepending) | `shapebox_checkpoints{state="damage_fencing"}` (CP) | > 0 for 10m | warning |
| Stuck retirement (CKP-103) | [`ShapeboxCheckpointRetirementStuck`](runbooks/alerts.md#shapeboxcheckpointretirementstuck) | `shapebox_checkpoint_resume_retirement_oldest_pending_age_seconds` (CP) | > 1 h for 5m | warning |
| Holds on revoked nodes (CKP-104) | [`ShapeboxRevokedNodeHoldsCharged`](runbooks/alerts.md#shapeboxrevokednodeholdscharged) | `shapebox_storage_holds_revoked_node` (CP) | > 0 for 15m | warning |
| Reservations near capacity | [`ShapeboxCapacityDiskNearlyFull`](runbooks/alerts.md#shapeboxcapacitydisknearlyfull) | `shapebox_capacity_reserved` / `_allocatable` `{resource="disk_mib"}` (CP) | > 90 % for 15m | warning |
| Disk or XFS free space low | [`ShapeboxNodeFilesystemLow`](runbooks/alerts.md#shapeboxnodefilesystemlow) | `shapebox_node_filesystem_free_bytes` / `_size_bytes` (node) | < 10 % for 10m | warning |
| | `ShapeboxNodeFilesystemCritical` (same section) | same | < 5 % for 5m | critical |
| | `ShapeboxNodeFilesystemInodesLow` (same section), [`ShapeboxNodeFilesystemUnreadable`](runbooks/alerts.md#shapeboxnodefilesystemunreadable) | `shapebox_node_filesystem_free_inodes`, `shapebox_node_filesystem_readable` (node) | < 10,000 inodes for 10m, or unreadable for 5m | warning |
| Host memory | [`ShapeboxNodeOOMKill`](runbooks/alerts.md#shapeboxnodeoomkill) | `shapebox_node_helper_cgroup_oom_kills_total`, `shapebox_node_host_oom_kills_total` (node) | any in 15m | warning |
| Helper fd leak (OPS-10) | [`ShapeboxNodeHelperFDsNearLimit`](runbooks/alerts.md#shapeboxnodehelperfdsnearlimit) | `shapebox_node_helper_open_fds` / `_max_fds` (node, from the helper poll) | > 90 % for 10m | warning |
| Worker failures | [`ShapeboxNodeWorkerErrors`](runbooks/alerts.md#shapeboxnodeworkererrors) | `shapebox_node_worker_errors_total` (node) | > 5 per 15m for 15m | warning |
| Publications | [`ShapeboxPublicationCredentialRotationDue`](runbooks/alerts.md#shapeboxpublicationcredentialrotationdue) | `shapebox_publication_credential_rotation_due` (CP) | > 0 for 1m | warning |
| | [`ShapeboxPublicationTombstonesStranded`](runbooks/alerts.md#shapeboxpublicationtombstonesstranded), [`ShapeboxPublicationCancellationsRefused`](runbooks/alerts.md#shapeboxpublicationcancellationsrefused) | stranded tombstones and refused cancellations (CP) | > 0 for 1h | warning |
| | [`ShapeboxPublicationRestoreFailedTerminally`](runbooks/alerts.md#shapeboxpublicationrestorefailedterminally) | `shapebox_publication_restore_failures_terminal_recent` (CP) | > 0 for 1m | warning |
| | [`ShapeboxPublicationRestoreReleaseStuck`](runbooks/alerts.md#shapeboxpublicationrestorereleasestuck) | `shapebox_publication_restore_terminal_unreleased_oldest_age_seconds` (CP) | > 30 min for 5m | warning |
| | [`ShapeboxNodePublicationJournalRetireRefused`, `…NearFull`](runbooks/alerts.md#shapeboxnodepublicationjournal) | `shapebox_node_publication_journal_records` (node) | `retire_refused` > 0 for 1h; `journal` > 900 for 30m | warning |
| | [`ShapeboxNodePublicationBucketVersioningNotEnabled`, `…ObjectLockAbsent`, `…ProtectionUnknown`](runbooks/alerts.md#shapeboxnodepublicationbucketprotection) | `shapebox_node_publication_bucket_protection` (node, opt-in) | `versioning` or `object_lock` = 0 for 15m; -1 for 2h | warning |
| Metrics bug | [`ShapeboxControlPlaneMetricsRefused`, `ShapeboxNodeMetricsRefused`](runbooks/alerts.md#metrics-series-refused) | `shapebox_metrics_series_refused_total` (both) | any in 1h | warning |
| Scheduled backup (OPS-03) | [`ShapeboxBackupFailed`](runbooks/alerts.md#shapeboxbackupfailed), [`…NotRunning`](runbooks/alerts.md#shapeboxbackupnotrunning), [`…Stale`](runbooks/alerts.md#shapeboxbackupstale), [`…StatusMissing`](runbooks/alerts.md#shapeboxbackupstatusmissing) | `shapebox_backup_last_run_success`, `_last_run_timestamp_seconds`, `_last_verified_snapshot_timestamp_seconds` (backup textfile) | failed 5m; no run or no verified snapshot for 26 h; missing last-run timestamp for 1h per `shapebox-backup` target or globally without that job | warning |
| | [`ShapeboxBackupClockSkew`](runbooks/alerts.md#shapeboxbackupclockskew) | Run, verified snapshot or configured copy timestamp | In the future for 15m | warning |
| | [`ShapeboxBackupRetentionIncomplete`](runbooks/alerts.md#shapeboxbackupretentionincomplete), [`ShapeboxBackupOffsiteStale`](runbooks/alerts.md#shapeboxbackupoffsitestale) | `shapebox_backup_retention_incomplete`, `_stored_bytes` / `_max_stored_bytes`, `_offsite_*` (backup textfile) | 15m; off-site 26 h | warning |

Not covered, and why, is listed in the [runbook](runbooks/alerts.md#not-covered):
off-site destination health and DR drills (OPS-03), a `/readyz` probe (needs a
blackbox exporter), host disk outside the node volumes, and tracing.

**Drift check.** `TestControlPlaneAlertRules` (`cmd/control-plane`),
`TestNodeAgentAlertRules` (`cmd/node-agent`) and `TestBackupAlertRules`
(`cmd/control-plane-recovery`, against the scheduled backup's textfile) load the rule files with
`internal/metrics/rulecheck` and fail when an expression names a metric or a
matcher label the component does not register (`metrics.Registry.Families`),
when a `by`/`on` clause or a `$labels.…` annotation names a label no
selected metric has, when any `job` matcher is not `job="<component job>"`,
when a selector on a family every component exports does not pin the
component's job, when `up` selects another job, or when an alert lacks a
severity, component, summary, description or a `runbook_url` whose section
exists and names the alert. The selectors are also matched against the
component's real exposition (the control plane after one snapshot with every
bounded label value and one 5xx answer; the node agent right after start and
one observation): a counter or histogram selector that matches no exported
series fails, because a series created at its first event is first scraped
at 1 and `increase()` never sees that event; a gauge selector that matches
none of its family's exposed label values fails as label-value drift. `rulecheck` reads a strict YAML subset and
refuses anything else; `promtool check rules` (Prometheus v2.55.1) also
accepts both files, and `promtool test rules packaging/prometheus/tests/*.test.yml`
passes: unit tests that each alert fires on its incident and stays quiet on
the healthy or startup state (certificate NaN before the first snapshot,
renewal sawtooth, a short restart, one transient loop failure, a counter
reset, a revocation resolving by itself, a counter first scraped at 1).

## Dashboards

[OPS-04](security/findings-register.md#ops-04). Grafana dashboard JSON
(schema version 39) is checked in under
[`packaging/grafana/`](../packaging/grafana/):

| File | Scrape job | Rows |
| --- | --- | --- |
| [`control-plane.json`](../packaging/grafana/control-plane.json) | `shapebox-control-plane` | availability, API, operations, fleet (with node CA validity and authority keys), machines and storage, process |
| [`node-agent.json`](../packaging/grafana/node-agent.json) | `shapebox-node-agent` | agent, privileged helper (call latency and failures, VM readiness, VMM exits, artifacts, relays, cgroup and OOM), helper launch stages, process and relay traffic (OPS-10), filesystems, process |
| [`backup.json`](../packaging/grafana/backup.json) | any (backup textfile through node_exporter) | last run, retention, off-site copy |

Every dashboard has a `datasource` variable (type Prometheus) and an
`instance` variable. Every panel, target and variable references the data
source as `${datasource}`. No data source UID, URL, link or `__inputs`
export placeholder is hard-coded. The dashboard `uid`s are fixed,
environment-independent names (`shapebox-…`) so file provisioning keeps
them stable. Load them with Grafana file provisioning, or import them and
pick the Prometheus data source. If your scrape job names differ, change
them in both the dashboards and the rule files.

**Drift check.** `TestControlPlaneDashboard`, `TestNodeAgentDashboard` and
`TestBackupDashboard` load each file with `rulecheck.CheckDashboard` against
the component's `metrics.Registry.Families` (backups: the textfile's
families) and its real exposition (the same exercised state as the alert
drift check). They fail when a panel or variable query:

- names a metric, label or label value the component does not export;
- groups by (`by`) or puts in a legend (`{{label}}`) a label no selected
  metric has;
- does not pin `job="<component job>"` (CP and node), or pins any job
  (backups);
- uses a template variable other than a defined query variable inside a
  label value, or an interval built-in (`$__rate_interval`, `$__interval`,
  `$__range`) inside a range;
- calls an unknown PromQL function.

They also fail on any data source other than `${datasource}`, an absolute
URL, link or export placeholder, a duplicate panel ID or refId, or an
unsupported panel type, and when a family the component registers has no
panel. A [local Grafana drill](reports/s34-grafana-rendering-2026-12-14.md) rendered all 104 data panels with synthetic scrapes.

## Validation

Unit tests cover:

- exact exposition output, escaping and line grammar;
- per-family and global cardinality refusal;
- atomic replacement;
- concurrent updates during scrapes (`-race`);
- whether hijack (WebSocket) and flush (SSE) still work through the
  instrumentation wrapper;
- config validation and route classification;
- worst-case series budgets: every bounded label combination for the CP and
  node registries is filled, and none is refused;
- the text-exposition parser round trip and its malformed-input bounds;
- helper-call timing, outcome classification and correlation propagation;
- readiness replay rejection, VMM-exit and artifact deduplication, cgroup and
  filesystem readers (including NaN before the first read and path
  non-disclosure);
- correlation middleware: request IDs, acceptance of only opaque inbound
  operation headers, no path/query/body/cookie disclosure, and flush/hijack
  pass-through;
- trace context: `traceparent` validation (oversize, short, other versions,
  uppercase, all-zero IDs, CRLF, duplicates), continuation only from
  node-CA-verified CP callers and the helper socket, the assignment span's
  trace ID being the operation ID, `helper_call` → helper parentage, log
  fields, no response echo, and REV_S3 interoperation in both directions;
- the dashboard checker (each refusal above, and every family charted);
- helper-side metrics (OPS-10): a fake launch through every stage (bucket
  placement, failure in a stage, timeout, cancellation), a source check that
  every boot stage goes through the timer in order, the helper reply (exact
  GET only, strict decoding, the largest reply within the 64 KiB bound), and
  node deltas (baseline, delta, helper restart, decrease, a failed or REV_S3
  poll giving NaN). Relay traffic is checked on a real HTTP transport (bytes,
  open and closed connections, kind-only labels), and every new series fits
  the node series cap;
- soak runs against fakes: a clean run passes and drains; injected fd, hold
  and reservation leaks and failing actions fail the run; the report can be
  regenerated from the recorded files.

PostgreSQL integration tests (`-tags integration`, disposable database) cover:

- the control-plane collectors over a real loopback metrics server, with
  concurrent refresh and scrape under `-race`, including the new state, hold,
  session and step-latency families;
- reserved capacity matching admission accounting, and hold disk MiB summing
  to reserved disk;
- step samples from `operation_transitions`: cursor initialisation without
  replay, the settle window, bounded resumable batches and step arithmetic;
- that bundles exclude tenant data;
- the alerting aggregates: stale heartbeats, certificate headroom, host-stack
  states (including an unparseable stored value), the one-hour resume
  failure window, pending (and refused) retirements, holds on revoked nodes and
  a session that defaults transactions to read-only, and that
  `CheckpointStates` lists every state the CHECK constraint allows
  (`internal/machines/observability_alerting_integration_test.go`).

They passed on 2026-11-17 against a disposable local PostgreSQL 16.15
container, using `go test -tags integration -race` on Go 1.27.3/darwin-arm64.
This is source validation, not lab or KVM evidence.

## Remaining work

These parts of M7-04 are still open:

- The multi-day load/soak run on lab hosts, with its measured p99,
  memory-growth and GC results (plan §17). The [harness and
  runbook](runbooks/soak.md) have [short local checks](reports/s35-soak-evidence-2026-12-14.md).
  The uninterrupted installed run remains open.
- A tracing backend. [Trace context](#trace-context) is in logs only: no
  span is recorded or exported, and node requests outside an assignment
  carry none. Choosing an exporter and a backend (and an OpenTelemetry
  dependency, which would be optional and off by default) is a human
  decision.
- Helper-side instrumentation ([OPS-10](security/findings-register.md#ops-10)):
  - installed verification of classified VMM exit observations (INS-40);
  - a check on a real node that the helper poll, launch stage, relay and
    cgroup/filesystem values are right (all checks so far use fakes);
  - guest-side terminal and desktop readiness stages, which need a guest
    agent change and a desktop image rebuild;
  - per-session relay byte counters (only per relay kind is counted);
  - alert thresholds for launch stage failures and latency, which need
    measurements from a real node.
- The [beta receiver](runbooks/alerts.md#beta-notifications) routes critical
  alerts to the owner by email and push. The example uses reserved addresses.
  Installed delivery, rule evaluation and threshold tuning are pending.
- Verify the [dashboards](#dashboards) on an installed deployment with
  representative metrics and review query costs at the intended scale.
- Authenticated or TLS scraping for multi-host deployments, and a diagnostics
  option to include tenant payloads on explicit request.
- A retention policy for `operations` and `operation_transitions` (decision
  D-06). Migration `0080` indexes their background reads, but both tables
  still grow without bound, and the operation counts still read the whole
  `operations_action_status` index.


### Runtime event cleanup counter

| Metric | Type | Meaning |
|---|---|---|
| `shapebox_outbox_pruned_total` | counter | Superseded runtime events with a confirmed deletion commit in this control-plane process |

A lost commit acknowledgement can leave the counter below the actual
number removed. Check `loop="outbox_prune"` duration and failure metrics.
No work runs when the retention setting is absent or zero or during
historical recovery. A flat counter can also mean no rows are eligible.

### Artifact failures

When artifact preparation ends early, the helper writes one local event
after cleanup returns. If the final error includes `context.Canceled`,
the event is `runtime_artifacts_canceled`. Other failures, including a
deadline alone, emit `runtime_artifacts_failed`. Both report `path`
(`start` or `resume`) and `step` for the work in progress at interruption.

- `entry_budget_ms` is the remaining launch context budget on entering
  the stage. An expired deadline gives zero and no deadline gives -1.
- `elapsed_ms` measures stage entry through the start of session cleanup.
  A blocking system call can take this beyond the remaining budget.
- `unwind_ms` measures cleanup entry through the final deferred timing
  call, including error handling. It does not confirm cleanup succeeded
  or measure later reconciliation. Verify ownership and reservation
  release separately.

Use `active_item` and `active_ms` with `step` to identify the interval
in progress when work stopped. Compare it with the longest individual
interval, reported as `longest_step`, `longest_item` and `longest_ms`.
The helper compares durations before rounding and keeps the first exact
tie. A slow earlier copy can leave little time for a later sync. The
interrupted step alone cannot distinguish those cases.

Copy items are `firecracker`, `jailer`, `kernel` and `initrd`. Disk work
identifies `root` or `data`. Setup also covers `workspace`, and the final
directory sync loop counts as one `directories` interval. These labels
stay in the helper event. They add no public metric dimensions.

Each step accumulates time across all its calls during this launch.
The event reports whole milliseconds, so rounding down the individual
values can leave their sum below `elapsed_ms`.

| Step | Field | Work measured |
| --- | --- | --- |
| `copy` | `copy_ms` | Executable and boot file copies, including checksum and file sync |
| `clone` | `clone_ms` | Disk clone calls for both disks |
| `root_verify` | `root_verify_ms` | Verification of the cloned root disk |
| `data_verify` | `data_verify_ms` | Verification of the cloned data disk |
| `sync` | `sync_ms` | Cloned disk and directory syncs |
| `setup` | `setup_ms` | Remaining work, including directory creation, file setup and create intent |

A zero can mean skipped work or less than a millisecond. The last step
does not identify the cause of a deadline. Earlier source validation is
outside the stage. The event carries no identifiers or error text.
With concurrent launches, avoid assigning it to an individual machine.

## Concurrent scrapes

The node and control plane each allow four concurrent `GET /metrics`
responses per registry. This leaves room for two monitoring replicas,
one soak sampler and one operator request. All callers share the slots.
A slot covers both rendering and writing the response. A slow reader
can occupy one until the write returns or times out.

Additional requests receive HTTP 503 with `Retry-After: 1` immediately.
`HEAD /metrics` checks the route without rendering, so a successful HEAD
does not establish that a scrape succeeded. Prometheus counts a refused
scrape as a failed scrape. If the [down alerts](#alerting-minimum) fire,
check for overlapping scrapers and slow readers before restarting the
service. Reduce overlap and confirm that a GET returns HTTP 200 and a
complete body. Scrape refusals do not affect the series refusal counter.

The [local pressure test](reports/s34-scrape-pressure-2026-12-16.md)
checked saturation and recovery. The limit covers HTTP response buffers.
The listener still needs network protection and connection limits at the
deployment boundary.

## Partial control-plane diagnostics

By default, `shapebox diagnostics` can succeed with a partial bundle.
For automation, [require database reads](operator/diagnostics.md#redacted-diagnostics-bundles)
with `--require-reads` to receive a nonzero exit status alongside partial JSON.
The `database.status` field reports the connection outcome and
`database.schema` reports the migration ledger check. Even with
`reachable` and `current`, individual queries can fail.

Check `database.security_floor_read`, `database.aggregates_read` and
`database.recent_operations_read` before using the corresponding sections.

| Value | Meaning |
| --- | --- |
| `ok` | The read succeeded. An empty operations list means the query returned no rows. |
| `failed` | The read failed. Treat that section as unavailable. Other reads may have succeeded. |
| `not_run` | The command ran offline, could not connect or could not verify a current migration ledger. |
| `disabled` | The operator selected `--operations 0`. This applies only to recent operations. |

If a read fails, check the database role, schema and connectivity before
retrying. The bundle preserves the existing empty list for unavailable
recent operations and null values for an unavailable security floor or
aggregates. Older bundles without the read statuses cannot distinguish a
failed operations query from a successful empty result.
