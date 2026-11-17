# Observability: bounded metrics and redacted diagnostics

This is one slice of tracker task M7-04. It adds Prometheus-compatible metrics
to the control plane and node agent, plus redacted diagnostics bundles. It does
not add traces, dashboards, capacity reports or a load/soak run (see
[Remaining work](#remaining-work)).

Everything here is **off by default**. Without the new configuration fields,
neither binary opens an additional listener or changes behavior.

## Metrics implementation

`internal/metrics` is a small standard-library implementation of the
Prometheus text exposition format 0.0.4. It adds no third-party dependency.

- Counters, gauges, fixed-bucket histograms and scrape-time gauge functions.
- Every registry has a hard series cap (control plane 1024, node agent 256),
  and every labelled family has its own cap sized to its closed enumeration.
  If a new label combination would exceed a cap, or a label value is invalid
  (over 128 bytes, not UTF-8, or contains a control character), it is refused.
  The caller gets a nil handle whose methods do nothing, and
  `agents_cloud_metrics_series_refused_total` is incremented. A non-zero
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
The listener also runs in `--historical-recovery` mode, because its snapshot is
read-only.

| Metric | Type | Labels |
| --- | --- | --- |
| `agents_cloud_http_requests_total` | counter | `route_class` (health, static, auth, node, admin, project, events, websocket, other), `status_class` (1xx–5xx, other) |
| `agents_cloud_http_request_duration_seconds` | histogram | `route_class`; the streaming classes `events` and `websocket` are counted but excluded, because their duration is a session lifetime |
| `agents_cloud_operations` | gauge | `type` (closed list `machines.OperationTypes`; `admin.*` → `admin`, unknown → `other`), `status` (pending, running, succeeded, failed, canceled, other) |
| `agents_cloud_nodes` | gauge | `state` from `node_inventory` (Ready, Validating, Revoked, other) |
| `agents_cloud_nodes_maintenance` | gauge | — |
| `agents_cloud_capacity_allocatable` | gauge | `resource` (vcpu, memory_mib, disk_mib); summed over non-revoked nodes that are not in maintenance |
| `agents_cloud_capacity_reserved` | gauge | `resource`; uses the same accounting as admission (`usageWhere`), summed over all nodes |
| `agents_cloud_capacity_reserved_machines` | gauge | — |
| `agents_cloud_outbox_pending_events` | gauge | — |
| `agents_cloud_outbox_oldest_pending_age_seconds` | gauge | — |
| `agents_cloud_background_loop_duration_seconds` | histogram | `loop` (exec_private_purge, file_private_purge, idle_reconcile, metrics_snapshot) |
| `agents_cloud_background_loop_failures_total` | counter | `loop`; shutdown cancellation is not counted |
| `agents_cloud_observability_snapshot_timestamp_seconds` | gauge | Unix time of the last successful snapshot (0 until the first one) |
| `agents_cloud_build_info` | gauge | `component`, `version`, `revision`, `go_version` |

How to read some of these:

- **Operation counts** cover the whole `operations` table. The query is one
  `GROUP BY` without an index, so its cost grows with table size. That is
  acceptable at 30s intervals for current volumes; revisit it when
  operation-history retention is defined.
- **Outbox backlog:** no outbox dispatcher runs in the shipped binaries yet,
  so this backlog grows over time. That is the backlog metric working, not a
  fault in it.
- **Reserved vs. allocatable:** reserved capacity on maintenance or revoked
  nodes still counts as reserved, so reserved can exceed allocatable.

## Node agent

Optional field in the protected node configuration:

```json
"metrics_listen": "127.0.0.1:9465"
```

It applies only to `node-agent run`. Loopback is mandatory; there is no
override. If the listener stops later, node work continues.

| Metric | Type | Labels |
| --- | --- | --- |
| `agents_cloud_node_heartbeats_total` | counter | `result` (success, degraded = accepted while qualification is unavailable, failure) |
| `agents_cloud_node_heartbeat_duration_seconds` | histogram | — |
| `agents_cloud_node_worker_errors_total` | counter | `worker` (publication, publication_restore, snapshot, checkpoint, resume_disposal, exec, file, file_stream_relay, preview_relay, desktop_relay, terminal_relay, lifecycle_reconcile, runtime_reconcile) |
| `agents_cloud_node_command_inbox_records` | gauge | `record` (command, receipt); counted from file names only, never opened |
| `agents_cloud_node_certificate_expiry_seconds` | gauge | seconds until the node certificate expires (NaN until first read) |
| `agents_cloud_node_certificate_not_after_timestamp_seconds` | gauge | — |
| `agents_cloud_build_info` | gauge | `component="node-agent"`, … |

The inbox count and certificate expiry are refreshed once per run-loop
iteration, at most every 30s. If a refresh fails, the previous values are kept.

## Diagnostics bundles

```sh
vmctl diagnostics --config /etc/agents-cloud/control-plane.json [--operations 50] [--offline]
node-agent diagnostics --config /etc/agents-cloud/node.json
```

Both commands print one JSON document (`format: agents-cloud-diagnostics/v1`)
to stdout. Both are read-only. `vmctl` never runs migrations. It checks the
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

Database problems are reported only as fixed categories
(`credential_unreadable`, `configuration_invalid`, `unavailable`, plus
`schema: current|incomplete|drift|unknown`). Raw driver errors and DSNs are
never printed.

Tests seed sentinel values into every secret-bearing configuration field, the
DSN, operation payloads, project and admin identifiers, and inbox record
contents. They then assert that no sentinel appears in any bundle or metrics
output. See `internal/diagnostics`, `cmd/vmctl/diagnostics*_test.go`,
`cmd/node-agent/diagnostics_test.go`, `cmd/control-plane/metrics*_test.go` and
`internal/machines/observability_integration_test.go`.

## Validation

Unit tests cover:

- exact exposition output, escaping and line grammar;
- per-family and global cardinality refusal;
- atomic replacement;
- concurrent updates during scrapes (`-race`);
- whether hijack (WebSocket) and flush (SSE) still work through the
  instrumentation wrapper;
- config validation and route classification.

PostgreSQL integration tests (`-tags integration`, disposable database) cover:

- the control-plane collectors over a real loopback metrics server, with
  concurrent refresh and scrape under `-race`;
- reserved capacity matching admission accounting;
- that bundles exclude tenant data.

## Remaining work

These parts of M7-04 are not delivered by this slice:

- Distributed tracing, and log correlation by operation/machine/node/generation.
- Per-step operation latency, VM readiness, snapshot bytes and failures,
  checkpoint counts, filesystem free capacity, VMM exits, OOM events, session
  traffic and tunnel-health metrics (plan §14). Several of these need
  helper-side instrumentation.
- Dashboards, alert rules and capacity/latency reports.
- The multi-day load/soak run and its measured p99, memory-growth and GC
  results (plan §17).
- Authenticated or TLS scraping for multi-host deployments, and a diagnostics
  option to include tenant payloads on explicit request.
