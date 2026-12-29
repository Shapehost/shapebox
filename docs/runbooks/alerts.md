# Alerts: the alerting minimum (OPS-04)

This runbook covers the alert rules in
[`packaging/prometheus/`](../../packaging/prometheus/): what each alert
means, what to check and what to do. The metrics behind them are described
in [observability](../observability.md). The alerting minimum is derived from
the incident classes the runbooks and the findings register name
([OPS-04](../security/findings-register.md#ops-04)).

The [beta decision](../decisions-brief.md#operations-and-on-call) assigns
one owner to critical pages by email and push. The [example receiver](#beta-notifications)
is disabled until configured by the operator. The rules have
been checked against the source (`TestControlPlaneAlertRules`,
`TestNodeAgentAlertRules`, `TestBackupAlertRules`) and by `promtool test rules
packaging/prometheus/tests/*.test.yml` on synthetic series. A [loopback drill](../reports/s34-prometheus-delivery-2026-12-14.md)
also evaluated the rules in Prometheus and delivered synthetic critical
notifications to local sinks. No installed system has been qualified. The Grafana dashboards in
[`packaging/grafana/`](../../packaging/grafana/) chart the same families and
are checked against the source too (`TestControlPlaneDashboard`,
`TestNodeAgentDashboard`, `TestBackupDashboard`). A [local browser drill](../reports/s34-grafana-rendering-2026-12-14.md)
verified rendering with synthetic data. Installed measurements remain open.

## Setup

1. Enable the control-plane listener (`"metrics": {"listen": "127.0.0.1:9464"}`)
   and scrape it with `job="shapebox-control-plane"`. A scraper on another
   host needs `"allow_non_loopback": true` on a protected scrape network; the
   listener is plain HTTP without authentication.
2. Enable the node listener (`"metrics_listen": "127.0.0.1:9465"`) on every
   node. It is loopback-only with no override, so scrape it **on the node
   host** with `job="shapebox-node-agent"`, for example with a Prometheus
   in agent mode that remote-writes to the central server. Add the helper
   storage roots with `metrics_filesystems` so the disk alerts see them
   ([node agent](../observability.md#node-agent)).
3. Load both rule files. The job names are part of the rules: `up`
   selectors and the selectors on families every component exports
   (`shapebox_process_*`, `shapebox_go_*`, `shapebox_build_info`,
   `shapebox_metrics_series*`) name them. If you use other job names,
   change them in both files.
4. For the [scheduled control-plane backup](control-plane-backup-schedule.md)
   (OPS-03), set `metrics_textfile` in its schedule configuration, expose that
   directory with a node_exporter textfile collector on the control-plane
   host and load `backup-alerts.yml`. For per-host checks, use the
   [dedicated backup scrape job](#shapeboxbackupstatusmissing).
5. Optionally load the [dashboards](../observability.md#dashboards) from
   `packaging/grafana/` (file provisioning or import) and pick the
   Prometheus data source in each dashboard's `datasource` variable. They pin
   the same job names as the rules.
6. Optionally set `outbox_alert_table_bytes` in the control-plane
   configuration to turn on
   [ShapeboxOutboxTableLarge](#shapeboxoutboxtablelarge). It has no
   default, and the rule stays silent while it is unset.

```yaml
# prometheus.yml (central server)
rule_files:
  - /etc/prometheus/shapebox/control-plane-alerts.yml
  - /etc/prometheus/shapebox/node-agent-alerts.yml
  - /etc/prometheus/shapebox/backup-alerts.yml
scrape_configs:
  - job_name: shapebox-control-plane
    static_configs:
      - targets: ["127.0.0.1:9464"]
# On each node, a Prometheus in agent mode scrapes job_name
# shapebox-node-agent at 127.0.0.1:9465 and remote-writes it here.
```

`runbook_url` annotations are repository paths
(`docs/runbooks/alerts.md#…`). Prefix them with your repository or docs URL
in your Alertmanager templates.

Severity `critical` means a tenant-visible outage or one that is imminent
(minutes). `warning` means work is refused or charged wrongly and needs an
operator within the working day.

Some conditions have no product remedy today and keep their alert firing
until an operator acts outside the product (`ShapeboxCheckpointRetirementStuck`,
`ShapeboxRevokedNodeHoldsCharged`, and the fleet node alerts for a node
abandoned without a revoke). Once the evidence is recorded and the case is
escalated, silence that alert in Alertmanager with an expiry and a link to
the escalation, rather than editing the rule.

## Beta notifications

Use the [Alertmanager example](../../packaging/alertmanager/beta.example.yml)
on a dedicated instance. Its default receiver has no integrations.
Warnings stay visible in the alert list for working-day review. Only
`severity="critical"` reaches the owner. The 30-second group wait,
five-minute group interval and four-hour repeat are example settings.
Keep unrelated routes intact on shared deployments.

1. Copy the file outside the repository. Replace the reserved addresses
   with the owner's email, a permitted sender, a TLS-capable SMTP relay
   and an HTTPS push adapter that accepts Alertmanager webhook JSON.
   Mount any required credentials privately. Keep notification payloads
   within approved destinations.
2. Run `amtool check-config` on the private file and verify both severity
   routes with `amtool config routes test`. Point the central Prometheus
   `alerting.alertmanagers` at that instance and validate its configuration
   with `promtool check config` before reload.
3. With the owner present in an agreed test window, exercise a synthetic
   warning and a critical alert. Confirm the warning remains visible
   without paging, then confirm firing and resolved notifications on both
   channels. Record times, labels and acknowledgement without destination
   addresses or message bodies. Check delivery errors before declaring
   the route ready.

For an offline check from the repository root, put `amtool` on PATH and
run `bash scripts/ci/check-alert-routes.sh`. With amtool 0.35.1 the example
routed all 13 critical rules to the owner and all 47 warnings to
`no-page` on 14 December 2026. Missing and unknown severities also stayed
silent. Installed rule evaluation and owner receipt remain unverified.

The [Python CI checks](../reports/s34-monitoring-ci-2026-12-14.md) cover
the route arguments, local destinations, synthetic forwarding results and
both loopback receivers. For actual offline forwarding with verified local
executables, follow the [Prometheus delivery exercise](../reports/s34-prometheus-delivery-2026-12-14.md).


## Not covered

- **Off-site destination health and DR drills.** The [backup alerts](#backups)
  cover the scheduled local backup and the exit status of an optional
  off-site hook. Nothing checks the off-site destination itself (its
  retention, versioning or readability: D-05/D-06), and an
  [installed DR drill](control-plane-dr-drill.md) is a manual procedure with
  no metric ([OPS-03](../security/findings-register.md#ops-03)).
- **`/readyz`.** No rule probes it; Prometheus cannot without a blackbox
  exporter. From inside the control plane, `ShapeboxDatabaseSnapshotStale`
  covers an unreachable database and `ShapeboxDatabaseReadOnly` the
  read-only condition `/readyz` also refuses.
- **Migration drift while running.** The control plane applies migrations at
  start and refuses to start on a schema it cannot reconcile, so drift shows
  as `ShapeboxControlPlaneDown`. `shapebox diagnostics --offline` does not
  check the schema; run `shapebox diagnostics` (it reports `schema:
  current|incomplete|drift|unknown`).
- **Host disk outside the node volumes.** The control-plane host and any
  path not in `metrics_filesystems` need a host exporter.
- **The execution signing key and the server TLS certificate.** The
  execution key is a bare Ed25519 key with no validity period, so there is
  nothing to expire; `shapebox_authority_key_info{authority="execution_signing"}`
  only shows which `key_id` is loaded. Nothing measures the control plane's
  own TLS certificate (`tls_cert_file`) or the server CA nodes pin; check
  those with `openssl x509 -enddate`. The node CA is covered by
  [ShapeboxNodeCAExpiring](#shapeboxnodecaexpiring) and the preview
  certificate by
  [ShapeboxPreviewCertificateExpiring](#shapeboxpreviewcertificateexpiring).
- **Launch stage failures and slow stages, relay traffic.** The helper's
  launch stage and relay byte metrics ([OPS-10](../security/findings-register.md#ops-10))
  have dashboards but no alert rule. Their thresholds depend on the image,
  the host and the expected load, and nobody has measured them on a real
  node yet, so choosing them is left to an operator. The query set below
  has starting queries.
- **Tracing backend.** Trace context is in logs only
  ([trace context](../observability.md#trace-context)): to follow one
  operation, search the control-plane, node-agent and helper journals for its
  `operation_id`, which is also the `trace_id` of the node and helper
  records, then follow `span_id` → `parent_span_id`. No span is exported, and
  choosing an exporter or backend is a human decision.

## Query set

Useful ad hoc queries for an incident (the [dashboards](../observability.md#dashboards)
chart these families too):

| Question | Query |
| --- | --- |
| Node states | `shapebox_nodes` |
| Silent nodes | `shapebox_nodes_heartbeat_stale` |
| Shortest certificate lifetime | `shapebox_nodes_certificate_min_remaining_seconds` |
| Host-stack guard | `shapebox_nodes_host_stack` |
| API 5xx ratio | `sum(rate(shapebox_http_requests_total{status_class="5xx"}[5m])) / sum(rate(shapebox_http_requests_total[5m]))` |
| API p99 by route class | `histogram_quantile(0.99, sum by (le, route_class) (rate(shapebox_http_request_duration_seconds_bucket[5m])))` |
| Operation p95 by class | `histogram_quantile(0.95, sum by (le, op_class) (rate(shapebox_operation_step_duration_seconds_bucket{step="total"}[30m])))` |
| Failed operations | `shapebox_operations{status="failed"}` |
| Machines needing recovery | `shapebox_machines{state=~"recovery_required\|resume_refused"}` |
| Checkpoints by state | `shapebox_checkpoints` |
| Holds by kind | `shapebox_storage_holds_disk_mib` |
| Disk reserved / allocatable | `shapebox_capacity_reserved{resource="disk_mib"} / shapebox_capacity_allocatable{resource="disk_mib"}` |
| Node volume free ratio | `shapebox_node_filesystem_free_bytes / shapebox_node_filesystem_size_bytes` |
| Helper call p95 | `histogram_quantile(0.95, sum by (le, call) (rate(shapebox_node_helper_call_duration_seconds_bucket[30m])))` |
| Node worker errors | `increase(shapebox_node_worker_errors_total[1h])` |
| Helper fd headroom | `shapebox_node_helper_open_fds / shapebox_node_helper_max_fds` |
| Launch stage p95 | `histogram_quantile(0.95, sum by (le, path, stage) (rate(shapebox_node_helper_launch_stage_seconds_bucket[30m])))` |
| Launch failures by stage | `increase(shapebox_node_helper_launch_stage_failures_total[1h]) > 0` |
| Relay traffic | `sum by (relay, direction) (rate(shapebox_node_relay_bytes_total[5m]))` |

## Before acting on any alert

Follow the [incident basics](../operator/diagnostics.md#incident-basics):
record the UTC time, take `shapebox diagnostics` and `node-agent diagnostics`
bundles, and copy the journal ranges before you change anything. A missed
heartbeat or a missing process is **not** evidence that a runtime stopped.

## Control plane and database

### ShapeboxControlPlaneDown

The control plane is not being scraped: the process is down, refused to
start, or its metrics listener is unreachable.

1. `systemctl status shapebox-control-plane.service` and
   `journalctl -u shapebox-control-plane.service` around the start time.
   `database initialization failed` means the database was unreachable or
   `migrations.Apply` refused (checksum or identity drift, or a database
   with a migration version this binary does not know); other refusals name
   the configuration or listener. `database migration timed out` means the
   pending migrations ran past their 30-second ceiling and rolled back; for
   migration `0080`, build its indexes beforehand
   ([upgrade](../operator/upgrade.md#control-plane)).
2. Run `shapebox diagnostics --config …` (without `--offline`) for the `schema`
   state (`current`, `incomplete`, `drift`, `unknown`) and the database
   category (`credential_unreadable`, `configuration_invalid`, `unavailable`).
3. For drift after an upgrade, follow [upgrade](../operator/upgrade.md#control-plane)
   and its [rollback limits](../operator/upgrade.md#rollback-limits). For a lost
   database, follow [backup and restore](../operator/backup-restore.md); choose
   `fenced` unless you have trusted evidence for `takeover`.

### ShapeboxDatabaseSnapshotStale

The control plane has not completed its 30 s read-only snapshot for over
three minutes. PostgreSQL is unreachable or too slow. (A read-only database
still answers the read-only snapshot: that is
[ShapeboxDatabaseReadOnly](#shapeboxdatabasereadonly).) Every
database-derived gauge is frozen at its last value, so the other control-plane
alerts may be stale too.

1. Check `/readyz`: `503 database_unavailable` confirms the database side
   ([health](../operator/diagnostics.md#health)).
2. Check PostgreSQL itself (service, disk, `pg_is_in_recovery()`, connection
   limits). The database-outage drill describes the expected behavior
   ([resilience drills](resilience-drills.md#m7-database-outage--postgresql-outage)):
   retries with the same keys converge once it is back.
3. Do not restore a backup while the database may still come back; a restore
   is a separate, fenced decision ([disaster recovery](disaster-recovery.md)).

### ShapeboxDatabaseReadOnly

The control plane's PostgreSQL session would refuse every mutation: the
server is in recovery (a standby, or a primary that has not finished crash
recovery), or the role or database defaults transactions to read-only
(`default_transaction_read_only=on`). Reads, `/healthz` and the metrics
snapshot keep working; every API mutation and node receipt fails, and
`/readyz` answers `503`
([OPS-07](../security/findings-register.md#ops-07)).

1. Confirm with `/readyz` and, in `psql` as the control-plane role,
   `SELECT pg_is_in_recovery(), current_setting('default_transaction_read_only');`.
2. If the role or database was set read-only (`ALTER ROLE … SET` or
   `ALTER DATABASE … SET default_transaction_read_only`), find who changed it
   and reset it; new sessions pick up the change.
3. If the server is a standby or stuck in recovery, follow the
   database-outage drill
   ([resilience drills](resilience-drills.md#m7-database-outage--postgresql-outage));
   do not promote or restore without the fenced decision in
   [disaster recovery](disaster-recovery.md).

### ShapeboxBackgroundLoopFailing

A control-plane background loop (`exec_private_purge`,
`exec_job_private_purge`, `file_private_purge`, `idle_reconcile`,
`upgrade_expiry`, `session_record_retention`, `metrics_snapshot`) keeps failing. Errors are
never logged verbatim; the journal shows the fixed line for the loop (for
example `Metrics snapshot deferred`).

1. If `loop="metrics_snapshot"`, treat it as
   [ShapeboxDatabaseSnapshotStale](#shapeboxdatabasesnapshotstale).
2. Otherwise check the database the same way. A purge loop that keeps
   failing leaves expired private exec or file payloads in place longer.
3. If `loop="session_record_retention"` (journal line `Session record
   retention deferred`), deleted machines' open file transfers keep counting
   against their project and node, and ended records are not pruned. See
   [session record retention](../session-record-retention.md#troubleshooting).

### ShapeboxAPIErrorRateHigh

`ShapeboxAPIErrorRateHigh` (over 5 % for 10 minutes) and
`ShapeboxAPIErrorRateCritical` (over 25 % for 5 minutes) use these steps.
Every 5xx answer logs one `api_request` event with the request ID, route
class, status and correlation fields
([log correlation](../observability.md#log-correlation)).

1. Find the route class: `sum by (route_class) (rate(shapebox_http_requests_total{status_class="5xx"}[5m]))`.
2. Read the `api_request` events with status ≥ 500 in the control-plane
   journal; join them to node and helper lines by operation ID.
3. If the database is the cause, `ShapeboxDatabaseSnapshotStale` usually
   fires too. Otherwise keep a diagnostics bundle and the journal range for
   the report.

### ShapeboxOutboxTableLarge

**Opt-in.** This alert fires only after you set `outbox_alert_table_bytes`
(bytes, 1 MiB to 64 TiB) in the control-plane configuration and restart the
control plane. Without it the threshold gauge
`shapebox_outbox_alert_table_bytes` is NaN and the rule never fires. The
product sets no default: the right size depends on the database host and
the number of running machines
([OPS-12](../security/findings-register.md#ops-12), design Q5).

`outbox_events` (with its indexes and TOAST) has been larger than that
threshold for an hour. The table grows on every operation and on every
runtime report of a running machine. The optional
[runtime event cleanup](../design/outbox-retention.md#43-opt-in-prune-of-runtime-events-o3)
keeps the newest revision per operation. History, commands and damage
notices continue to accumulate.

1. Look at the **Database retention** row of the control-plane dashboard:
   `shapebox_database_table_bytes` for both `outbox_events` and
   `machine_runtime_observations`, which grows at least as fast, and the
   free space of the PostgreSQL volume.
2. Plan space for both tables, or raise the threshold to a size you have
   planned for. **Do not delete rows by hand.** The `operation.requested` and
   `operation.transitioned` rows are the operation event history and the
   stored node commands, so deleting them breaks event replay (409
   `event_history_unavailable`) and refuses node delivery and checkpoint
   recovery. Runtime observation rows are read by replay and recovery too.
3. Check `shapebox_outbox_pruned_total` and loop failures for
   `outbox_prune` if enabled. Verify the approved window and active leases.
   Ordinary vacuum can reuse freed space without shrinking the file.
   The owner has yet to select a deployment window (D-06).

### Metrics series refused

`ShapeboxControlPlaneMetricsRefused` and `ShapeboxNodeMetricsRefused`
fire when a registry refused a label combination
(`shapebox_metrics_series_refused_total`). Some metric values are then
missing, so other alerts can stay silent. This is a bug: report it with the
component's build info (`shapebox_build_info`) and a scrape of its
`/metrics`.

## Preview gateway

### ShapeboxPreviewCertificateExpiring

`ShapeboxPreviewCertificateExpiring` (warning, under 21 days) and
`ShapeboxPreviewCertificateExpiryCritical` (critical, under 7 days) watch
`shapebox_preview_certificate_remaining_seconds`: the time left on the
wildcard certificate the preview gateway serves
([SEC-74](../security/findings-register.md#sec-74)). In shared preview mode the control plane also
logs `Warning: preview TLS certificate expires in N days` at startup under
21 days. The gauges are NaN when the preview gateway is disabled.

For a customer publication, compare the current time with
`shapebox_customer_preview_end_timestamp_seconds`. Check
`shapebox_customer_preview_listener_failed` for unexpected termination.
The cutoff and failure flag remain available after the listener stops.
Compare the same instance across all three signals.

| Observed state | What to check |
| --- | --- |
| Failure flag 1 | The listener stopped unexpectedly. Check the control-plane log and socket ownership. |
| Failure flag 0 and cutoff reached | The reviewed window ended. Leave the publication closed. |
| Failure flag 0, future cutoff and NaN served certificate expiry | Look for `customer preview retired after repeated approval check failures` in the control-plane log. |

Certificate expiry comparisons do not fire on NaN. A zero failure flag
alone gives no assurance of domain control or operator availability.
After early retirement, check database connectivity, the operator socket
and the exact assignment, generation, withdrawal history and proof window.
Keep a withdrawn assignment closed. Re-enrollment needs a fresh proof and
generation. If the cause was an outage, restore the dependency, confirm
fresh approval and review the remaining window before restarting. Verify
the served certificate and dashboard policy after restart. Restoring the
socket alone cannot reopen a retired publication.

Customer mode has no file reload. Review the [assignment and certificate
window](../design/customer-preview-domains.md#single-assignment-startup-on-22-december-2026)
before a planned restart. Never extend a window solely to clear an alert.
The reload procedure below applies to shared previews.

Why it matters: the gateway has one certificate for every route host. When it
expires, browsers refuse every preview at once. An ACME certificate lasts
about 90 days and is usually renewed 30 days before expiry, so 21 days left
means a renewal did not happen or was not loaded.

1. Check what is served and what is on disk:
   `shapebox_preview_certificate_not_after_timestamp_seconds` against
   `openssl x509 -noout -enddate -in PREVIEW_TLS_CERT_FILE` (the preview
   `tls_cert_file`). If the file is newer than what is served, the reload
   refused it: see
   [ShapeboxPreviewCertificateReloadFailing](#shapeboxpreviewcertificatereloadfailing).
2. If the file is the old certificate too, renewal did not run. Check the
   issuing system (for ACME, the DNS-01 credential and the CA's answer) and
   renew. Write the new certificate and key at the configured paths. The
   gateway re-reads both files every minute; no restart is needed. Within a
   minute `shapebox_preview_certificate_last_reload_success_timestamp_seconds`
   moves, the log shows `preview TLS certificate … reloaded`, and the
   remaining time steps up.
3. At the critical alert, renew by any means available. A restart loads the
   files the same way and is not faster.

### ShapeboxPreviewCertificateReloadFailing

`shapebox_preview_certificate_reload_failing` has been 1 for 15 minutes:
the preview certificate or key on disk changed, but the pair fails a check
that startup applies, or its validity period check (reload only), so the
gateway **still serves the previous certificate**. The refusal is logged once per distinct file content as
`Warning: preview TLS reload refused, still serving <id>: <check>`;
`shapebox_preview_certificate_last_reload_failure_timestamp_seconds` is
when. A pair written in two steps (certificate, then key) is refused until
both files match, which is why the alert waits 15 minutes.

The checks, and the log text for each:

| Log text | Cause | Fix |
| --- | --- | --- |
| `cannot read protected preview TLS key` | The key is missing, a symlink, not a regular file, readable by group or others, or not owned by the service user | Write it as a regular file, mode `0600`, owned by the service user |
| `cannot read preview TLS certificate`, `invalid preview TLS certificate` | Missing, not a regular file (a FIFO, device or directory; a symlink to a regular file is fine), or larger than 64 KiB | Write the PEM chain at the configured path |
| `preview TLS initialization failed` | The key does not match the certificate, or the PEM does not parse | Write the key and certificate of the same pair |
| `preview certificate does not cover route hosts` | The certificate lacks the exact `*.<preview base>` name | Reissue with the wildcard |
| `preview certificate also covers the dashboard site` | A name equals or covers the dashboard host or its registrable domain | Reissue for the preview base only |
| `preview TLS key must be separate from the dashboard's` | The preview certificate uses the dashboard certificate's key | Generate a separate preview key |
| `new preview TLS certificate <id> expired at <time>` | Reload only: the new leaf's not-after is at or before the control plane's clock, for example an old backup or an expired copy written over a good certificate | Write a current certificate, or restore the served one; check the issuing system's clock and output |
| `new preview TLS certificate <id> is not valid before <time>` | Reload only: the new leaf's not-before is after the control plane's clock (issued ahead, or clock skew between the issuer and this host) | Nothing if the time is near: the same files are served at that time without rewriting them, and the gauge drops to 0. The alert fires if that time is more than 15 minutes away: write a certificate at or after its not-before rather than staging it early. Otherwise check both clocks (NTP) |

Once the files pass, the next minute's reload serves them and the gauge drops
to 0. Restoring the previous files clears it too. A restart with files that
fail the startup checks refuses to start, so fix the files before you restart.
The validity period check is reload only: a restart serves an expired or
not-yet-valid pair and only logs the startup warning, so a restart would
replace a good served certificate with it. A reload does not require the new
certificate to expire later than the served one; that rule is an operator
option, not implemented.

## Nodes

### ShapeboxFleetNodeHeartbeatStale

A non-revoked node has not heartbeated for two minutes (or never has since
enrollment). It is no longer
`Ready` and gets no new work. Its runtimes, reservations and checkpoints are
unchanged; absence is not evidence that anything stopped.

1. Find the node: `shapebox user nodes` lists each node's `last_heartbeat` and
   `certificate_expires_at` ([inventory](../operator/nodes.md#inventory)).
2. On the host: `systemctl status shapebox-node.service` and its journal.
   A `node_revoked` exit (77) means the node was revoked
   ([after revocation](../operator/nodes.md#what-the-node-agent-does-after-revocation)).
   An `untrusted issued certificate` exit means the certificate expired while
   the agent was down: see
   [ShapeboxFleetNodeCertificateExpiring](#shapeboxfleetnodecertificateexpiring).
   A unit in `failed` after repeated exits is a crash loop: see
   [ShapeboxNodeAgentRestarting](#shapeboxnodeagentrestarting).
3. If the host is reachable and the agent is healthy, check the network path
   to the control plane (the partition drill:
   [resilience drills](resilience-drills.md#m7-network-partition--nodecp-partition)).
4. Do not revoke a node to make the alert go away: revocation does not stop
   runtimes or release holds
   ([ShapeboxRevokedNodeHoldsCharged](#shapeboxrevokednodeholdscharged)).

### ShapeboxFleetNodeCertificateExpiring

The smallest node certificate lifetime among non-revoked nodes is under ten
minutes, or negative. Node certificates last one hour and `node-agent run`
renews them from 15 minutes before expiry
([certificate rotation](../operator/nodes.md#certificate-rotation-renewal)),
so a running, connected agent should never reach this. The usual cause is an
agent that is down (`ShapeboxFleetNodeHeartbeatStale` fires too).

1. If the agent is running and the certificate still has minutes left, run
   `node-agent rotate --config FILE` as the node UID and read its error.
2. If the certificate has expired, normal mTLS refuses the node and
   enrollment is not a fallback: follow
   [expired-certificate recovery](../operator/nodes.md#expired-certificate-recovery).
3. A node you have abandoned keeps this alert firing until it is recovered or
   revoked; decide which, after its typed workload teardown.

### ShapeboxNodeCertificateExpiring

The node-side view of the same condition, from
`shapebox_node_certificate_expiry_seconds` on a running agent. Renewal is
failing although the agent runs. Follow
[ShapeboxFleetNodeCertificateExpiring](#shapeboxfleetnodecertificateexpiring),
step 1 first, and look for `rotation` errors in the node journal.

### ShapeboxAuthorityRotationDue

A takeover restored the source node CA, execution signing key or both.
The warning fires after two minutes with `shapebox_authority_rotation_due`
at 1. The control plane also writes a startup warning with metrics disabled.
Enrollment and grant issuance keep their existing policies.

1. Keep the original installation fenced. Confirm the takeover receipt
   belongs to the running installation using the
   [disaster recovery runbook](disaster-recovery.md). Never paste keys,
   bundles or wrapping material into an incident.
2. Review the installed authorities with their custodian. When node
   enrollment is configured, an administrator can also check
   `shapebox user node-ca-rotation status` for `rotation_due`. Plan rotation
   of every retained authority and a new backup with matching custody evidence.
3. Preserve the receipt. Startup requires the active keys to match it.
   Do not replace files, edit the receipt or remove the restore configuration
   to clear the warning. A CA phase change alone cannot establish that all
   retained authorities have rotated. Track the warning until a supported
   transition verifies the replacement keys.

A missing metric can indicate an older build or a failed scrape. Verify
the running build and scrape before treating a resolved alert as evidence.

### ShapeboxNodeCAExpiring

`ShapeboxNodeCAExpiring` (warning, under 60 days) and
`ShapeboxNodeCAExpiryCritical` (critical, under 14 days) watch
`shapebox_node_ca_remaining_seconds`: the time left on the node CA the
control plane loaded at startup ([OPS-05](../security/findings-register.md#ops-05),
slice K0 of the [authority-key rotation design](../design/authority-key-rotation.md)).
The control plane also logs `Warning: node CA … expires in N days` at startup
when under 60 days remain.

Why it matters: `shapebox node-ca-init` makes the node CA valid for **three
years** by default (`--validity-years` 1 to 3; a CA made before the OPS-05 K3
lifetime change of 2026-12-05 lasts **one year** and keeps that date), and
nothing renews it. One hour before it expires the issuer refuses every
node certificate (see
[ShapeboxNodeCACannotIssue](#shapeboxnodecacannotissue)). From then on
enrollment, certificate rotation and expired-certificate recovery fail, and
every node is refused as its one-hour certificate runs out. A takeover
restore keeps the source's CA, and with it the source's expiry date. A fenced
restore gives the target a new CA (OPS-05 K1), three years by default.

1. Confirm the date on the control-plane host:
   `openssl x509 -noout -enddate -in NODE_CA_CERT_FILE` (the
   `node_ca_cert_file` of the control-plane configuration). The
   `sha256_prefix` of `shapebox_authority_key_info{authority="node_ca"}`
   is the start of the SHA-256 of that file, the value each node pins as
   `node_ca_sha256` in its `identity.json`.
2. **A rolling CA rotation exists only for nodes that run a K3 agent, and it is
   not drilled.** It is `shapebox node trust-stage` on each node, then
   `shapebox user node-ca-rotation stage`, `cutover` and `retire`
   ([node CA rotation](../operator/nodes.md#node-ca-rotation),
   `docs/operator/known-gaps.md:55`); pre-K3 nodes block the cut-over. Re-signing
   the CA with the same key and a later date does not help on its own. Each node pins
   the SHA-256 of the CA file bytes in `identity.json`, and a file changed without
   a `trust-stage` rebind stops its agent with `node state trust mismatch`
   (`internal/nodeclient/client.go:468-471`). A node that keeps the old file
   refuses the re-signed CA the control plane returns, at enrollment
   (`node issuer pin mismatch`, `internal/nodeclient/client.go:792-795`) and
   at rotation (`issuer pin mismatch`, `internal/nodeclient/rotation.go:110-113`),
   because it compares the exact certificate bytes, not the key
   ([trust inputs](../operator/nodes.md#control-plane-trust-inputs)).
   `TestNodeStateBindsBothCAFileHashes` and `TestNodeCAPinIsExactAndReadOnce`
   pin both refusals.
3. For pre-K3 nodes, the only way to move to a new CA is to create a new
   issuer and **re-enroll every node with a new node ID**. The written,
   **not yet drilled** procedure is
   [node CA replacement](node-ca-replacement.md). It has to start **while
   the old CA still issues**, because the typed workload teardown needs nodes
   that can still reach the control plane. In outline:
   1. Per node: drain, evacuate disks by publication or accept their loss,
      do the typed workload teardown, cordon, then revoke
      ([§3](node-ca-replacement.md#3-per-node-before-the-switch)).
   2. The switch: the new CA from `shapebox node-ca-init` becomes
      `node_ca_cert_file` and `node_ca_key_file`, the old `ca.pem` moves to
      `node_ca_verify_cert_files` (OPS-05 K2a), and the control plane
      restarts ([§4](node-ca-replacement.md#4-the-switch)). A node still on
      the old CA keeps authenticating for between about five and about
      fifty minutes after the switch. It is refused after its next rotation,
      which is due 15 minutes before its certificate expires
      (`internal/nodeclient/rotation.go:285`). That rotation returns the
      new CA, which the node refuses (`issuer pin mismatch`), and the old
      certificate is already in its five-minute overlap
      (`internal/enrollment/rotation.go:197`). On a **restored
      installation**, the receipt's CA must stay loaded as active or
      verify-only (`internal/cprecovery/receipt_ca_set.go`,
      [§7](node-ca-replacement.md#7-restored-installations)).
   3. Per host: a full teardown, a fresh ticket and a fresh install whose
      service plan carries the **new** `ca.pem`
      ([§5](node-ca-replacement.md#5-per-host-after-the-switch)).

   This replacement is not rolling: every node is out of service at the switch, and
   capacity comes back only as hosts are re-enrolled. RAM checkpoints and node-local state do not survive it. Plan it
   while the warning is the only alert, and escalate the OPS-05 rotation
   work.
4. Do not wait for the critical alert: at 14 days the re-enrollment of the
   whole fleet has to be scheduled now.

### ShapeboxNodeCACannotIssue

`shapebox_node_ca_can_issue_node_certificate` is 0: the loaded node CA is
not valid for a full one-hour node certificate from now. The issuer applies
the same rule (`nodepki.Issuer.CanCover`) and refuses with `CA validity
cannot cover node certificate`. This is a **fleet outage in progress**: no
node can enroll, rotate or recover, and each one is refused when its current
certificate expires, all within the hour. The control plane logs `Warning:
node CA … cannot cover a node certificate` at startup in this state.

1. Check the control-plane host clock first. The gauge is also 0 while the CA
   is **not yet** valid (a clock behind the CA's creation time, or a CA made
   on a host whose clock ran ahead). Correcting the clock clears that case.
2. If the CA has reached its last hour or expired, nothing in the product
   extends it. Expired-certificate recovery needs a valid CA too
   ([expired-certificate recovery](../operator/nodes.md#expired-certificate-recovery)).
   The way back is the re-enrollment of every node under a new CA
   ([node CA replacement](node-ca-replacement.md); drilled in a container, not on
   installed hosts). Once
   a node's certificate has expired it cannot receive the typed teardown.
   Revoking it still works (a control-plane action), but its machines,
   checkpoints and holds then stay on the control plane with no typed way to
   release them
   ([ShapeboxRevokedNodeHoldsCharged](#shapeboxrevokednodeholdscharged)).
   It is not a drilled procedure; OPS-05 tracks the rotation that would avoid
   it.

The three node CA gauges are NaN only when no node CA is configured. A
configured CA that cannot be read or loaded stops the control plane at
startup (`cmd/control-plane/main.go:136-156`), so
[ShapeboxControlPlaneDown](#shapeboxcontrolplanedown) fires instead. A
configuration that drops `node_ca_cert_file` leaves NaN and no CA alert;
nodes then fail mutual TLS and
[ShapeboxFleetNodeHeartbeatStale](#shapeboxfleetnodeheartbeatstale)
fires.

### ShapeboxFleetNodeRevoked

A node became `Revoked` in the last 15 minutes. Revocation is an
administrator action or part of a fenced control-plane restore (which
revokes every node).

1. Confirm it was intended (who ran `node-revoke`, or whether a restore ran).
   This alert resolves by itself after 15 minutes; the control-plane node
   alerts (heartbeat, certificate, host stack) no longer count the node.
2. Remove the node's scrape target (or stop its local scraper): the revoked
   agent exits 77 and stays stopped, so
   [ShapeboxNodeAgentDown](#shapeboxnodeagentdown) fires for that host
   until its target is gone.
3. If its workloads were not torn down first, its checkpoint holds stay
   charged: see [ShapeboxRevokedNodeHoldsCharged](#shapeboxrevokednodeholdscharged).
4. There is no un-revoke. To reuse the host, follow
   [re-using a revoked host](../operator/nodes.md#re-using-a-revoked-host).

### ShapeboxFleetNodeNotReady

Nodes heartbeat but have been `Validating` for 30 minutes: their
qualification is missing, expired, failed or awaiting explicit recovery, or
their qualified artifacts have no approved policy.

1. `shapebox user nodes` shows `state`, `linux_smoke_current` and
   `artifact_policy_approved` per node.
2. In the node journal, find the qualification reason line and follow
   [qualification awaiting explicit recovery](../operator/nodes.md#qualification-awaiting-explicit-recovery);
   `node-agent qualification-recover` advances retained progress.
3. If the artifact policy is missing, approve it for the pool.
4. A host-stack change also blocks work: see
   [ShapeboxFleetHostStackUnsanctioned](#shapeboxfleethoststackunsanctioned).

### ShapeboxNodeAgentDown

The local scraper cannot reach `node-agent run`'s loopback listener. The
agent is stopped, crash-looping, revoked or not configured with
`metrics_listen`. Check the unit and journal as in
[ShapeboxFleetNodeHeartbeatStale](#shapeboxfleetnodeheartbeatstale),
step 2. If the agent runs and heartbeats but the listener stopped, the node
logs `Metrics listener stopped; node work continues`; restart the agent at a
quiet moment.

A revoked agent stays stopped, so this alert fires for its host until you
remove the host's scrape target (part of revoking a node on purpose, see
[ShapeboxFleetNodeRevoked](#shapeboxfleetnoderevoked)). The `absent()`
half only fires when no node target reports at all: a host whose local
scraper is down with it sends nothing, and only the control plane's
[ShapeboxFleetNodeHeartbeatStale](#shapeboxfleetnodeheartbeatstale)
sees it.

### ShapeboxNodeAgentRestarting

The agent started three or more times in 30 minutes: a crash loop. systemd
stops restarting it once the start limit is hit, and the node then also fires
`ShapeboxNodeAgentDown`.

1. Read the last exit line of each start in the node journal. Each start
   logs one reason; most qualification states keep the agent up since the
   release after REV_S3
   ([other qualification states](../operator/nodes.md#other-qualification-states-that-keep-the-agent-up)).
2. An expired certificate (`untrusted issued certificate`) needs
   [expired-certificate recovery](../operator/nodes.md#expired-certificate-recovery);
   restarting does not help.
3. Do not delete node state, journals or `revoked.json` to get past an exit
   ([incident basics](../operator/diagnostics.md#incident-basics)).

### ShapeboxNodeHeartbeatFailing

More than half of this node's heartbeats fail. The control plane will mark
the node not `Ready`. Check the network path and the control plane
(`ShapeboxControlPlaneDown`, `ShapeboxAPIErrorRateHigh`), then the node
journal for the refusal (for example `node_revoked` or a TLS error).

### ShapeboxNodeQualificationDegraded

Heartbeats are accepted (`result="degraded"`) but the node has no current
qualification: it stays `Validating` and launches no new qualification work.
Follow [ShapeboxFleetNodeNotReady](#shapeboxfleetnodenotready), step 2.

### ShapeboxNodeQualificationAllowRetryFailed

A qualification smoke failed even after one allow-probe retry; the receipt
was retained as a clean failure. The guest network probe needs internet
egress. Read the helper's `qualification_probe_retry` event, then follow
[a retried allow probe](../operator/nodes.md#a-retried-allow-probe) and
[qualification awaiting explicit recovery](../operator/nodes.md#qualification-awaiting-explicit-recovery).

### ShapeboxFleetHostStackUnsanctioned

Nodes report a host stack (kernel, microcode, Firecracker or jailer pins)
that differs from the sanctioned baseline, or one that could not be verified.
While it lasts, RAM-checkpoint resumes and new suspensions on those nodes are
refused with `host_stack_changed` or `host_stack_unverified`. Nothing deletes
or alters a checkpoint.

1. `shapebox user node-maintenance-plan --node ID` shows the changed fields, the
   held machines and the choices (restore, drain, cold restart, re-qualify).
2. Follow [recovering after an unsanctioned upgrade](host-stack-upgrades.md#recovering-after-an-unsanctioned-upgrade).
   For planned upgrades, use [doing a host package upgrade safely](host-stack-upgrades.md#doing-a-host-package-upgrade-safely).

## Checkpoints and holds

### ShapeboxCheckpointResumeFailed

`ShapeboxCheckpointResumeFailed` (control plane: typed causes recorded in
the last hour, CKP-12) and `ShapeboxNodeCheckpointResumeFailed` (node: a
failed `checkpoint_resume` helper call, for example `helper probe rejected`)
use these steps. A failed resume keeps the checkpoint and its holds; nothing
retries it automatically.

1. Read the typed cause (stage, class, errno, bounded message) in the control
   plane's `checkpoint_resume_failures` record, the node journal's
   `checkpoint_resume_failure_cause` event and the helper journal's
   `checkpoint_resume_failure` event
   ([node journal and control-plane record](checkpoint-resume-diagnostics.md#node-journal-and-control-plane-record)).
2. Preserve the evidence, including the guest console tail
   ([guest console tail](checkpoint-resume-diagnostics.md#guest-console-tail)),
   before any recovery ([after a failure](checkpoint-resume-diagnostics.md#after-a-failure)).
3. If the cause is a host-stack refusal, see
   [ShapeboxFleetHostStackUnsanctioned](#shapeboxfleethoststackunsanctioned).

### ShapeboxMachinesNeedRecovery

Machines are `recovery_required` or `resume_refused`. They wait for an
explicit, typed operator recovery. `resume_refused` follows a prelaunch
refusal probe or a resume the helper refused.

1. Read the machine's operation history and the resume failure cause
   ([ShapeboxCheckpointResumeFailed](#shapeboxcheckpointresumefailed)).
2. Use the maintenance plan for the node
   ([maintenance plan](../operator/upgrade.md#maintenance-plan)); it lists the
   recovery choices the product offers for each held machine.

### ShapeboxCheckpointRetirementStuck

An admitted checkpoint resume retirement has been unsettled (neither
completed nor refused) for over an hour
([CKP-103](../security/findings-register.md#ckp-103)). The attempt's copy
budget and the checkpoint reservation stay charged, and a second retirement,
collect, reboot retirement and reboot collection all refuse until it
settles. A typed refusal (#674,
[design](../checkpoint-resume-retirement-refusal.md)) settles it: the
checkpoint returns to `resuming`, the retirement no longer counts here, and a
corrected retirement can be admitted.

1. Read the node and helper journals for the retirement operation and
   check for execution authority. Without an execution row, a valid
   `historical_policy_mismatch`, `expected_ownership_mismatch`,
   `active_session` or `historical_provenance_not_found` receipt can
   settle through normal node delivery. If it stays pending, check
   [version support](../checkpoint-resume-retirement-refusal.md#compatibility)
   and delivery of the exact refusal. Preserve the journal for replay.
2. For [provenance no-match](../checkpoint-resume-retirement-refusal.md#provenance-no-match-under-policy-version-2),
   verify the digest against independent qualification evidence. After
   settlement, admit a corrected retirement only if its capture and
   acceptance still exist. A missing capture pair can give the same
   result as a wrong digest. Stop if evidence is missing. The limit is
   16 refusals per attempt. No refusal releases the copy or reservation.
3. An execution row prevents refusal settlement. A permanently unresolved
   preparation failure, including unaudited policy, invalid capture evidence,
   compatibility change or network residue, can still require installation
   teardown. Preserve the evidence and escalate for separate review.
   Do not edit the database or remove helper records. Silence the alert
   with an expiry once escalated.

### ShapeboxCheckpointSuspendUnsettled

A checkpoint has stayed `suspending` for over five minutes
([CKP-105](../security/findings-register.md#ckp-105)). A suspend grant lasts
at most 30 seconds, so the suspend has failed: every failure after the
helper's durable suspend intent keeps the intent, the guest may be **paused**,
and every retry refuses with the cause class `intent_retained`. The product
has no recovery for this yet
([post-Pause recovery design](../design/checkpoint-post-pause-recovery.md),
slices S2–S5). Nothing retries it and every hold stays charged.

1. Read the typed failure: `suspend_failure` (stage and class) in
   `shapebox user checkpoint --checkpoint <id>`; the full cause (errno and
   bounded message) in the control plane's `machine_checkpoints.suspend_failure`
   record; the node journal's `checkpoint_suspend_failure_cause` event; and
   the helper journal's `checkpoint_suspend_failure` event, whose `stage` is
   one of `pre_pause`, `pause`, `paused_check`, `outputs_absent`,
   `snapshot_create`, `copy`, `final_paused`, `network`, `publish`, `exit` or
   `receipt`. The node's runtime lookup now names the state
   (`runtime suspend unsettled: checkpoint … stage … class …`) instead of
   `helper probe rejected`.
2. Do not restart the helper to "unstick" it: the VMM dies with the helper
   (the guest's RAM is lost) and the case becomes owner-lost.
3. Since slice S2 a node that advertises `checkpoint_suspend_recovery` asks
   for a read-only probe once the failure is recorded. Its class shows as
   `suspend_observation` in `shapebox user checkpoint`; the node journal logs
   `checkpoint_suspend_recovery_probe` with the outcome and class, and the
   helper journal the same event. `running_unpublished` and
   `paused_unpublished` stay `suspending`; every other class moves the
   checkpoint to `suspend_recovery_required` (see below).
4. `running_unpublished` or `paused_unpublished` (slice S4): a project writer
   can abort the suspend back to running with
   `shapebox user checkpoint-suspend-abort --project <p> --machine <m>` (or
   **Cancel failed suspend and resume** in the web UI) **only where the
   operator enabled `checkpoint_suspend_abort`** in the control-plane config.
   It is off by default until the S0(a) real-Firecracker check has run in a
   lab window ([operator guide](../operator/checkpoint-suspend-abort.md)).
   The abort is refused while the observation is older than five minutes
   (`suspend_abort_observation_expired`); the node probes again. The guest
   resumes in the same process, the suspend operation fails with the reason
   `suspend_aborted`, and the tenant suspends again if they still want a
   checkpoint. A typed helper refusal moves the checkpoint to
   `suspend_recovery_required` (see below).
5. Otherwise record the evidence and escalate. With the abort off, the only
   exits are the ones the [design](../design/checkpoint-post-pause-recovery.md)
   lists for W3″ (installation teardown); silence the alert with an expiry
   once escalated.

### ShapeboxCheckpointSuspendRecoveryRequired

A checkpoint is `suspend_recovery_required`
([CKP-105](../security/findings-register.md#ckp-105), slice S2): the helper's
read-only probe of a suspend that failed after its durable intent found a
residue class that can never be aborted back to running. The machine is
observed `recovery_required`; every hold, reservation and the suspend
operation stay as they were, and the node stops delivering the checkpoint.

1. Read the class: `suspend_observation.class` in
   `shapebox user checkpoint --checkpoint <id>`. The full observation (residue by
   name, device and inode; store trace; runtime identity) is the control
   plane's `machine_checkpoints.suspend_observation` record.
2. By class (owner decisions of 2026-12-05, design §8):
   - `owner_lost` (R4): the guest's RAM is gone; the RAM copies the suspend
     left at rest (jail snapshot outputs, capture staging) are the only
     remaining copies of it. A platform operator who is a writer of the
     project disposes of them (slice S5b; a project writer gets
     `403 platform_operator_required`):
     1. `POST /v1/projects/{project}/machines/{machine}/checkpoint-suspend-residue-dispose`
        with `{"key": "<idempotency key>"}` (step-up applies). `GET` on the
        same path reads the disposal and, once the node delivered it, the
        helper's receipt. The node must advertise
        `checkpoint_suspend_residue_disposal` (a node agent of this release
        with its helper); otherwise the admission is `409`.
     2. The node delivers it within a few seconds (`checkpoint_suspend_residue_disposal`
        log lines; `outcome=disposed`). The checkpoint becomes
        `suspend_disposed`, the suspend operation `failed` with reason
        `suspend_residue_disposed`; every hold stays and the machine stays
        `recovery_required`. The alert clears.
     3. The machine leaves service by delete only (owner decision Q6): no
        start, restart, resume or `persistent-recovery` returns it. On the
        host, retire the dead owner first with
        `shapebox node runtime-recover --helper-config … --operation <start op> --command-sha <start command sha> --recovery-id <new id>`
        (the helper admits it beside the settled failure; start and restart
        stay refused), then the project writer deletes the machine as usual.
        The delete's completion releases the machine and the checkpoint
        reservation. The tenant recreates the machine.
   - `publication_traced` (R2): a partial publication exists. It goes to the
     CKP-10 operator disposal
     ([damaged recovery](../design/checkpoint-damaged-recovery.md)).
   - `source_exited` (R3): the capture was published and the source exited,
     but the receipt was lost. A later slice lets the helper roll forward and
     rebuild the receipt from the store's ownership proof.
   - `unclassifiable`: the helper found a record or object it cannot account
     for. Inspect the owner's `persistent-checkpoints/` journal and the jail
     before anything else.
   - an abortable class with `suspend_abort.outcome` `refused` (slice S4):
     the helper refused the admitted abort with `owner_lost` (the owner was
     lost after the probe, R4 as above), `publication_traced` (R2 as above)
     or `observation_stale` (the residue or runtime changed after the probe;
     treat it as `unclassifiable`). The abort operation is `failed` with the
     class; every hold stays. A refused abort has no product exit: the
     recorded observation stays the abortable one it was admitted on, so the
     probe is not issued again and the R4 residue disposal (slice S5b, which
     admits only an `owner_lost` observation) does not take it. It stays held
     until a later slice or an installation teardown.
3. Do not restart the helper or delete files by hand. Record the evidence and
   escalate; silence the alert with an expiry once escalated.

### ShapeboxCheckpointSuspendAbortStuck

A project writer's abort of a failed suspend
([CKP-105](../security/findings-register.md#ckp-105), slice S4,
[failed suspend abort](../operator/checkpoint-suspend-abort.md)) has been
`suspend_aborting` for over ten minutes. Admission moved the checkpoint out
of `suspending`, so [ShapeboxCheckpointSuspendUnsettled](#shapeboxcheckpointsuspendunsettled)
no longer covers it. A healthy abort settles within seconds of the node's
next checkpoint poll. Every hold stays charged and the guest may still be
paused.

1. Is `checkpoint_suspend_abort` still on in the control-plane
   configuration? With it off nothing hands the abort out and no grant is
   signed (`suspend_abort_disabled`); turn it back on (lab only) or leave the
   checkpoint held and escalate.
2. Does the machine's node still heartbeat and advertise the
   `checkpoint_suspend_abort` capability (`shapebox user nodes`)? An older or
   stopped node agent never picks it up.
3. Is the node revoked, or does it report another node generation than the
   suspend's (a host reboot or helper restart)? Then no abort grant is ever
   signed again: the abort's authority ended with the guest's owner. There is
   no product exit yet (the R4 disposal, slice S5b, admits only a
   `suspend_recovery_required` checkpoint); record the evidence and escalate.
4. Read the node agent's `checkpoint_suspend_abort` log lines (outcome
   `not_authorized`, `binding_mismatch`, `uncertain`, `refused`). `uncertain`
   is a lost helper response that the next delivery resolves by lookup.
5. Do not edit the checkpoint row, restart the helper or delete files by
   hand. Silence the alert with an expiry once escalated.

### ShapeboxRevokedNodeHoldsCharged

Checkpoint reservations or retry resume copies (attempts that charged an
additional copy) remain on revoked nodes
([CKP-104](../security/findings-register.md#ckp-104)). A node revoked after
its typed workload teardown has none, so revoking on purpose in the
documented order does not fire this alert. Every checkpoint
release needs a receipt from the node, and a revoked node can send none, so
these holds stay charged to their projects.

Since the revoke gate, `node-revoke` refuses a node that still holds
checkpoint storage (`checkpoint_holds_remain`), so this fires only after a
revoke that accepted the leak (`--accept-checkpoint-hold-leak`), a
`--reason compromised` revoke, a fenced restore, or a revoke by a control plane
older than the gate ([checkpoint holds block the revoke](../operator/nodes.md#checkpoint-holds-block-the-revoke)).

1. The documented order avoids this for a live node: do the typed workload
   teardown **before** revoking
   ([revocation](../operator/nodes.md#revocation),
   [uninstall](../operator/uninstall.md#order-typed-workload-teardown-first)).
2. For a revoked node, find who accepted the leak and what it counted:
   `SELECT node_id,basis,actor_id,recorded_at,checkpoint_holds,cold_source_holds,resume_copy_holds FROM node_revoke_checkpoint_holds`,
   or the `node.revoke` audit event's `checkpoint_hold_leak` detail. No row
   means the revoke did not go through the gate (fenced restore, older
   control plane); record that.
3. There is no control-plane-only release: for beta the owner accepted these
   holds as charged (CKP-104 option B, 2026-12-05). Record the counts
   (`shapebox_storage_holds_revoked_node_disk_mib`); they settle only with an
   installation teardown of the control plane. Silence the alert with an
   expiry once recorded. The gauge counts checkpoint reservations and retry
   copies; the gate and the record also count cold recovery source disks.

### ShapeboxCapacityDiskNearlyFull

Over 90 % of the allocatable disk of non-revoked, non-maintenance nodes is
reserved. Admission will soon refuse new machines, snapshots and
checkpoints. Reserved capacity on maintenance or revoked nodes still counts,
so reserved can exceed allocatable.

1. Break it down by hold kind: `shapebox_storage_holds_disk_mib`. A kind
   that only grows is a leak to investigate
   ([observability](../observability.md#control-plane)).
2. Check for holds that cannot drain:
   [ShapeboxRevokedNodeHoldsCharged](#shapeboxrevokednodeholdscharged),
   [ShapeboxCheckpointRetirementStuck](#shapeboxcheckpointretirementstuck).
3. Add capacity or ask projects to delete checkpoints, snapshots and
   machines they no longer need.

### ShapeboxNodeFilesystemUnreadable

For five minutes the node agent has been unable to read the capacity of a
configured volume. The agent drops the free-space and inode samples on a
failed read, so the low-space alerts cannot warn about that volume.

1. Match the alert's `instance` and `volume` to the state directory or the
   corresponding `metrics_filesystems` entry in the local node configuration.
2. Check that the expected filesystem is mounted and the agent can reach
   the monitored directory. Verify the mount identity before creating any
   directories. A missing mount can expose a different filesystem underneath.
3. Confirm `shapebox_node_filesystem_readable` returns to 1 and that the
   free-space and inode readings return for the same volume. A successful
   read alone does not establish that the intended filesystem is mounted.

### ShapeboxNodeFilesystemLow

`ShapeboxNodeFilesystemLow` (under 10 % free), `ShapeboxNodeFilesystemCritical`
(under 5 %) and `ShapeboxNodeFilesystemInodesLow` (under 10,000 inodes)
cover the node volumes in `shapebox_node_filesystem_*` (`state` and the
helper roots configured in `metrics_filesystems`, such as the XFS checkpoint
and runtime roots). Reflink clones, checkpoints and snapshots write there; a
full volume makes them fail.

1. Identify the volume from the `volume` label.
2. Cordon or drain the node so no new work lands on it
   ([cordon](../operator/nodes.md#cordon)).
3. Free space only through typed product operations (delete checkpoints,
   snapshots, machines). Never delete files under the helper or agent state
   directories by hand: they are inputs to typed recovery
   ([incident basics](../operator/diagnostics.md#incident-basics)).

### ShapeboxNodeOOMKill

The kernel OOM-killed a process in the helper cgroup (helper, jailer or VMM)
or elsewhere on the host. A killed VMM ends its machine's runtime without a
helper stop receipt.

1. Compare `shapebox_node_helper_cgroup_memory_bytes` with the host's
   memory and the node capacity spec; the spec may promise more memory than
   the host has.
2. Find the killed process in the kernel log (`journalctl -k`). Reconcile the
   affected machines through the normal lifecycle; do not assume a runtime
   stopped until the node reports it.

### ShapeboxNodeHelperFDsNearLimit

The privileged helper has had more than 90 % of its open-file limit in use for
10 minutes ([OPS-10](../security/findings-register.md#ops-10)). The node agent
reads `shapebox_node_helper_open_fds` and `shapebox_node_helper_max_fds`
from the helper every 30 s. The limit is the helper's soft `RLIMIT_NOFILE`
after the Go runtime has raised it to the hard limit. At the limit, launches,
relay streams and guest calls start failing because the helper cannot open
files or sockets.

1. Compare the trend on the node dashboard (*Helper open fds*) with
   *Relay connections* and *Launches by outcome*. Fds that track relay
   connections or running machines are load. Fds that keep rising while both
   are flat are a leak.
2. Check `shapebox_node_helper_goroutines` and
   `shapebox_node_helper_cgroup_pids` for the same trend.
3. A leak needs a helper restart in a maintenance window
   (`systemctl restart shapebox-helper.service`): drain the node first,
   because a restart interrupts in-flight helper calls. Keep the
   `ls -l /proc/$(systemctl show -p MainPID --value shapebox-helper.service)/fd | wc -l`
   count and a diagnostics bundle for the bug report. Do not raise the limit
   to hide a leak.

The alert stays quiet when the values are unknown (NaN), for example when the
helper predates the metrics route (REV_S3) or the last poll failed. A blind
alert is visible as `shapebox_node_helper_process_metrics_up == 0` (the
*Helper goroutines* panel charts it); on a REV_S3 helper that is expected until
the helper is upgraded, otherwise check the helper socket and the helper's
journal.

### ShapeboxNodeWorkerErrors

A node worker (`publication`, `checkpoint`, `exec`, a relay, a reconciler)
has more than five incomplete iterations per 15 minutes for 15 minutes. Read
the node journal for that worker; errors are typed lines without payloads.
For `worker="publication"`, check [object store capacity](#object-store-capacity-during-publication)
and the [publication journal](#shapeboxnodepublicationjournal).

## Publications

### ShapeboxPublicationCredentialRotationDue

A control-plane instance has reported outstanding credential rotations for
one minute. This warning goes to `no-page` in the beta example. Check it
during every node revocation and fenced restore. The operator has **24 hours
from node revocation** to rotate or disable the affected bucket credentials
at the provider ([S2](../decisions-brief.md#storage-and-retention)).

1. As an administrator, [list all due holder records](../operator/publications.md#reading-all-holder-records)
   with `--rotation-due`. Check the revocation time in the node's audit or
   restore record. The gauge counts rows, so it cannot identify individual
   credentials or tell how long a row has been due.
2. Identify any other users of each credential. Coordinate replacement on
   authorized nodes and verify the provider has disabled the old credential.
   Revoking a node alone leaves its provider access intact.
3. [Record each completed rotation](../operator/publications.md#credential-rotation-report)
   and repeat the listing from the beginning. Check that the warning clears
   after a fresh metrics snapshot reports zero. If the count is stale,
   check [database snapshot freshness](#shapeboxdatabasesnapshotstale).

### ShapeboxPublicationTombstonesStranded

Live, uncollected publication tombstones past grace that the collection
hand-out will not give their collector. Follow
[stranded tombstones](../operator/publications.md#stranded-tombstones) for the
reason in the `reason` label: reassign the collection for a revoked or lost
collector, or fix the collector's backend file.

With `publication_collector_holders` `"enforce"`
([enforcement](../operator/publications.md#enforcement)) three more reasons
appear. Collection never falls back to a node that is not a holder, so the
remote charge stays held until you act:

- `no_collector_holder`: no node in the project's pool is a collector holder
  for the publication's destination. Grant one
  (`shapebox user publication-holder grant --node NODE --role collector`) to a
  node that holds the collector credential, then reassign the collection to it.
- `collector_not_holder`: reassign the collection to a collector holder, or
  grant the current collector one if it holds the collector credential.
- `collector_role_mismatch`: the collector does not report
  `credential_role` `collector`. Upgrade its node agent and set
  `"role": "collector"` in its backend file, or reassign.

After a fenced restore every node is revoked, so every due tombstone strands
until holders are granted to the re-enrolled nodes.

### ShapeboxPublicationCancellationsRefused

A node refused to journal a cancellation because its publication journal is
full (`node_journal_full`). The publication stays `canceling` with its holds.
Follow [a cancellation the node cannot journal](../operator/publications.md#a-cancellation-the-node-cannot-journal)
and, on the node,
[ShapeboxNodePublicationJournal](#shapeboxnodepublicationjournal).

### ShapeboxPublicationRestoreFailedTerminally

A publication restore failed terminally ([SNP-56](../security/findings-register.md#snp-56)):
its node reported five import failures of the classes `integrity_mismatch`
(a chunk or the manifest fails its digest or pin) or `store_missing` (an
object of the publication is gone). Failures of other classes in between
(an outage, a timeout) neither count nor reset the count. The control plane
then requested the ordinary publication restore abort; the node drains and
removes the import, and the reservation, staging and publication reference
are released as for a user abort. The restore operation ends `failed` with
`failure.class`; the project's snapshot recovery view shows the import as
`failed_releasing`, then `failed`.

The restore needs nothing more. The publication does: every later restore of
it will fail the same way. Compare its stored objects with the manifest from
a test-administrator listing (the [A6 observe step](object-store-provider-acceptance.md)
shows how) and tombstone it if it cannot be repaired. If releases do not
follow, see [ShapeboxPublicationRestoreReleaseStuck](#shapeboxpublicationrestorereleasestuck).

### ShapeboxPublicationRestoreReleaseStuck

A terminal publication restore's abort has not been released for 30
minutes. The release needs the restore's node: it drains the import, gets a
helper grant and reports the helper's removal receipt. Check that the node is
`Ready`, that its agent runs with publication reconciliation, and its journal
for `Publication restore incomplete` lines with `class=abort` or
`class=control_plane`. A revoked node cannot release; the holds then stay
charged as for any unstarted restore on a revoked node.

### ShapeboxNodePublicationJournal

`ShapeboxNodePublicationJournalRetireRefused` (the control plane refused
to retire records for an hour) and `ShapeboxNodePublicationJournalNearFull`
(over 900 of 1,024 records) mean the node journal cannot shrink. Follow
[node publication journal retention](../operator/publications.md#node-publication-journal-retention).
A refusal after a control-plane backup restore usually means the restored
database lost the publication's settled state.

### ShapeboxNodePublicationBucketProtection

Exported only on nodes configured with `publication_bucket_check` or
`require_bucket_versioning` ([bucket protection](../operator/bucket-protection.md)).
The node reads the destination bucket's versioning and object-lock
configuration at start and hourly.

- `ShapeboxNodePublicationBucketVersioningNotEnabled`: the provider reports
  versioning suspended or never enabled. A deleted or overwritten publication
  object then has no older version to recover. Readers still refuse altered
  objects (pinned manifest digests, chunk hashes), but a deletion is permanent.
- `ShapeboxNodePublicationBucketObjectLockAbsent`: object lock is off, or it
  has no default retention rule. Publication PUTs carry no per-object
  retention, so only a default rule protects them.
- `ShapeboxNodePublicationBucketProtectionUnknown`: the node could not read
  the configuration for two hours (no `s3:GetBucketVersioning` or
  `s3:GetBucketObjectLockConfiguration`, an unsupported provider operation, or
  an outage). Unknown is never treated as enabled.

Whether versioning or object lock is required is not decided yet (D-05). These
alerts report what the provider says; they do not change the bucket. To make an
unmet versioning requirement block node start, set `require_bucket_versioning`.
A node that is already running only reports the change and keeps working.

## Backups

These rules (`packaging/prometheus/backup-alerts.yml`) read the textfile that
`control-plane-recovery scheduled-backup` rewrites after every run. Start
with the run's `status.json` in the backup root (`failed_stage`, `reason`,
`retention`) and the unit's journal:
`journalctl -u shapebox-control-plane-backup.service`. Procedures are in
the [scheduled backup runbook](control-plane-backup-schedule.md).

### ShapeboxBackupStatusMissing

Prometheus has lacked a last-run timestamp for an hour. For the
`shapebox-backup` job, each `up` series identifies an expected target.
Check the alert's instance in Prometheus Targets first. A failing scrape
(`up == 0`) also counts as missing status. A successful scrape without
the timestamp points to the timer, textfile, collector or metric filters.
Preserve identical target labels on `up` and the timestamp. For example,
add this entry to `scrape_configs` for a local node_exporter.

```yaml
  # Include only exporters serving scheduled backup status.
  - job_name: shapebox-backup
    static_configs:
      - targets: ["127.0.0.1:9100"]
```

Without any dedicated targets the warning fires only if the timestamp
is missing across **all** jobs. Removing a target from discovery removes
its individual check, so compare discovered targets with the expected host
inventory before concluding that a resolved warning means recovery.

1. `systemctl list-timers shapebox-control-plane-backup.timer` and
   `systemctl status shapebox-control-plane-backup.service`.
2. Check that the `.prom` file exists, is mode `0644`, and lies in the
   directory node_exporter's `--collector.textfile.directory` names.
3. Run one backup now ([run once](control-plane-backup-schedule.md#run-once-and-check)).

### ShapeboxBackupFailed

The last run did not produce a verified backup. Older verified backups are
untouched: a failed run never deletes a verified entry.

1. Read `failed_stage` and `reason` in `status.json`. Stages are
   `configuration`, `backup`, `verify_files`, `verify_restore`, `seal` and
   `record`. The reasons are fixed texts without credentials or row data.
2. `backup` refusals name their cause: migration drift (wrong release
   installed after an upgrade), less than 1 GiB free, an unprotected database
   URL file, a sequence that advanced (retry). `verify_restore` means the
   dump did not restore into the scratch database or its inventory differs:
   treat the entry as unusable and keep it for diagnosis (it is an
   incomplete attempt, retained up to `keep_failed_attempts`).
3. If scratch cleanup is unverified, [confirm the database identity](control-plane-backup-schedule.md#scratch-cleanup)
   before manual cleanup. Never drop a database by name alone.
4. Fix the cause and [run once](control-plane-backup-schedule.md#run-once-and-check).

### ShapeboxBackupNotRunning

No run started for over 26 hours. The timer is disabled or failing to
trigger, a run is stuck (a second run refuses while the first holds the
backup root's lock), or the host was down.

1. `systemctl list-timers` and the unit journal. A run stopped by
   `TimeoutStartSec` leaves an incomplete entry.
2. A stuck `pg_dump` or `pg_restore` usually waits on a lock in
   PostgreSQL: check `pg_stat_activity` for the `shapebox-recovery`
   application name.

### ShapeboxBackupStale

The newest verified backup's database snapshot is over 26 hours old: the
recovery point of a control-plane restore is now that old. A value near the
Unix epoch means no verified backup exists at all. This usually follows
`ShapeboxBackupFailed` or `ShapeboxBackupNotRunning`; fix that first.
If neither fires, check that `status.json` and the textfile come from the
same backup root, and that a verified entry was not removed by hand.

### ShapeboxBackupRetentionIncomplete

Retention could not finish. Either a deletion was deferred (more than
`max_deletions_per_run` entries were due), refused (an entry file could not
be removed), a foreign entry was found (a `cp-…` directory with an
unexpected owner, mode or file, or a touched record; retention never
touches it), a future-dated entry was found (its snapshot time is ahead of
the job's clock; it is kept but not ranked), or the stored bytes exceed
`max_total_bytes`.

1. The unit journal has one JSON line per decision: `backup_deleted`,
   `retention_deferred`, `retention_refused`, `retention_future_snapshot`.
2. Deferred deletions finish on later runs. A foreign entry needs a person:
   inspect it, then move it out of the backup root. A future-dated entry
   means a clock was wrong when it was taken: fix the clock, and move the
   entry out once newer verified backups exist.
3. Over the bound with nothing left to delete means the newest verified
   backup alone is larger than the bound (it is never deleted to meet it):
   raise `max_total_bytes` or add space.

### ShapeboxBackupKeyIdentityUnexported

The last verified backup records authority keys (node CA certificate,
execution public key) that the bundle named by `custody_identity_file` does
not hold, or that custody identity could not be read. A **takeover**
restore of today's backups would refuse that bundle. A fenced restore never
opens a bundle and is unaffected. The backups themselves are verified and
kept ([key bundle check](control-plane-backup-schedule.md#key-bundle-check)).

1. Read `key_identity` in `status.json`: `unexported` means the keys
   changed since the last export, for example after a fenced restore or a
   rotation. `unavailable` gives the reason the file could not be read
   (missing, writable by others, malformed).
2. For `unexported`, the custodian runs `export-keys … --identity-output`
   inside custody and copies the new public identity to
   `custody_identity_file`. Keep the old bundle as long as the backups that
   name its keys (`verify-key-bundle` tells which backup a bundle serves).
   Retention keeps running, so do it before `retention.daily` days pass:
   the older backups that the old bundle can restore by takeover age out.
3. The alert clears after the next run that reports `exported`.

### ShapeboxBackupOffsiteStale

An off-site hook is configured and its last known success is over 26 hours
old or unknown. A zero timestamp means no usable success time. Check host
clock corrections if a successful copy appears in the hook log. The scheduler
discards a prior copy time later than the previous finish or the new start,
and any copy time later than the current finish.
Local backups and their retention continue. `status.json` records the hook's
result (`failed`, `timed_out`) and exit code; the job does not capture the
hook's output, so read the hook's own log. The product names no off-site
destination: the hook and its destination are the operator's (D-05).

### ShapeboxBackupClockSkew

For 15 minutes Prometheus has seen a future timestamp for a scheduled run,
a verified snapshot or a configured off-site copy. A future timestamp can
delay a stale-backup warning even when the timer has stopped.

1. Compare UTC time and synchronization status on Prometheus, the backup
   host and PostgreSQL. Identify which timestamp in the backup textfile
   is ahead and compare it with the original verification record.
2. Check the latest usable backup and any remote copy independently.
   Preserve the original records. Follow the host's clock correction
   procedure before relying on age calculations.
3. Confirm the next scheduled run publishes consistent timestamps. Check
   [retention](#shapeboxbackupretentionincomplete) separately if the
   scheduler set aside future-dated entries. The alert can clear just
   because time caught up.

## Object store capacity during publication

Use this procedure when [worker errors](#shapeboxnodeworkererrors) affect
`worker="publication"` and uploads stall. The node logs
`Publication incomplete; retaining identity and reservations for retry`
for several failure modes. A provider HTTP 500 or an increasing worker
error counter alone cannot diagnose a full store.

A failed publication write with an explicit HTTP 507 and no successful
readback produces `Publication storage full` in the node log. This reports
the service response. Check whether a proxy, quota or storage volume
caused it. A deferred retry makes no fresh write and can still emit the
generic message. HTTP 400 and 500 remain ambiguous even when a provider
uses them during capacity exhaustion. The control plane retains the
reservation.

In the admin node inventory (`GET /v1/nodes`), compare
`capabilities.publication_storage_full_total` on fresh heartbeats from
the same running agent. An increase counts failed publication worker
passes with an explicit refusal. The value comes from the node and resets
on restart. Treat an absent value or stale heartbeat as unknown. Older
agents, inactive workers and heartbeats without enough space can omit
the field. A constant count does not prove recovery. Confirm completion
of the original publication before clearing the alert. The count confers
no authority to release storage, change readiness or discard an intent.

The node dashboard's **Worker errors** panel shows the HTTP 507 subset.
For a 15-minute view per node, use this PromQL query.

```promql
sum by (instance) (increase(shapebox_node_publication_storage_full_total{job="shapebox-node-agent"}[15m]))
```

Each increment counts one failed worker pass with a fresh refusal.
The publication error total already includes it. A deferred retry cannot
increment this subset. A zero value cannot rule out a full store.

1. Record the node, project, publication ID and UTC interval. Check
   `shapebox user publication --project PROJECT --publication ID`.
   Compare provider write refusals, account and bucket quotas, usable
   volume capacity and free-space thresholds over that interval. Check
   availability, credentials and the [local journal](#shapeboxnodepublicationjournal)
   if capacity is inconclusive. An intact read path can coexist with
   refused writes.
2. Keep the existing request, source export, journal and reservations.
   Avoid duplicate submissions and restart loops. Never delete chunks,
   manifests, versions or journal files by hand. Chunks may be shared.
   Arrange capacity with the storage operator. If removal of expired
   publications is authorized, follow the normal
   [retention procedure](../operator/publications.md#delete-a-publication).
3. Confirm that the provider can accept writes again. Collection can
   finish before the backend reclaims space. Version retention and
   object locks can keep old data charged. SeaweedFS may need a volume
   vacuum after asynchronous filer deletions, and MinIO may retain trash
   for minutes. Have the provider operator check reclaim status under
   their normal maintenance policy. The [isolated storage test](../reports/s39-linux-storage-full-2026-12-14.md)
   deliberately fills its server and must never target a shared store.
4. Watch the original publication ID. Byte retries wait 15 seconds after
   the first failure and double up to ten minutes. Deferred passes still
   count as worker errors. Confirm the original publication reaches
   `verified` and then `released` after source export release. It may
   already show `released` at the next check. The remote reservation
   remains while the publication is retained. If the next retry after
   confirmed recovery still fails, escalate with the IDs, timeline and
   sanitized provider error codes. Exclude credentials and signed URLs.

### ShapeboxCheckpointDamageFencePending

The control plane has reported a nonzero count of `damage_fencing`
checkpoints for ten minutes. Different requests may contribute over
time. The machine stays `resuming` during fencing, outside the two states
watched by [ShapeboxMachinesNeedRecovery](#shapeboxmachinesneedrecovery).

1. Check [snapshot freshness](#shapeboxdatabasesnapshotstale) and the
   **Checkpoints by state** panel on the control-plane dashboard. Confirm
   which machines have `checkpoint_damage.state` set to `fencing`. Use the
   recorded fence operation ID to check progress.
2. Check the node heartbeat and delivery queue. Follow the
   [fence procedure](../operator/checkpoint-damage.md#fence) to compare
   the helper result with the control-plane record. If the diagnosis
   changed or the node restarted, preserve the original operation and
   escalate with the [operator diagnosis](../operator/checkpoint-damage.md#reading-diagnoses).
   Keep the files and reservations intact.
3. Confirm completion against the original operation. A completed fence
   releases compute and retains the checkpoint and disk reservations.
   Check the incident record and node maintenance state before allowing
   new placements. A zero pending count alone cannot prove storage release.
