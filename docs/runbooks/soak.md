# Load and soak runs (M7-04)

`soak-harness` drives a mixed workload against a control-plane API, records
metrics from the control plane and every node over time, drains everything it
created, and then checks for leaks. It writes a capacity/latency report from
the recorded files. A report can be regenerated later from the same files.

This runbook covers the harness and how to run it. **No multi-day soak has
been run yet.** The harness has only been exercised against in-memory fakes
and fake metrics endpoints (`internal/soak`, `cmd/soak-harness`). Results only
count as M7-04 soak evidence once a run on lab hosts has been reviewed.

## What it needs

- A control-plane origin and a **dedicated soak user and project**. The
  project's quota must allow `max_machines` machines plus snapshots. Do not
  use a project that holds tenant work: the drain deletes every machine and
  snapshot the harness created.
- A template that starts quickly and has `/bin/sh` and `dd`. Storage pressure
  and session traffic both use guest exec.
- Metrics listeners enabled (see [observability](../observability.md)):
  - control plane: `"metrics": {"listen": "127.0.0.1:9464"}`;
  - each node: `"metrics_listen": "127.0.0.1:9465"`. Add
    `"metrics_filesystems"` with the helper runtime/checkpoint/snapshot
    roots so that disk headroom and disk leaks are measured on the filesystems
    that actually hold tenant disks.
- Network reachability from the harness host to every metrics listener.
  Listeners are plain HTTP without authentication. Reach them over SSH port
  forwards or a protected scrape network. Never expose them publicly.

The harness uses only the user API and the metrics endpoints. It never
connects to PostgreSQL, the helper socket or a node.

## Configuration

Strict JSON: unknown fields are rejected. Durations are strings.

```json
{
  "origin": "https://cp.lab.example",
  "ca_file": "/etc/agents-cloud/soak/ca.pem",
  "state_directory": "/var/lib/agents-cloud-soak/client",
  "email": "soak@lab.example",
  "password_file": "/etc/agents-cloud/soak/password",
  "project": "PROJECT_ID",
  "template": "TEMPLATE_ID",
  "output_directory": "/var/lib/agents-cloud-soak/runs/2026-11-20",
  "duration": "72h",
  "workers": 4,
  "session_workers": 4,
  "max_machines": 8,
  "think_time": "10s",
  "action_timeout": "15m",
  "poll_interval": "5s",
  "exec_timeout": "30s",
  "mix": {"create": 3, "stop_start": 3, "delete": 2, "snapshot": 1, "checkpoint_cycle": 2, "storage_pressure": 2},
  "targets": [
    {"name": "control-plane", "url": "http://127.0.0.1:9464/metrics"},
    {"name": "node-1", "url": "http://127.0.0.1:19465/metrics"},
    {"name": "node-2", "url": "http://127.0.0.1:29465/metrics"}
  ],
  "sample_interval": "60s",
  "settle": "3m",
  "drain_timeout": "45m",
  "tolerances": {"open_fds": 16, "goroutines": 64, "helper_pids": 0.5, "disk_free_bytes": 1073741824, "resident_growth_ratio": 0.25, "action_failure_ratio": 0.01, "scrape_failure_ratio": 0.02, "gc_pause_p99_seconds": 0.05}
}
```

- `password_file` must be a regular file that only its owner can read. The
  password is held only in memory. Client sessions live in subdirectories of
  `state_directory`, so keep that directory private too.
- `output_directory` must not already contain a run.
- `exec_timeout` bounds each guest command. It defaults to `30s`, and the
  configuration is refused above `30s` because guest exec refuses longer
  commands.
- Omitted tolerances use the defaults shown above.
- Optional `session_argv` and `storage_pressure_argv` replace the guest
  commands. By default, storage pressure overwrites one fixed 256 MiB file per
  machine with `dd ... conv=fsync`, so the pressure is bounded and is released
  when the machine is deleted.
- Optional `"preserve_on_failure": true` keeps a failed machine for typed
  recovery instead of draining it. See
  [preserving a failed machine](#preserving-a-failed-machine). It is off by
  default, and without it every run behaves as described below.
- Optional `keep_buckets_for` lists the histogram families whose buckets are
  recorded. The default is the step, HTTP, helper-call, readiness and
  heartbeat latency families. All other histograms keep only `_sum` and
  `_count`, which bounds the sample size.

Validate the configuration without contacting anything:

```sh
soak-harness check-config --config /etc/agents-cloud/soak/config.json
```

## Workload

The run has four phases, and every sample and event records its phase:

1. **baseline**: two scrapes of every target, one `sample_interval` apart,
   before any load.
2. **steady**: runs for `duration`. `workers` goroutines each pick a weighted
   action whose precondition some idle harness machine meets; when nothing
   qualifies, they fall back to `create`. Actions:
   - `create`: admit a machine, then wait for `running`. At most
     `max_machines` exist at once.
   - `stop_start`: stop and wait for `stopped`, then start and wait for
     `running`.
   - `delete`: delete and wait for `deleted` or for the machine to disappear.
   - `snapshot`: stop the machine if needed (admission requires a stopped
     machine), create a snapshot and wait for `ready`, then delete the
     snapshot and wait for `deleted`. Snapshots are count-limited per project
     and node, so the harness never keeps them.
   - `checkpoint_cycle`: suspend and wait for `suspended`, then resume and
     wait for `running`.
   - `storage_pressure`: run the guest write command.

   `session_workers` concurrently run short guest exec sessions against
   running machines.
3. **drain**: deletes every harness snapshot and machine, resuming suspended
   machines first. Anything still present after `drain_timeout` is counted in
   `drain_remaining`, and the `drain_complete` check fails.
4. **final**: waits `settle` so the control plane's 30s database snapshot and
   asynchronous cleanup can catch up, then scrapes every target once more.

A machine that reaches a state the workload cannot drive (for example
`recovery_required` or `resume_refused`) is excluded from further actions, but
the drain still tries to delete it, unless `preserve_on_failure` kept it.

## Preserving a failed machine

With `"preserve_on_failure": true`, the run's **first** failed action
(any action, including a session exec, a drain resume or delete, or a drain
snapshot delete, which counts as the failure of the snapshot's machine) changes
the run (`internal/soak/runner.go:354-359`, `internal/soak/preserve.go:93-111`):

- the machine that action ran on is **kept**: the harness sends it no further
  action of any kind. The drain neither resumes, stops nor deletes it, and
  leaves its harness snapshots in place (`internal/soak/runner.go:619-686`);
- the steady phase ends at once. Actions already running on other machines
  finish. A later failure on another machine does not keep that machine;
- every other harness machine and snapshot is drained as usual, and
  `drain_remaining` does not count the kept ones;
- `preserved.json` (0600) is written in the output directory at the failure
  and rewritten after the drain, each time through a synced temporary file and
  a rename, so it is always the previous or the new record and never a partial
  one (`internal/soak/preserve.go:54-88`).

`preserved.json` holds `run_id`, `written`, `drain_finished` (false in the
record written at the failure; still false after the run means the harness
died during the drain), `failure` (the failed event, as in `events.jsonl`) and
`kept`: per machine its platform `machine_id`, harness `label`, last observed
`state`, `last_success` (its last successful event before the failure, or
null) and the IDs of its kept `snapshots`. A failed `create` the API refused
has no machine, so `kept` is empty. The record carries platform IDs: quote the
label, not the ID, in reports.

A signal does not override the option. After a kept failure, SIGINT or
SIGTERM still drains only the other machines. An action that the signal
itself cancelled is not a failure to keep a machine for: a signal with no
earlier failure drains everything, as without the option. Before a wait cut
short by the signal (or by `action_timeout`) counts as cancelled, the harness
lists the machines once more without the cut; a machine already in a bad
state such as `recovery_required` is then a failure and is kept
(`internal/soak/runner.go:408-424`). A failure after the
signal (for example a drain resume that fails) is the first failure and keeps
its machine. A second signal still aborts at once.

The report gains a `preserved_on_failure` check, which fails after any kept
failure and names the kept labels (none for a refused `create`). Recovery is a
separate, typed step; the harness never touches the kept machine again.

## Running

`soak-harness` is a test tool, not part of the signed release (the release
builder ships only control-plane, guest-agent, node-agent and vmctl). Build
it from the reviewed revision with the pinned toolchain:

```sh
GOTOOLCHAIN=local go build -trimpath -o soak-harness ./cmd/soak-harness
```

```sh
soak-harness run --config /etc/agents-cloud/soak/config.json
echo $?   # 0 = PASS, 1 = FAIL (report written), 2 = usage or execution error
```

Run it under `systemd-run --user` or `tmux` so that it survives a dropped
session. The first SIGINT or SIGTERM ends the steady phase early; the harness
still drains what it created (bounded by `drain_timeout`), waits `settle`,
takes the final sample and writes a report that fails `run_complete`. A
second signal aborts immediately and leaves harness machines and snapshots
behind: delete them from the dedicated soak project. A killed run leaves a
truncated last JSON line, which `report` ignores.

Output files (all 0600):

| File | Content |
| --- | --- |
| `run.json` | run ID, phase start times, configuration summary and tolerances, `drain_remaining`; with `preserve_on_failure`, also `preserve_on_failure`, `preserved_failure` and the kept labels in `preserved` |
| `preserved.json` | only with `preserve_on_failure` after a failure: the recovery record (see [preserving a failed machine](#preserving-a-failed-machine)) |
| `samples.jsonl` | one line per target scrape: phase, success, an error category (`unreachable`, `status`, `parse`), and values keyed by series |
| `events.jsonl` | one line per action: phase, worker, action, harness machine ordinal (`m00001`), outcome, error category, seconds, and the opaque operation ID when the API returned one |
| `report.json`, `report.md` | the evaluated report |

`events.jsonl` holds opaque operation IDs so that a slow or failed action can
be matched with control-plane `api_request` and node `helper_call` log events
(see [log correlation](../observability.md#log-correlation)). The report
contains no platform identifiers. Keep the run directory private regardless.

Regenerate a report, for example with changed tolerances in `run.json`:

```sh
soak-harness report --run /var/lib/agents-cloud-soak/runs/2026-11-20            # Markdown
soak-harness report --run /var/lib/agents-cloud-soak/runs/2026-11-20 --format json
```

## Report and leak checks

Leak checks compare each target's **last baseline** sample with its **final**
sample. The cluster is drained at both points, so anything that grew is a leak.
A series absent from one of the two samples counts as zero there:
`agents_cloud_operations` exports only non-zero type/status counts, and
`agents_cloud_http_streams_active` has no series before the first stream, so
an idle baseline has no `status="pending"` or `status="running"` operation
series, and work left active at the end still fails. A series cannot vanish
silently because the exporter failed: refused series raise
`agents_cloud_metrics_series_refused_total` (checked below) and unreadable
process or node gauges are exported as NaN, which fails the check. A check
whose metric is absent from both samples is omitted for that target, but a
target without a successful baseline and final sample fails `leak_checks`,
and the run fails `control_plane_accounting` unless some target exports the
control-plane reservation aggregates at both points.

| Check | Metric | Fails when |
| --- | --- | --- |
| `reserved_machines`, `reserved_{vcpu,memory_mib,disk_mib}` | `agents_cloud_capacity_reserved*` | final > baseline (reservation leak) |
| `holds_<kind>` | `agents_cloud_storage_holds{kind}` | final > baseline (hold leak: snapshot, checkpoint, staging, cold source, resume copy) |
| `active_operations` | `agents_cloud_operations{status=pending\|running}` | final > baseline (stuck operations) |
| `active_sessions`, `open_streams` | `agents_cloud_sessions_active`, `agents_cloud_http_streams_active` | final > baseline |
| `open_fds`, `goroutines` | `agents_cloud_process_open_fds`, `agents_cloud_go_goroutines` | final > baseline + tolerance |
| `resident_growth_ratio` | `agents_cloud_process_resident_memory_bytes` (Linux) | final/baseline − 1 > tolerance |
| `gc_pause_p99` | `agents_cloud_go_gc_pause_p99_seconds` | final > tolerance |
| `series_refused` | `agents_cloud_metrics_series_refused_total` | any new refusal |
| `helper_processes` | `agents_cloud_node_helper_cgroup_pids` | final > baseline + tolerance (VMM/jailer process leak) |
| `helper_oom_kills`, `host_oom_kills` | node cgroup and `/proc/vmstat` OOM-kill counters | any OOM kill during the run |
| `disk_free_<volume>` | `agents_cloud_node_filesystem_free_bytes{volume}` | final < baseline − tolerance (disk leak) |
| `action_failure_ratio` | client events (drain actions excluded) | failures / actions > tolerance, or no actions completed |
| `scrape_failure_ratio` | samples per target | failed / total > tolerance |
| `drain_complete`, `phases_recorded` | run.json and samples | anything left behind, or a phase without samples |
| `run_complete` | run.json | the steady phase was interrupted by a signal |
| `preserved_on_failure` | run.json (only with `preserve_on_failure`) | a failure kept a machine for recovery |
| `leak_checks` | samples per target | no successful baseline or final sample for that target |
| `control_plane_accounting` | samples | no target exports `agents_cloud_capacity_reserved_machines` at baseline and final |

The report also contains:

- **Client-observed action latency**: p50, p90, p99 and max per action, plus
  failures by category.
- **Server-side latency**: quantiles for every recorded histogram series,
  computed from bucket deltas between the first baseline sample and the last
  sample. Quantiles are bucket upper bounds, which is conservative. This
  covers operation steps (`queue`, `execute`, `total`, …), HTTP route classes,
  helper calls and VM readiness stages.
- **Capacity**: peak reserved machines and resources, with allocatable
  capacity at that moment; peak running machines, holds and sessions; minimum
  free bytes per node volume; peak helper cgroup pids and memory; and
  snapshot/checkpoint bytes produced.
- **Process trends**: baseline, max, final and the least-squares slope per
  hour across steady-phase samples of RSS, heap, goroutines, open fds and
  helper cgroup pids/memory. The slope is informational. Judge sustained
  growth over a multi-day run, not over short runs.

## Multi-day soak procedure (lab hosts)

1. Record the exact revision, host fingerprints and configuration in the run
   directory. Copy the [lab qualification report
   template](../lab-qualification-report-template.md) for the evidence.
2. Confirm that the cluster is idle, then run a 30-minute smoke soak with the
   same configuration and `"duration": "20m"`. Review its report before
   committing days of hardware time.
3. Run the multi-day soak (the plan suggests at least 72h) with storage
   pressure and checkpoint cycles enabled, at a concurrency your capacity
   decision (D-06) allows.
   **Node age limit** (only on builds without the qualification-row
   retention fix: `REV_S3` and earlier; see
   [CP qualification row retention](../cp-qualification-row-retention.md)):
   every node the soak uses must be less than about 9 days past its first
   qualification challenge **when the soak ends**. A node renews about 100
   times a day, and at 1,024 CP rows it stays `Validating` for good (its
   node-local archive cap then makes `node-agent run` exit). For a 72-h soak,
   use nodes enrolled at most about 6 days before the start. An in-place
   upgrade does not reset the age; only a new enrollment (a new node ID)
   does. A node that goes `Validating` with `qualification challenge refused
   by control plane (HTTP 409)` in its journal ends the run as invalid.
   The fix merged for the next release: CP retention
   ([#632](https://github.com/ccycv/agents-cloud/pull/632), migration 0069)
   and node archive retention
   ([#633](https://github.com/ccycv/agents-cloud/pull/633)), which ship
   together. On a release that contains both, the node-age limit does not
   apply. A node whose journal shows `control-plane qualification history
   full` still ends the run as invalid: accepted anchors are kept, one per
   reboot or helper restart, so that refusal can become permanent after
   about 40 days of hourly helper restarts.
4. Archive the run directory in restricted storage. Track the sanitized
   `report.md` in Git; `events.jsonl` holds operation IDs and stays out of Git.
5. Plan §17 asks for controller/gateway p99, agent memory growth and GC
   pauses. Take these from the report's server-side latency, process trends
   and `gc_pause_p99` rows. Set SLOs only after reference-hardware baselines
   exist.

## Limits

- Desktop, terminal and preview sessions use browser/WebSocket protocols that
  the harness does not drive. Concurrent sessions are modelled as guest exec
  sessions. Desktop and preview session counts still appear in
  `agents_cloud_sessions_active` when real users or acceptance fixtures open
  them.
- Publication, restore and cold-recovery flows are not part of the default mix.
- The harness checks only the leaks that the exported metrics can show.
  Orphaned files outside monitored volumes and kernel objects (namespaces, tap
  devices, cgroups) still need the existing lab cleanup inventories after a
  soak.
- Step latency comes from settled `operation_transitions` rows. See
  [observability](../observability.md#operation-step-latency) for its
  approximation limits.
