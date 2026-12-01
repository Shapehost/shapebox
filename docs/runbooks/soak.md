# Load and soak runs (M7-04)

`soak-harness` drives a mixed workload against a control-plane API, records
metrics from the control plane and every node over time, drains everything it
created, and then checks for leaks. With `state_canary` it also writes markers
into every guest and checks them after each lifecycle step, so that state loss
fails the run. It writes a capacity/latency report from the recorded files. A
report can be regenerated later from the same files. `soak-harness combine`
judges leaks across several harness processes run together, and
`soak-harness inventory` records a node's kernel objects before and after a
soak for the report to compare.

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
  and session traffic both use guest exec. With `state_canary`, the guest also
  needs coreutils (`sha256sum`, `head`, `stat -f`, `sync`), util-linux
  `setsid`, `tr` and `grep` (the Linux product image has them), and the RAM
  canary directory must be on tmpfs (`/run` is, under systemd).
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
  "mix": {"create": 3, "stop_start": 3, "delete": 2, "snapshot": 1, "checkpoint_cycle": 2, "storage_pressure": 2, "snapshot_restore": 1},
  "state_canary": {},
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
- Optional `"state_canary": {}` turns on the
  [state-loss canaries](#state-loss-canaries). Its optional fields are
  `disk_paths` (up to 8 guest files, default
  `/var/lib/agents-cloud-soak/marker` on the writable root and
  `/data/agents-cloud-soak/marker` on the data disk), `ram_directory`
  (default `/run/agents-cloud-soak`, must be tmpfs) and `"disable_ram": true`
  (disk markers only). Without the field nothing changes: no canary command
  runs and `state_loss` is `skipped`.
- Optional mix weight `snapshot_restore` (default 0) adds the restore action.
  Configurations without it run exactly as before.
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
   - `snapshot_restore` (weight 0 unless configured): stop the machine if
     needed, create a snapshot and wait for `ready`, restore it into a **new**
     machine and wait for `running`, then delete the snapshot. The source
     stays stopped and the restored machine joins the workload. The restored
     machine counts against `max_machines`; with no room, the action is
     skipped for that pick.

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

## State-loss canaries

With `state_canary`, the harness keeps two canaries per machine, set and
checked only through guest exec:

- a **disk marker** in each `disk_paths` file, written to a temporary file,
  synced and renamed;
- a **RAM canary** in `ram_directory`: a `canary` file, plus a detached
  process (in its own session, so the exec's process-group kill does not
  reach it) whose argv holds a random token and whose pid is in `pid`.

Every marker holds `g<generation>-` followed by 32 random hex characters. The
generation comes from a per-machine counter that only grows. The harness
keeps each marker's generation and SHA-256 in memory, never the content.
After every successful check it **rotates** each marker it checked: it writes
new random content of a new generation (disk markers durably, as above; the
RAM `canary` file by an atomic rename; the RAM process stays) and from then
on expects that generation. A check must find exactly the latest generation.
A marker that holds an older generation (for example after a resume from an
older checkpoint, or a disk reverted to an older state) is a typed
`rolled_back` failure, not a pass.

| After | Checked | Then |
| --- | --- | --- |
| `create` (reached `running`) | nothing | plant the disk markers and the RAM canary (`canary_plant`, step `create`) |
| `stop_start` (both succeeded) | every disk marker | rotate the disk markers (`canary_rotate`), then plant a new RAM canary: a cold restart loses RAM by design |
| `checkpoint_cycle` (suspend and resume succeeded) | every disk marker and the RAM canary, process included | rotate the disk markers and the RAM `canary` file |
| `snapshot_restore` (restored machine `running`) | the disk markers **the snapshot captured**, in the restored machine | rotate the restored machine's disk markers, then plant its own RAM canary |

Each snapshot records the disk markers (generation and SHA-256) its machine
held when the snapshot was taken, and a restore is checked against that
record, not against the source machine's latest one. The restored machine
continues the snapshot's generations; the source keeps its own. The record
is dropped when the snapshot is deleted.

The `snapshot` action leaves the machine stopped, and a stop drops the RAM
canary record, so no step ever expects RAM to survive a stop. Each check is
one `canary_verify` event whose `step` names the lifecycle step; each
rotation is one `canary_rotate` event with the same step. A mismatch is a
typed failure, recorded with one of these error categories:

| Category | Meaning |
| --- | --- |
| `state_disk_missing` | a disk marker file is gone |
| `state_disk_changed` | a disk marker's SHA-256 differs from the one written, and the file does not hold an older generation |
| `state_disk_rolled_back` | a disk marker holds an older generation than the latest one written |
| `state_ram_missing` | the tmpfs `canary` file is gone (RAM was not restored) |
| `state_ram_changed` | `canary` holds other content, not an older generation |
| `state_ram_rolled_back` | `canary` holds an older generation than the latest one written |
| `state_ram_process_lost` | `canary` is current but its process did not survive (or `pid` names another process) |

A failed check counts as an action failure, is not followed by a rotation
or plant, and under `preserve_on_failure` keeps the machine as found. A
plant that fails (for example `canary_unsupported`: the RAM directory is not
tmpfs) leaves that canary unchecked on that machine and counts as an action
failure. A verification that could not reach a verdict (transport, timeout,
another exit code) is `unverified`, not a loss; it counts as an action
failure too.

A rotation whose command fails also counts as an action failure (and keeps
the machine under `preserve_on_failure`). The guest may then hold either the
old or the new content, so the next check accepts both, and still reports
anything older than the old generation as rolled back. The next rotation
writes that same new content again rather than another, so the guest never
holds more than those two; once a rotation succeeds, only its content
passes. In that window a revert from the new content to the old one is not
caught.

The report's `state_loss` check fails on any mismatch, and also when no
verification completed. `report.json` carries the typed result in
`state_loss`: `verified`, `unverified`, `planted`, `plant_failures`,
`rotated`, `rotate_failures`, every loss (time, machine label, step, kind)
and the counts by kind and by step. Events and reports carry no marker
content, token or hash. The canary process and files stay in the guest
until the machine is deleted.

## Preserving a failed machine

With `"preserve_on_failure": true`, the run's **first** failed action
(any action, including a session exec, a drain resume or delete, or a drain
snapshot delete, which counts as the failure of the snapshot's machine) changes
the run (`internal/soak/runner.go:364-369`, `internal/soak/preserve.go:93-111`):

- the machine that action ran on is **kept**: the harness sends it no further
  action of any kind. The drain neither resumes, stops nor deletes it, and
  leaves its harness snapshots in place (`internal/soak/runner.go:702-769`);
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
(`internal/soak/runner.go:418-434`). A failure after the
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
| `events.jsonl` | one line per action: phase, worker, action, harness machine ordinal (`m00001`), outcome, error category, seconds, the opaque operation ID when the API returned one, and for canary events the lifecycle `step` |
| `inventory/` | optional, written by the operator: `<node>.baseline.json` and `<node>.final.json` (see [kernel-object inventory](#kernel-object-inventory)) |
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

### Several harness processes

N tenants are N harness processes started together against one installation
([lab load test](lab-load-test.md)). Each run's own leak checks compare its
baseline with its final sample on **shared** targets, so they see the other
runs' machines. Judge them together:

```sh
soak-harness combine --run RUN_A --run RUN_B --run RUN_C [--out DIR] [--format md|json]
echo $?   # 0 = PASS, 1 = FAIL, 2 = usage or execution error
```

`combine` merges the runs' samples and events. For every target it compares
the last successful baseline sample taken **no later than the earliest steady
start** of any run with the last successful final sample taken **no earlier
than the latest first final sample** of any run (every run takes its final
samples only after its own drain, so by then every run has drained). The
`combined_window` check fails when a run has no steady start or no final
sample, and every target's `leak_checks` then fails too. Action, drain,
interruption, preservation and state-loss checks cover all runs together;
kept machines are named `RUN_ID/label`. The runs must have distinct run IDs
and equal tolerances. With `--out`, `report.json` and `report.md` are written
there (never into one of the run directories). Start every harness before any
of them leaves its baseline phase, or the earliest run's baseline is the only
one that counts.

### Kernel-object inventory

The metrics show the leaks the platform exports. `soak-harness inventory`
records the kernel objects that outlive a machine when cleanup fails. Run it
as root on each node, before the soak and after the last harness finished:

```sh
soak-harness inventory --node lab02 --out RUN_DIR/inventory/lab02.baseline.json   # before
soak-harness inventory --node lab02 --out RUN_DIR/inventory/lab02.final.json      # after
```

It only reads `/run/netns`, `/proc` (each process's network namespace and the
mount table), `/sys/class/net`, `/sys/fs/cgroup` and `/sys/block`, and
records:

| Kind | Identity |
| --- | --- |
| `netns` | each named namespace (`name:`) and each network namespace a process holds (`inode:`) |
| `tap` | each TUN/TAP interface (has `tun_flags`) in the host namespace |
| `cgroup` | each cgroup v2 directory, relative to `/sys/fs/cgroup` |
| `loop` | each bound loop device and its backing file |
| `dm` | each device-mapper device and its name |
| `mount` | each mount point, file system type and source in the host mount namespace |

`report` (and `combine`, which takes each node's earliest baseline and latest
final across the run directories) compares the two files per node. An object
only in the final inventory is a leak; one only in the baseline was released
(shown, never a failure). The `kernel_objects` check per node is:

| Status | Meaning | Check |
| --- | --- | --- |
| `pass` | nothing only in the final inventory | pass |
| `leaked` | objects only in the final inventory, counted by kind | fail |
| `incomplete` | a baseline or final file is missing or invalid, names another node, or the final one is not later | fail |

Without an `inventory/` directory the check is `skipped`. The operator's own
login session (`user.slice` cgroups and `/run/user/` mounts) is ignored.
`report.json` lists the object names under `kernel_objects`; `report.md`
shows counts only, because names can carry platform identifiers.
`soak-harness inventory-compare --baseline FILE --final FILE` prints the same
typed result for two files (exit 0 pass, 1 leaked or incomplete). The
inventory runs in the host's network and mount namespaces: objects inside a
VM's own namespaces show up through that namespace's `netns` entry, not one
by one, and files under the runtime roots that no CP record owns are not
covered.

The comparison is **whole-node and not scoped to the platform**. Every
object that appears between the two inventories counts, whoever created it:
a Docker container started during the soak (its network namespace, cgroup
and overlay mounts), a transient systemd unit that happens to run at the
final inventory, or another project's workload on a shared host. Such an
object fails `kernel_objects` (a false failure, never a false pass: an
object of ours cannot hide behind another tenant's unless both have the same
identity). Take the inventories on a node that runs only the platform, with
timers and other workloads quiet at both points, and review the names in
`report.json` before treating `leaked` as a platform leak. A process-held
namespace is identified by its nsfs inode, which the kernel can reuse after
a namespace is freed. `inventory` with the default `--root /` refuses to run
without root, because other users' `/proc/PID/ns/net` links would be
silently unreadable.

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
| `state_loss` | canary events (only with `state_canary`; otherwise `skipped`) | any typed marker mismatch, or no verification completed ([canaries](#state-loss-canaries)) |
| `kernel_objects` | `inventory/` per node (otherwise `skipped`) | an object only in the final inventory, or an incomplete pair ([inventory](#kernel-object-inventory)) |
| `combined_window` | `combine` only | a run without a steady start or a final sample |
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
3. Take a kernel-object inventory of every node into the run directory
   (`inventory/<node>.baseline.json`). Run the multi-day soak (the plan
   suggests at least 72h) with storage pressure, checkpoint cycles and
   `state_canary` enabled (and `snapshot_restore` where the project quota
   allows the extra machine), at a concurrency your capacity decision (D-06)
   allows. After the run, take `inventory/<node>.final.json` on every node
   and regenerate the report. With several harness processes, judge them with
   `combine`.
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
- Publication and cold-recovery flows are not part of the mix. Snapshot
  restore is, but only with a `snapshot_restore` weight.
- The metric leak checks show only what the exported metrics can show. The
  [kernel-object inventory](#kernel-object-inventory) adds namespaces, TAP
  devices, cgroups, loop and device-mapper devices and mounts on each node.
  Orphaned files outside monitored volumes, and files under the runtime,
  checkpoint and snapshot roots that no control-plane record owns, still
  need the existing lab cleanup inventories after a soak.
- The canaries check what the harness wrote, at the points it checks. They
  do not check tenant data in general, and a RAM canary only shows that one
  process and one tmpfs file survived a suspend/resume in their latest
  generation.
- Step latency comes from settled `operation_transitions` rows. See
  [observability](../observability.md#operation-step-latency) for its
  approximation limits.
