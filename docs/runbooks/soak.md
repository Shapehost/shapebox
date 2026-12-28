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
been run yet.** The [loopback rehearsal](../reports/s35-soak-evidence-2026-12-14.md#control-plane-admissions-and-interrupted-cleanup)
used simulated node reports. The [accounting test](../reports/soak-postgres-2026-12-14.md)
used PostgreSQL and HTTP metrics with synthetic reservation rows.
M7-04 still requires review of an installed lab run.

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
  "ca_file": "/etc/shapebox/soak/ca.pem",
  "state_directory": "/var/lib/agents-cloud-soak/client",
  "email": "soak@lab.example",
  "password_file": "/etc/shapebox/soak/password",
  "project": "PROJECT_ID",
  "template": "TEMPLATE_ID",
  "output_directory": "/var/lib/agents-cloud-soak/runs/2026-11-20",
  "duration": "72h",
  "workers": 4,
  "session_workers": 4,
  "max_machines": 8, "snapshot_budget": 64,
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
  machine with `dd ... conv=fsync` and checks that the resulting regular
  file has exactly 268435456 bytes using `wc -c`. Both commands must succeed.
  Deleting the machine releases its file. With a positive `mix.storage_pressure`,
  each run must record at least one successful pressure command during
  its own steady interval. The event must identify a configured workload
  worker and a harness machine, with no error, lifecycle step or operation
  ID. The `run_storage_pressure` detail gives the longest time without a
  successful completion, including the gaps from steady start and to drain.
  When `run.json` has `pressure_size_check: true`, the runner used the exact
  default command and a success confirms the logical file size. For custom
  commands and older records, success establishes only exit zero. Repeated
  overwrites, sparse storage and compression make logical sizes unsuitable
  for estimating physical allocation. Review filesystem samples and the
  longest gap separately before claiming sustained pressure.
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

Validate locally, then [plan the workload](#offline-workload-planning).

```sh
soak-harness check-config --config /etc/shapebox/soak/config.json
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
     and node, including deleted rows. See [snapshot budgets](#snapshot-budgets).
   - `checkpoint_cycle`: suspend and wait for `suspended`, then resume and
     wait for `running`.
   - `storage_pressure`: run the guest write command.
   - `snapshot_restore` (weight 0 unless configured): stop the machine if
     needed, create a snapshot and wait for `ready`, restore it into a **new**
     machine and wait for `running`, then delete the snapshot. The source
     stays stopped and the restored machine joins the workload. The restored
     machine counts against `max_machines`; with no room, the action is
     skipped for that pick.

   - [`publication_restore`](#publication-restore) (default 0) forks an
     approved test publication and checks its data marker before admitting
     the new machine to the workload.
   - `stream` (optional, weight `0` by default): one browser stream session
     on a running machine. See
     [browser stream sessions](#browser-stream-sessions-optional).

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

### Unknown outcomes during the workload

If a machine create, snapshot capture or snapshot restore may have reached
the server but the harness cannot confirm an ID, it stops scheduling work.
The drain counts each uncertain admission in `drain_remaining`. A possible
new machine still uses a fleet slot. A possible snapshot does not take a
machine slot. The drain can only clean up resources with confirmed IDs.
It retries cleanup of tracked snapshots with a fresh context when the
action deadline expired before deletion.

Reconcile the private request history with the dedicated project's machine,
snapshot and operation records before another run. A lost response can
leave an admitted resource, and a transport error can also occur before
the server receives anything. Never guess which resource to delete.
A pre-canceled action, a failed login before submission or a confirmed
client refusal other than HTTP 408 releases the pending slot. A failed
client rotation leaves the previous client available for inventory reads.

## Publication restore

Use a dedicated Linux test publication from the configured project.
A restore copies the source disks, including any credentials or application
data. Use a disposable image containing only test data, compatible with
all configured guest actions. Before snapshotting the seed, put a small
regular file with unique test content at `/data/.shapebox-soak-seed` and
save its SHA-256 separately. The guest needs `/bin/sh` and `sha256sum`.
Keep the source publication available for the whole run.

Set both the positive weight and the top-level `publication_seed` object.
Replace all three example values with reviewed lowercase hexadecimal pins.
Keep a delete weight so the fleet can free slots for further restores.

```json
{
  "mix": {"create": 2, "delete": 2, "publication_restore": 1},
  "publication_seed": {
    "id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "source_manifest_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "marker_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
  }
}
```

With a slot free under `max_machines`, the harness reads the publication
and checks its ID, project, source manifest and `verified` or `released`
state before requesting a restore. The control plane decides admission.
The harness tracks the admitted fork before waiting for `running`. It
checks the marker before starting any other guest action. A successful
fork joins the fleet with fresh canaries when configured. An unverified
fork stays out of the workload until drain or preservation. The harness
leaves the source publication and its retention policy untouched.

Each configured run needs at least one successful steady restore with
a marker check. Any restore failure fails `run_publication_restores`,
including in combined reports. Review `publication_seed` errors against
the approved source and `publication_marker` errors against the marker,
guest tools and mount. A failed drain still requires operator review.

If the restore response is lost or incomplete, the harness can replay the
same private request once within the action deadline. The replay uses the
original client, request file and idempotency key. A missing request file
prevents replay. A confirmed refusal such as HTTP 409 ends the action.

If admission remains uncertain, the event records `publication_unconfirmed`.
The harness stops scheduling, keeps the capacity slot charged and drains
the known machines under the configured preservation policy. Each
unconfirmed admission counts toward `drain_remaining`, even if all known
machines were deleted. Reconcile the private request history and project
inventory before another run. Never infer ownership from a machine's
creation time or delete an unidentified machine.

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

## Browser stream sessions (optional)

A positive `mix.stream` weight adds the `stream` action (BRW-24, M7-S3). It
claims a running harness machine and runs one session through
`internal/streamdriver`, taking the next kind from `stream.kinds` in turn.
The driver opens the stream the way the dashboard does: it creates the
terminal, desktop or file transfer, issues a ticket, opens the WebSocket with
the session cookie, `Origin` and the gateway's single subprotocol, and sends
the ticket as the first message. Then, until `session_duration` has passed,
one step every `interval`:

| Kind | Step | Verified | Healthy end |
| --- | --- | --- | --- |
| `terminal` | type `: <random token>` and a carriage return; read output until the PTY echoes the token | the input acknowledgement's sequence, contiguous output offsets, no output gap, an unchanged agent epoch, the echoed token | an explicit `close`, confirmed, then close `4000 session_ended` |
| `desktop` | the RFB 3.8 handshake once, then a non-incremental update request for a random region (`region` pixels square, clipped to the framebuffer); in `control` mode also a pointer event | the exact handshake bytes and pixel format, Raw rectangles inside the framebuffer that cover the requested region, full pixel bytes | the driver closes (1000), then closes the session's access |
| `file` | first a random `payload_bytes` upload under a fresh name (create, prepare, stream, commit), then downloads of it (create, prepare, stream, release), at most `max_transfers` transfers per session, paced to spread over `session_duration` | the stream status's command and descriptor binding, the receipt, and the downloaded bytes against the uploaded ones | every stream closes `4000 session_ended` |

Configuration (strict JSON; all fields optional; a `stream` block without
`mix.stream` is validated but drives nothing):

```json
"mix": {"create": 3, "stop_start": 2, "delete": 1, "checkpoint_cycle": 1, "stream": 4},
"stream": {"kinds": ["terminal", "desktop", "file"], "session_duration": "10m", "interval": "1s", "step_timeout": "15s", "payload_bytes": 65536, "region": 64, "desktop_mode": "view", "max_transfers": 32, "row_budget": 900}
```

- `session_duration` defaults to `5m`. A terminal session is at most `55m`
  (the PTY's one-hour lifetime) and a desktop session at most `25m` (the
  control plane's 30-minute desktop session lifetime). File sessions may be
  longer but must leave the ten-minute margin inside a 12-hour login.
- `max_transfers` (default `32`, `2` to `512`) caps one file session's
  transfers, the upload included. Downloads are spaced
  `max(interval, session_duration / (max_transfers - 1))` apart.
- `row_budget` (default `900`, at most `1024`) caps the control-plane rows
  the run creates per kind: one per terminal or desktop session, and
  `max_transfers` reserved per file session. A project holds at most 1,024
  live records of each kind; ended ones stop counting and are pruned later
  ([session record retention](../session-record-retention.md)). Once a kind's next
  session would pass its budget, the harness stops picking that kind; when
  no kind fits, a `stream` pick falls back to `create`. Use a fresh soak
  project per run.
- `interval` (default `1s`) is at most `30s`, well under the gateways' 60 s
  idle close. `step_timeout` (default `15s`, the dashboard terminal's
  response bound) is `1s` to `5m`.
- `action_timeout` must cover `session_duration` plus three step timeouts.
- A stream session holds its machine (and its lifecycle worker) for its whole
  duration, so stream concurrency is at most `workers`.
- A session keeps the login it started with for its whole life, cleanup
  included: terminals, desktops and file transfers are bound to the login
  that created them. When the shared client rotates to a new login, the old
  one stays open until its last session ends. A session starts only on a
  login valid for its duration plus 10 minutes; the harness rotates first.

Records. Each session is one event, `stream_terminal`, `stream_desktop` or
`stream_file`, whose seconds are the whole session, and one line in
`streams.jsonl` (created by the first session): kind, harness machine label,
streams opened, verified steps and bytes, integrity failures, a fixed-bucket
step latency histogram, how the last stream ended and a count of every
stream's end by category. A failed session's event error is `stream_` plus
its category:

- a documented close reason (`capacity`, `revoked`, `node_timeout`,
  `server_shutdown`, …) when the gateway sent a documented code and reason
  pair ([stream close reasons](../operator/stream-close-reasons.md)). A pair
  that does not match the documentation is `close_<code>`, and its reason
  text is not recorded;
- `abnormal_1006` when the transport dropped without a close frame;
  `refused_http_<status>` when the gateway answered the upgrade over HTTP
  (pool capacity is `refused_http_429`); `dial_failed` with no answer;
- `integrity`, `timeout`, `protocol`, `session_ended_early`, `resuming`,
  `revoke_failed`, `release_failed`, `canceled`, `login_failed` or `api_<code>`.

Tickets, cookies and CSRF tokens stay inside `internal/userclient` and are
never written to any file or log; every recorded category is a fixed token.

The report adds a **Browser streams** table per kind (sessions, failures,
streams, steps, bytes, integrity failures, step latency p50/p90/p99 as bucket
upper bounds and max, ends by category, errors) and two checks:
`stream_integrity` fails on any echo, framebuffer or content mismatch, and
`stream_sessions` requires a successful steady-phase session when `mix.stream` is positive.
It must open a stream and verify at least one step. See [session evidence](#session-evidence-and-simultaneous-leak-readings). Failed attempts stay in the table and `action_failure_ratio`.

Limits of the stream action:

- Each `file` session leaves one file of `payload_bytes` in the guest
  workspace: the guest refuses to replace a name and has no delete. Deleting
  the machine releases it.
- At most 4 terminal and 4 desktop sessions are live per login and per
  machine (`internal/machines/terminal_session.go:200`,
  `internal/machines/desktop.go:208`), and a node takes at most 2 active
  file transfers (`internal/machines/file_stream.go:193`). All workers share
  one login, so more concurrent sessions of a kind than that fail with an
  `api_<code>` refusal (for example `api_quota_exceeded`).
- Every file transfer admission writes one request file in the client state
  directory, so file sessions count toward the client's rotation (a new login
  every 400 requests).
- Preview is not driven: its WebSocket belongs to the guest application.
- It has run only against an in-process fake gateway
  (`internal/streamdriver/fake_test.go`), not on an installed host.

## Preserving a failed machine

With `"preserve_on_failure": true`, the run's **first** failed action
(any action, including a session exec, a drain resume or delete, or a drain
snapshot delete, which counts as the failure of the snapshot's machine) changes
the run (`internal/soak/runner.go:451-457`, `internal/soak/preserve.go:93-111`):

- the machine that action ran on is **kept**: the harness sends it no further
  action of any kind. The drain neither resumes, stops nor deletes it, and
  leaves its harness snapshots in place (`internal/soak/runner.go:871-944`);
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
(`internal/soak/runner.go:505-521`). A failure after the
signal (for example a drain resume that fails) is the first failure and keeps
its machine. A second signal still aborts at once.

The report gains a `preserved_on_failure` check, which fails after any kept
failure and names the kept labels (none for a refused `create`). Recovery is a
separate, typed step; the harness never touches the kept machine again.

## Running

`soak-harness` is a test tool, not part of the signed release (the release
builder ships only control-plane, guest-agent, node-agent and shapebox). Build
it from the reviewed revision with the pinned toolchain:

```sh
GOTOOLCHAIN=local go build -trimpath -o soak-harness ./cmd/soak-harness
```

```sh
soak-harness run --config /etc/shapebox/soak/config.json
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
| `samples.jsonl` | one line per target scrape: phase, success, an error category (`request`, `unreachable`, `status`, `parse`, `invalid_capacity`, `invalid_holds`, `invalid_series_refused`, `invalid_helper_oom_kills`, `invalid_host_oom_kills`), and values keyed by series |
| `events.jsonl` | one line per action: phase, worker, action, harness machine ordinal (`m00001`), outcome, error category, seconds, the opaque operation ID when the API returned one, and for canary events the lifecycle `step` |
| `streams.jsonl` | only after a `stream` session: one line per session (see [browser stream sessions](#browser-stream-sessions-optional)) |
| `inventory/` | optional, written by the operator: `<node>.baseline.json` and `<node>.final.json` (see [kernel-object inventory](#kernel-object-inventory)) |
| `report.json`, `report.md` | the evaluated report |

`events.jsonl` holds opaque operation IDs so that a slow or failed action can
be matched with control-plane `api_request` and node `helper_call` log events
(see [log correlation](../observability.md#log-correlation)). The report
contains no platform identifiers. Keep the run directory private regardless.

If the harness cannot record a sample, action, stream session or phase
update, it stops scheduling work and returns an error. Work already in
progress can finish. Normal drain and preservation rules still apply. The
runner syncs and closes its records before publishing a finish time.
The [`recorded_run` check](#drain-evidence) requires each run to finish
and record at least one workload action. Every non-drain event must name
an action and record success or failure during that run’s steady interval.
A success with an error category fails the check. These rules also apply
to each tenant in a combined report.
Preserve incomplete evidence and inspect any remaining resources before
starting another run.

Review the **Steady scrape coverage** table in each report. In JSON,
`steady_coverage` gives one row per run and configured target. It counts
successful nonempty scrapes and reports the longest interval between
observations, including the leading and trailing gaps up to the steady
phase boundaries. The timestamps are scrape starts. Failed scrapes and
empty responses do not shorten a gap. A batch dispatched just before
drain can start a request after drain begins. Such a request contributes
no steady coverage. A drain or final sample must start at or after
that tenant’s own drain timestamp. An earlier sample invalidates both
the individual and combined reports, even outside the shared window.
The offline boundary tests exercise both phases at the timestamp and
one nanosecond before it. They do not measure installed endurance.

Review each run in recorded order. The sampler waits for all targets in
one batch before starting the next. Across targets, phases cannot move
backward and a later phase cannot start before the last request start of
an earlier phase, even when that request failed. Equal timestamps are
valid. Within a batch, different targets can finish in either order.
Each target appears once per complete batch. A request cannot predate
the latest request start in an earlier batch, including a failed scrape.
Sampler cancellation can leave a partial last batch. The separate final
scrape after sampler shutdown must cover every target.
Apply this check separately to each run before combining tenants.

Compare `gap_start`, `gap_end` and `longest_gap_ns` with the configured
`sample_interval` and independent host history. Check the original
records for other gaps. By default, gaps have no automatic threshold.
A single successful steady sample still meets the minimum sample count.
A passing report alone cannot prove continuous observation. Invalid run
times or inconsistent scrape records can prevent coverage calculation.
A combined report keeps each runner's gaps separate, even when targets
have identical names. See [72-hour observation coverage](#72-hour-observation-coverage) for the optional replay check.

New runs write `record_version: 1` in `run.json`. On completion the
`records` object gives a row count and SHA-256 digest for each JSONL file,
including its newlines. Without stream sessions, `streams.jsonl` must be
absent and its entry has zero rows and the digest of empty input. Both
`report` and `combine` check each run before evaluating it. Missing,
duplicated, reordered or truncated records cause an error even if every
remaining row is valid JSON.

Preserve the original JSONL bytes and recording metadata when changing
tolerances. Keep a trusted copy of `run.json` with the archive. These
checks cannot detect coordinated edits to both the metadata and the
records. Older archives without either field remain readable, but their
original row counts and digests cannot be verified.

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
sample, or when the latest steady start is at or after the earliest drain.
Every target's `leak_checks` then fails too. For a passing window, use the
reported shared steady time to assess concurrent load. The report header
covers the entire span from first steady start to last drain. That span
can include periods when only one tenant was active. Action, drain,
interruption, preservation, state-loss and stream checks cover all runs together;
kept machines are named `RUN_ID/label`. Each run requesting canaries must
also complete its own verification. Each run requesting browser streams
must complete its own verified session. The runs must have distinct run IDs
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
| `incomplete` | missing, invalid, conflicting or mistimed inventories | fail |

For a run report the baseline must be taken at or before `started` in
`run.json`. The final capture must be at or after `finished`. Combined
reports require coverage from the earliest start through the latest
finish. Synchronize clocks before collection. If two captures for the same
node and instant disagree, review the original evidence. The report
refuses conflicting copies even when one shows no leak.

Keep each inventory as a regular JSON file up to 64 MiB with all six
object lists present. The collector writes sorted unique names, at most
200,000 per kind. Use an empty array for an empty class. Null, duplicate
or unsorted entries and trailing JSON are invalid. The standalone
`inventory-compare` command checks file contents and chronological order.
Only `report` and `combine` can verify coverage of a recorded run.

Without an `inventory/` directory the check is `skipped`. The operator's own
login session (`user.slice` cgroups and `/run/user/` mounts) is ignored.
`report.json` lists the object names under `kernel_objects`; `report.md`
shows counts only, because names can carry platform identifiers.
`soak-harness inventory-compare --baseline FILE --final FILE` prints the same
typed result for two files (exit 0 pass, 1 leaked or incomplete). The
inventory runs in the host's network and mount namespaces: objects inside a
VM's own namespaces show up through that namespace's `netns` entry, not one
by one. Use the separate [storage path comparison](#storage-path-comparison)
for files under the managed storage roots.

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

Endpoint leak checks compare each target's **last baseline** sample with its **final**
sample. The cluster is drained at both points, so anything that grew is a leak.
For sparse counters and gauges, a missing series counts as zero.
`shapebox_operations` exports only non-zero type/status counts, and
`shapebox_http_streams_active` has no series before the first stream, so
an idle baseline has no `status="pending"` or `status="running"` operation
series, and work left active at the end still fails. A sparse series absent at both endpoints
is omitted. Refused series raise `shapebox_metrics_series_refused_total`.
A target without a successful baseline and final sample fails `leak_checks`,
and the run fails `control_plane_accounting` unless some target exports the
control-plane machine count at both points.

**Process evidence is required for every target.** Every successful scrape
must include one unlabelled reading for each of the four process gauges
listed below. Open descriptor counts must be integers from 0 to 65,535.
Goroutine counts and resident bytes must be positive integers. The GC
pause percentile must be finite and nonnegative. It covers the process
lifetime and can be zero before the first collection. Use Linux targets
that can read their own resident memory and descriptor counts.

The scraper omits a duplicated or nonfinite process gauge while retaining
unrelated observations. The resulting missing reading fails
`process_evidence` even within the scrape failure tolerance. A later
tenant's clean final sample cannot repair another tenant's missing
measurement. Simultaneous readings for the same target and phase at a
selected endpoint must agree. On failure the report omits the four
process comparisons. Older recordings without complete process readings
also fail on replay. Replaying a recording cannot reveal duplicate values
already overwritten by an older collector. Older collectors capped descriptor counts at 65,536. Replay rejects that ambiguous value even when an updated collector counted exactly 65,536.

The refusal and OOM checks compare consecutive successful scrapes from the
selected baseline through the final sample, using the joint endpoints for
combined runs. Any observed increase fails, even across a run with a counter
reset. A decrease alone passes. Successful scrapes at the same instant
must agree on the value of each counter for a shared target. Conflicting
readings fail the check because the report cannot tell which reading
came first. This applies at both endpoints and during load, regardless
of the order of the run directories. Once a counter appears in this interval,
every successful scrape in the interval must include it as an unlabelled,
nonnegative integer. A counter absent throughout is omitted. An incident
followed by a reset between scrapes can go undetected.

A duplicate series or nonfinite value for a refusal or OOM counter
invalidates the scrape. A recorded failure must give an error and carry
no measurements. Single and combined reports reject inconsistent rows
even within the configured failure tolerance. Every such failure counts toward
`scrape_failure_ratio`. Failures strictly before the selected baseline
do not affect the incident check. From the baseline timestamp onward,
a malformed counter fails its check even when the scrape failure ratio
is within tolerance. This includes a malformed final attempt after the
last successful final scrape or when another tenant supplies the final
sample. Without a successful final sample, `leak_checks` fails.

The control plane exports reserved and allocatable vCPU, memory MiB and
disk MiB even when idle. Once a target reports any resource gauge or
`shapebox_observability_snapshot_timestamp_seconds`, every successful
scrape must contain all six gauges and the reserved machine count as
nonnegative integers. If the timestamp appears, it must be a positive
integer on every successful scrape. Zero means the control plane has
never completed a database snapshot. Check the
[database freshness alert](alerts.md#shapeboxdatabasesnapshotstale)
separately. A positive timestamp alone does not establish freshness.

A node-agent build identity or helper cgroup metric identifies a node
target for PID checks. A missing PID count cannot establish an idle
helper. Confirm target identity independently when both signals are absent.

See [accounting evidence](#accounting-evidence) for hold gauges,
malformed scrapes and older recordings.

| Check | Metric | Fails when |
| --- | --- | --- |
| `capacity_evidence` | Machine count, resource gauges and database snapshot time when exported | Missing or invalid measurements on a successful scrape, including for a tenant that finishes early |
| `reserved_machines`, `reserved_{vcpu,memory_mib,disk_mib}` | `shapebox_capacity_reserved*` | final > baseline (reservation leak) |
| `hold_evidence` | `shapebox_storage_holds{kind}` and `shapebox_storage_holds_disk_mib{kind}` | Missing, unexpected or invalid series on a successful scrape, including for a tenant that finishes early |
| `holds_<kind>`, `holds_disk_mib_<kind>` | Hold count and disk MiB by kind | Either value exceeds baseline after drain, even when total disk use falls |
| `active_operations` | `shapebox_operations{status=pending\|running}` | final > baseline (stuck operations) |
| `active_sessions`, `open_streams` | `shapebox_sessions_active`, `shapebox_http_streams_active` | final > baseline |
| `process_evidence` | Descriptor count, goroutines, resident bytes and GC p99 | Missing, invalid or conflicting process readings |
| `open_fds`, `goroutines` | `shapebox_process_open_fds`, `shapebox_go_goroutines` | final > baseline + tolerance |
| `resident_growth_ratio` | `shapebox_process_resident_memory_bytes` (Linux) | final/baseline − 1 > tolerance |
| `gc_pause_p99` | `shapebox_go_gc_pause_p99_seconds` | final > tolerance |
| `series_refused` | `shapebox_metrics_series_refused_total` | any new refusal |
| `helper_pid_evidence` | Helper cgroup PID count | A successful node scrape lacks one unlabelled nonnegative integer count, or the collector flagged duplicate or nonfinite counts |
| `latency_evidence` | Retained server histogram endpoints | Inconsistent bucket counts, shape or elapsed time. The report omits affected targets from the latency table |
| `helper_processes` | `shapebox_node_helper_cgroup_pids` | final > baseline + tolerance (VMM/jailer process leak) |
| `helper_oom_kills`, `host_oom_kills` | node cgroup and `/proc/vmstat` OOM-kill counters | any OOM kill during the run |
| `disk_free_<volume>` | `shapebox_node_filesystem_free_bytes{volume}` | final < baseline − tolerance (disk leak) |
| `filesystem_evidence_<volume>` | Free bytes and `shapebox_node_filesystem_readable{volume}` | A successful scrape lacks a nonnegative free byte count or readable=1 for an observed volume. This failure counts for every tenant, including those finishing early. |
| `filesystem_inode_evidence` | `shapebox_node_filesystem_free_inodes{volume}` | Once a target exports any inode count, a successful scrape lacks a valid count for any observed volume or its matching readable and free byte gauges. |
| `action_failure_ratio` | client events (drain actions excluded) | failures / actions > tolerance, or no actions completed |
| `scrape_failure_ratio` | samples per target | failed / total > tolerance |
| `drain_complete`, `phases_recorded` | run.json and samples | anything left behind, or a phase without samples |
| `run_complete` | run.json | the steady phase was interrupted by a signal |
| `preserved_on_failure` | run.json (only with `preserve_on_failure`) | a failure kept a machine for recovery |
| `stream_integrity` | streams.jsonl (only with `mix.stream` or recorded sessions) | any echo, framebuffer or content mismatch |
| `stream_sessions` | streams.jsonl (same) | `mix.stream` > 0 and no successful session with verified traffic |
| `leak_checks` | samples per target | no successful baseline or final sample for that target |
| `state_loss` | canary events (only with `state_canary`; otherwise `skipped`) | any typed marker mismatch, or no verification completed ([canaries](#state-loss-canaries)) |
| `kernel_objects` | `inventory/` per node (otherwise `skipped`) | an object only in the final inventory, or an incomplete pair ([inventory](#kernel-object-inventory)) |
| `run_checkpoint_cycles` | each run with positive `mix.checkpoint_cycle`, alone or combined | no [completed steady checkpoint cycle](#per-run-canary-evidence) in that run |
| `run_storage_pressure` | each run with positive `mix.storage_pressure`, alone or combined | no qualifying successful steady pressure command in that run |
| `run_canary_verifications` | each run with canaries, alone or combined | no qualifying [steady lifecycle verification](#per-run-canary-evidence) in that run |
| `run_stream_sessions` | `combine` per run with stream weight | no successful session with verified traffic during that run’s steady interval |
| `combined_window` | `combine` only | a missing steady start or final sample, or no steady time shared by all runs |
| `control_plane_accounting` | samples | no target exports `shapebox_capacity_reserved_machines` at baseline and final |

The report also contains:

- **Client-observed action latency** includes p50, p90, p99 and max across
  successful events for each action, plus failures by category. Markdown
  displays a dash for no successes, `0.000` for a recorded zero and
  `<0.001` for a positive value below one millisecond. In JSON, check
  that `count` exceeds `failures` before using the numeric ranks.
- **Server-side latency** uses histogram bucket deltas between the first
  successful baseline and the last successful scrape. This covers operation
  steps, HTTP route classes, helper calls and VM readiness stages. For
  each rank, check the matching `p50_overflow`, `p90_overflow` or
  `p99_overflow` flag. When true, the numeric seconds field is a strict
  lower bound. For example, `>30.000` means the rank exceeded 30 seconds.
  Otherwise the new report gives a bucket upper bound. Recompute older
  reports from the original records before interpreting last-bucket ranks.
  Preserve the originals. Endpoint checks cannot detect a reset hidden
  between samples. The [private latency check](lab-load-test.md#private-latency-check)
  also verifies adjacent HTTP observations.
- **Capacity** pairs the peak machine count with resources from that scrape.
  The last tie wins. Missing values stay absent. Independent maxima in
  `max_reserved_by_resource` may come from different times. The report
  also includes running machines, holds, sessions, volume headroom, helper
  process and memory peaks, and snapshot and checkpoint bytes.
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
   ([#632](https://github.com/Shapehost/shapebox/pull/632), migration 0069)
   and node archive retention
   ([#633](https://github.com/Shapehost/shapebox/pull/633)), which ship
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

- Without `mix.stream`, concurrent sessions are modelled as guest exec
  sessions. The optional `stream` action drives terminal, desktop and file
  WebSockets (see its own limits above). Preview is never driven.
- Snapshot and publication restore require their respective weights.
  Publication creation, collection and checkpoint cold recovery remain
  outside the mix.
- The metric leak checks show only what the exported metrics can show. The
  [kernel-object inventory](#kernel-object-inventory) adds namespaces, TAP
  devices, cgroups, loop and device-mapper devices and mounts on each node.
  The [storage path comparison](#storage-path-comparison) needs independent
  host and control-plane inventories. Paths outside the three supplied roots
  still need the existing lab cleanup inventories after a soak.
- The canaries check what the harness wrote, at the points it checks. They
  do not check tenant data in general, and a RAM canary only shows that one
  process and one tmpfs file survived a suspend/resume in their latest
  generation.
- Step latency comes from settled `operation_transitions` rows. See
  [observability](../observability.md#operation-step-latency) for its
  approximation limits.

## Per-run canary evidence

A typed mismatch still counts as a loss if a
contradictory event also claims success.

The separate `run_canary_verifications` check requires at least one
error-free success during that run's steady interval, with the steady
phase, a harness machine label and a `stop_start`, `checkpoint_cycle` or
`snapshot_restore` step. A recorded success can appear in the raw aggregate
without qualifying for this check. See the [synthetic rehearsal](../reports/s35-soak-evidence-2026-12-14.md).

With `mix.checkpoint_cycle` positive, `run_checkpoint_cycles` requires
a successful steady suspend followed by a successful resume on the
same machine and worker. Both steps must record nonempty, distinct
operation IDs. If canaries are enabled, that worker must
then record a successful `canary_verify` for `checkpoint_cycle` on
the same machine. Timestamps must be in order. Other workers can run
on other machines between these events. A separate restart verification
or a peer’s cycle cannot fill the gap. Check RAM marker availability
and planting failures separately before drawing conclusions about RAM.

For a multi-run review choose a maximum checkpoint completion gap
before the test. Pass `--checkpoint-max-gap DURATION` to `report` or
`combine`. There is no default. The separate `checkpoint_coverage`
check requires a checkpoint workload and evaluates each enabled runner
individually. A successful cycle in another tenant cannot cover an idle
runner. Keep the 72-hour scrape check and the canary requirements separate.

The `checkpoints` rows in the observation window count distinct completion
times. All results from suspend through resume and any required verification
must fall within the shared interval, including its start and excluding
its end. The timestamps measure completed actions, not submission time.
The longest gap includes both boundaries. For example, completions at
minutes 2 and 8 of a ten-minute interval give a longest gap of six minutes.
A gap equal to the selected limit passes. No completions, a reused successful
suspend or resume operation ID within a run, or backwards steady timestamps
on one workload worker or machine fail this check. Different workers on
different machines can finish in any order.

## Storage path comparison

After drain, supply two private, regular JSON files in the run directory.
Use `soak-harness report --run DIR` to check them. For `combine`, put the
whole installation's pair in exactly one participating directory and use
that directory's `run_id`. Capture both baselines before the first run
starts and both final inventories after the last run finishes. Keep the
nodes quiet during each capture. Use the same capture identifier across
sources for a given node and phase and a different one for the next phase.

In `storage-host.json`, list every file relative to its managed root.
In `storage-owners.json`, map each expected file to its owning control-plane
record ID. Derive claims independently from current records and reviewed
layout rules, including retained snapshot seals and other legitimate
post-deletion records. A machine ID alone cannot establish ownership of
every file below a directory. Do not copy the host listing into the claims.

Here is a synthetic pair for a node that retains a snapshot seal.

`storage-host.json`

```json
{
  "version": 1, "source": "host", "run_id": "run1",
  "nodes": {"node1": {
    "baseline": {"capture": "before", "taken": "2026-12-10T09:00:00Z", "complete": true,
      "roots": {"runtime": [], "checkpoint": [], "snapshot": ["pair/seals.json"]}},
    "final": {"capture": "after", "taken": "2026-12-14T09:00:00Z", "complete": true,
      "roots": {"runtime": [], "checkpoint": [], "snapshot": ["pair/seals.json"]}}
  }}
}
```

`storage-owners.json`

```json
{
  "version": 1, "source": "control_plane", "run_id": "run1",
  "nodes": {"node1": {
    "baseline": {"capture": "before", "taken": "2026-12-10T09:00:00Z", "complete": true,
      "roots": {"runtime": {}, "checkpoint": {}, "snapshot": {"pair/seals.json": "snapshot1"}}},
    "final": {"capture": "after", "taken": "2026-12-14T09:00:00Z", "complete": true,
      "roots": {"runtime": {}, "checkpoint": {}, "snapshot": {"pair/seals.json": "snapshot1"}}}
  }}
}
```

Each file is limited to 4 MiB and 64 nodes. Both must cover the same
nodes, including every node in the kernel inventories. Each phase allows
50,000 paths per root. Paths use at most 1,024 bytes with components of
1–255 ASCII letters, digits or `._+@-`. Empty components, `.` and `..`
are invalid. A file cannot also be a directory. Use 1–128 ASCII letters,
digits, underscores or hyphens for capture and record IDs. If any capture
is incomplete or over a bound, report it as incomplete. Never truncate a
listing and mark it complete.

Without either file, `storage_paths` is skipped. A partial pair, malformed
evidence or missing expected baseline file fails the check. Reports count
baseline and final unowned files per root and node. New unowned counts
include files whose ownership disappeared. Any final unowned file fails,
even if it predates the run. An expected file missing at the end also
fails. Review discrepancies with the operator before any cleanup.

The JSON report includes both input SHA-256 digests and counts. Keep
the original inputs with restricted evidence. This offline comparison
cannot attest to the collectors, detect omissions shared by both sources,
or establish file integrity, inode identity or ownership beyond the
supplied claims. It reads no listed path and authorizes no deletion.

## Drain evidence

The [drain evidence checks](../reports/s35-soak-evidence-2026-12-14.md#interruption-and-drain-accounting)
require an explicit nonnegative `drain_remaining` in each `run.json`,
including older archives. A missing count means cleanup is unknown.
Each tenant's final scrapes must fall between its drain start and finish.
Its drain actions must complete by its first final scrape.
A successful create or restore must name a machine. Each machine seen in
the steady workload needs a drain delete unless a steady delete succeeded
or the runner explicitly preserved it. A failed wait or guest probe still
leaves a labeled machine to clean up. A rejected admission without a
machine label adds no cleanup obligation. Machine resumes
and deletes require a runner label such as `m00001`. Each `drain_resume`
must be followed in that tenant's event file by one `drain_delete` for the
same machine at the same or a later time. A snapshot delete cannot satisfy
this check. Only a failed resume explicitly preserved for that machine may
omit the delete, and preservation still fails qualification. A passing
`drain_complete` alone cannot establish that the run was uninterrupted
or that no resources were preserved for recovery.

## Accounting evidence

Review `capacity.min_filesystem_free_inodes` by target and volume alongside
the minimum free bytes. Each count must be a finite nonnegative integer.
Zero is a measured value. Check the installed alert thresholds separately.
The report withholds all inode minima for a target if any volume has
incomplete evidence, including when combining tenants. Only the single
`volume` label is accepted on these filesystem gauges. Failed scrapes
count toward the scrape failure ratio. Duplicate or nonfinite filesystem
readings also fail the evidence check regardless of that tolerance.

For older filesystem recordings without any inode gauge on a target,
`filesystem_inode_evidence` is skipped and inode headroom is unmeasured.
A passing report alone cannot establish resistance to inode exhaustion
or sustained disk I/O. For SEC-12, retain the installed load, recovery
and [filesystem observations](../observability.md) on the actual tenant
storage volumes.

A target reporting any resource gauge, database snapshot timestamp or
storage hold gauge must include both count and disk MiB for every hold
kind on each successful scrape, including zeros. Older records containing
only a valid machine count support machine accounting but cannot establish
resource headroom or rule out hold leaks.

A duplicate series or nonfinite reading in the capacity gauges, database
snapshot timestamp or storage hold gauges invalidates the entire scrape.
The recorder saves `invalid_capacity` or `invalid_holds` without any sample
values. The corresponding evidence check fails even within the scrape
failure tolerance. Older recordings cannot reveal duplicates overwritten
or nonfinite values dropped during collection.

When combining runs, successful scrapes for one target and phase at the same
instant must agree on capacity and storage hold gauges. Conflicts fail
`combined_window` before either reading can decide whether cleanup
succeeded. Reordering the run directories cannot resolve the conflict.

## 72-hour observation coverage

A passing pilot checks its own configuration. Before LW11, agree on the
maximum interval between successful scrapes and record that decision with
the sample interval. Allow for scrape time and scheduling jitter. Set
`MAX_GAP` to that duration, greater than zero and less than 72 hours.
No default gap threshold applies.

After recording, run the applicable command. For multiple tenants use
`combine` with every tenant's original directory.

```sh
soak-harness report --run "$RUN" --coverage-72h-max-gap "$MAX_GAP"
soak-harness combine --run "$RUN_A" --run "$RUN_B" --coverage-72h-max-gap "$MAX_GAP"
```

The option adds `observation_72h` to the replay verdict. A failed check
returns status 1. It requires at least 72 hours of shared workload time
and at least two distinct successful nonempty scrape times per runner and
target within that interval. No gap may exceed the selected limit,
including the gaps from the start and to the end of the interval.

In JSON, `observation_window` records the latest steady start and earliest
workload end. Each workload ends at its configured duration or drain
start, whichever comes first. This excludes extra time spent waiting for
in-flight actions. Two 72-hour runs started three minutes apart share
only 71 hours and 57 minutes. Plan for startup offsets within the approved
window. The combined report's `steady_seconds` spans the outer boundaries
and can be longer. Use `observation_window.shared_ns` for the intersection.
Its `targets` rows identify each runner's longest gap by target within
that intersection. The separate `steady_coverage` rows still describe
each runner's full steady phase.

The check cannot prove continuous workload activity between scrapes,
host uptime, actual disk pressure or snapshot concurrency. Review those
independently, together with the other soak checks and operator history.

### Storage pressure command frequency

For each pressure workload agree on an acceptable gap between successful
guest commands. Use the same limit for all pressure runners in a combined
report. There is no default. For example, with the reviewed durations
already set in the environment, run

```sh
soak-harness report --run "$RUN" --pressure-max-gap "$PRESSURE_GAP"
soak-harness combine --run "$RUN_A" --run "$RUN_B" --pressure-max-gap "$PRESSURE_GAP" --coverage-72h-max-gap "$MAX_GAP"
```

The optional `pressure_coverage` check requires at least one successful
completion per enabled runner in the shared interval, including the start
and excluding the end. It checks both boundary gaps and all interior gaps
on each runner's monotonic clock. Simultaneous completions count once.
A missing pressure workload, missing client timing or contradictory
worker and machine claims fail the requested check. A successful command
from a peer cannot fill the gap.

Inspect `observation_window.pressure` for the longest gap, its endpoints,
the largest difference between elapsed wall and monotonic time across
successful pressure commands and whether the built-in size check applied.
A custom command can succeed without writing any bytes. Verify actual
space use separately. Use the [overlap option](#require-overlap-when-reviewing-a-recorded-run)
to check client waits during pressure.

## Snapshot budgets

Set `snapshot_budget` to an integer from 1 through 512 to limit the total
capture attempts by one harness process across both `snapshot` and
`snapshot_restore`. The example's 64 is illustrative. Omitting the field
keeps the previous unbounded harness behavior. If no slots remain, set
both mix weights to zero.

Before the smoke run and again before the soak, count all
`disk_snapshots` rows, including deleted ones, for the project and for
each eligible source node. The [control plane](../../internal/machines/snapshot.go)
allows 1,024 identities per project and 512 per node across projects.
Subtract existing rows and planned competing work. Split the remaining
allowance across runners. If placement varies, allow for all their
captures to land on the least available eligible node. The harness
cannot inspect these totals or coordinate separate processes.

Workers reserve a slot before stopping the source. A failed prerequisite
stop returns that slot. Once capture starts, a refusal, lost response,
restore failure or successful deletion leaves the slot spent. At the
limit the harness stops choosing either capture action. Other actions
and cleanup continue. Keep a delete weight so stopped sources can leave
the fleet. A budget limits attempts without pacing them across the run
or guaranteeing simultaneous snapshots.

After the workers finish, `run.json` records `snapshot_attempts` and the
configured `snapshot_budget` when supplied. Compare the attempt count
with `snapshot_create` events. A fresh process starts with a fresh
budget. Reconcile interrupted runs and uncertain admissions against
control-plane records before allocating more slots.

With a budget configured, the `run_snapshot_budget` check compares the
number of recorded capture attempts with the runner's count and limit.
A mismatch fails the individual and combined reports. A matching count
cannot establish how many requests the control plane accepted.

## Reading snapshot concurrency

For a run with either capture weight enabled, review `snapshot_waits` in
the JSON report or the client snapshot waits table in Markdown. Each row
describes one runner. The harness records monotonic offsets from steady
start in `client_window`. A snapshot interval begins after admission,
just before polling, and ends when the client observes readiness. A
pressure interval starts when the runner calls the client and ends
when the result arrives. It includes time queued behind other client
operations, so the guest may run the command for less time.
Only successful steady events count. Intervals that just touch do not
overlap. The report keeps tenants separate even when their clocks agree.

- `peak_waits` counts the largest number of simultaneous snapshot waits
  on distinct workers and machines.
- `peak_waits_during_pressure` counts the largest such number while
  another worker waited for a successful pressure command.
- `unavailable` means no successful wait or missing timing records.
  `inconsistent` means the records contradict the expected timing or
  ownership constraints. Neither status supports a concurrency claim.

A snapshot occupies its worker and source machine throughout admission
and polling. The report checks those claims against pressure commands
and other snapshots from the start of the steady phase, even outside
the shared window. Only polling contributes to wait overlap. For runs
where only restores create snapshots, each capture also reserves one
fork slot under `max_machines`. In mixed runs the shared `snapshot_create`
label identifies only the source machines.

These observations describe outstanding client requests. A ready
snapshot may already exist when polling begins. The [fleet snapshot
path](../../internal/hostruntime/persistent_snapshot_store.go) serializes
capture on one node. Simultaneous physical copies would require separate
nodes and independent measurements around their actual clone operations.

### Measuring wait overlap during the shared workload

Use `overlap_ns` for total elapsed time with at least two successful
readiness waits in flight. `overlap_during_pressure_ns` counts the
subset when a distinct worker also awaited a successful pressure command.
The report counts each instant once, even with three waits or two writes.
Read durations only for rows marked `measured`.

The top-level `snapshot_waits` rows describe each runner's full steady
phase. For the [72-hour review](#72-hour-observation-coverage), use
`observation_window.snapshot_waits` and the **Shared window** rows in
Markdown. The report converts the common scheduling boundaries to offsets
from each runner's steady start and clips the intervals to those offsets.
It counts a successful wait if any portion falls inside. Waits ending
exactly at the start or starting at the end contribute nothing. A zero
count can mean all successful waits fell outside the common window.

For each measured runner, `max_local_clock_difference_ns` shows the
largest absolute difference between elapsed wall time and the recorded
monotonic end offset since steady start. It includes successful timed
snapshot waits and pressure commands before clipping, so both rows for
a runner show the same value. Investigate differences large enough to
move an event across a shared boundary. The value is diagnostic and
does not change the overlap verdict. A constant clock offset cancels
out, so even zero cannot prove that two hosts agreed on the time.
Check clock agreement independently before comparing hosts. The report
never combines waiting workers across runners.

A synthetic two-runner replay with 72 shared hours measured two minutes
of overlap overall for the earlier runner and one minute in the shared
window. Its pressure command ended exactly when the second runner began,
so the shared pressure overlap was zero. This measure leaves the scrape
coverage verdict unchanged. Installed workload, storage contention and
clone timing still require separate evidence.

### Require overlap when reviewing a recorded run

Use the following option when the exercise requires concurrent client
waits under storage pressure. Both commands replay recorded events.

```sh
soak-harness report --run "$RUN" --require-snapshot-pressure-overlap
soak-harness combine --run "$FIRST" --run "$SECOND" --require-snapshot-pressure-overlap --format json
```

The `run_snapshot_pressure_overlap` check requires at least two
successful snapshot waits to overlap for a positive duration during a
successful pressure command in the shared steady window. Each runner
configured for snapshot capture or snapshot restore must meet the
requirement independently. A runner without those actions contributes
no snapshot evidence. If none are configured, or the shared evidence
is missing or inconsistent, the command writes a failing verdict and
exits with status 1.

Without the option, the same measurements remain informational. Add
`--coverage-72h-max-gap` with the reviewed gap limit when the exercise
also requires sustained coverage. Neither check measures physical disk
copies. A short pilot cannot qualify a 72-hour soak.

## Offline workload planning

Run this for each tenant before reserving a continuous Linux window. Use
the expected difference between the earliest and latest **steady** starts.
The default spread is zero.

```sh
soak-harness plan --config /etc/shapebox/soak/config.json --start-spread 3m
```

The command reads only the configuration and prints JSON. Exit zero
means it calculated the plan. There is no capacity approval or installed
evidence. For runners of equal duration, nominal shared time is the
duration minus the spread, with a minimum of zero. For different
durations use the shortest duration for a conservative estimate. The
phase allowance adds one baseline sampling interval, spread, duration,
the longer worker timeout (including an extra minute for guest session
workers), drain timeout and settle. Reserve additional time for scrapes,
setup, record writes, a smoke run, review, recovery and cleanup. An
overrunning action cannot extend the scheduling window.

### Example calculations

These synthetic plans use the configuration above, varying the listed
settings. The pressure and both capture weights stay positive.

| Duration | Spread | Workers | Think time | Shared time | Phase allowance | Nominal lifecycle picks per runner |
| --- | --- | ---: | --- | --- | --- | ---: |
| 72h | 0 | 4 | 10s | 72h | 73h4m | 103,680 |
| 72h | 3m | 4 | 10s | 71h57m | 73h7m | 103,680 |
| 72h3m | 3m | 3 | 20m | 72h | 73h10m | 651 |
| 72h3m | 3m | 2 | 20m | 72h | 73h10m | 434 |

A worker can pick immediately. Divide duration by think time, round up
and multiply by the number of workers. This assumes instantaneous
actions. Execution time and idle machines change actual throughput.
`session_workers` make separate guest exec picks.

For the node [command inbox](../../internal/nodeclient/commands.go), new
assignments and [checkpoint resumes](../../internal/nodeclient/checkpoint_lifecycle.go)
share a 1,024-command limit. Check `command_inbox.status` and
`command_inbox.commands` in [node diagnostics](../operator/diagnostics.md#redacted-diagnostics-bundles)
before and after the pilot. `one_command_per_pick_plus_drain` models one
new command per lifecycle pick plus one possible drain resume per machine
slot. With eight slots, the third example gives 659. Use this scenario
for planning only. A pick may be idle, issue a guest write or trigger
a lifecycle sequence. Allow for existing records, unrelated work, every
runner sharing that node and actual placement. Use pilot measurements to
decide whether the approved load is feasible. Never clear retained
journals to make room.

Also check [guest exec admission](../../internal/machines/guest_exec.go).
The third example still has four session workers and 868 nominal session
picks. A pick does not necessarily leave a retained exec row. Admission
stops at 1,024 retained exec rows per project. Pending, unexpired exec
and file requests share limits of 64 per project, two per node and one
per start operation. Session traffic, pressure writes and canary checks
can compete on a single node even with room in the command inbox.
During the pilot, verify placement, pending counts and row retirement.

Check [snapshot budgets](#snapshot-budgets) separately. The example
allows 64 attempts per runner. Simultaneous waits under pressure require
three lifecycle workers on one runner, three machine slots and at least
two capture attempts. With only restore captures, allow two more slots
for the reserved forks. The proposed two-worker setting cannot produce
this measurement. A true `workers_and_slots_for_two_waits_with_pressure`
only indicates the configuration has those resources. Review
[measured overlap](#measuring-wait-overlap-during-the-shared-workload)
and [storage ownership](#storage-path-comparison) independently.

For stream workloads, `stream_sessions_by_row_budget` divides each
kind's row budget by its per-session reservation, rounding down.
A run can exceed one login's lifetime by rotating between sessions.
A single file session must fit inside the login with its safety margin.
The runner also checks the remaining lifetime after rotation.

## Session evidence and simultaneous leak readings

Each run with `session_workers` enabled must pass `run_guest_sessions`.
At least one short guest exec session must finish successfully during
that run's steady phase. Its negative worker ID must belong to that
run and its machine must have a harness label. Check the per-worker
activity separately when assessing concurrency.

Browser streams use positive workload worker IDs. Only a configured
kind on a labelled machine can count toward `stream_sessions` and
`run_stream_sessions`. An omitted kinds list retains the runner default
of all supported kinds. A tenant cannot supply a missing session for
another tenant. An integrity error fails replay even if the recorded
count is zero. Keep the original file if replay refuses a missing,
negative, null or repeated integrity count. An overflowing per-kind
count is marked `integrity_overflow` in JSON and shown as overflow in
the table.

For each target, simultaneous readings at the selected baseline or
final timestamp must agree on pending and running operations, active
sessions, open HTTP streams and helper process counts. These counts
must be nonnegative integers. An absent sparse series equals zero.
A conflict fails `leak_checks` in either directory order. Inspect the
original measurements before interpreting growth.

### Reconciling browser attempts during replay

Keep the original order of both JSONL files. Within each worker, a stream
result precedes its workload event, including on failure. Different workers
can finish in either order. The per-run `stream_actions` check compares
machine, kind, outcome, error category and timestamps before pooling tenants.
Its final count includes matched failures. A failed check withholds all
verified sessions for that run. Preserve both files and investigate the
first mismatch before using a latency result. Sorting or dropping rows
would invalidate the recorded manifest.

For capacity review, compare `stream_sessions` with successful attempts,
opened streams and verified steps for each kind. An older summary without
`stream_actions` can establish only aggregate consistency. Replay its
original records to verify worker identity and order.

### Browser completion gaps and snapshot restore evidence

For a browser workload, select a maximum acceptable gap before reviewing
results. Supply it with `--browser-max-gap DURATION` on `report` or
`combine`. There is no default threshold. Use the separate
`--coverage-72h-max-gap DURATION` option for the metrics scrape limit.

The browser table covers each configured kind in each stream-enabled run.
An omitted list means terminal, desktop and file. Only matched, successful
results with traffic and zero integrity failures count. The timestamps
are result completions from the shared start up to, but excluding, the
shared end. The longest gap includes both boundaries. The optional check
fails on absent coverage, a kind with no completions or a gap above the
selected limit. A tenant with streams disabled contributes no rows. Check
the planned mix against each tenant configuration separately. This measures
completion frequency. It cannot prove connection uptime or browser UX.

Every tenant with positive `mix.snapshot_restore` must pass
`run_snapshot_restores`. Look for a successful capture followed by a
successful restore to a fresh machine label on that worker. The operations
must be distinct. When state canaries are enabled, the next verification
must cover that restored machine. A capture alone cannot satisfy this check.
For versioned capacity summaries missing the check, regenerate the report
from the original evidence before using a restore workload.
