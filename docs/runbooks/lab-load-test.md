# Multi-process load test: capacity, latency and p99 baselines (LW7, LW3)

Status: **NOT DRILLED.** Reviewed source and plan only. No load run has
happened on an installed host, and this page credits no register row. It is
the "multi-process load-test procedure" that the
[lab evidence plan](../lab-evidence-plan.md) lists as missing for **LW3**, and
the baseline half of **LW7** (OPS-02 nested-host baselines). The 72 h soak
(**LW11**) keeps its own [soak runbook](soak.md); this page produces the
measurements and the capacity proposal that LW11's concurrency and D-06 need.

## Rows

From `docs/lab-evidence-plan.md:97` (LW3), `:101` (LW7) and `:176` (LW11).

| Row | What this page gives | What stays open |
| --- | --- | --- |
| OPS-02 part (LW7: nested-host capacity, latency and p99 baselines) | the load ladder, its reports and the capacity proposal below | p99, memory growth and GC over days (LW11); reference hardware (LW18); the D-06 decision itself (human: H-SOAK) |
| SEC-28 part (LW3: request limits with several CP processes) | the shared-budget probe definition | **MISSING**: an installed layout with two control-plane processes (see below). The preview rate-limit choice stays human |
| BRW-24 (relay stress) | the source stream driver (`internal/streamdriver`), run as the soak harness's optional `stream` action ([soak runbook, browser stream sessions](soak.md#browser-stream-sessions-optional)). It drives terminal, desktop and file sessions, verifies every round trip and records latency and typed close codes. Tested only against an in-process fake gateway | an installed run; `4429 capacity` at the bound with other projects' streams continuing needs one harness process per project (below) |

## What exists

| Tool | Facts that bound its use |
| --- | --- |
| `cmd/soak-harness` (`run`, `report`, `combine`, `inventory`, `inventory-compare`, `check-config`; [soak runbook](soak.md)) | One harness process drives **one** user, project and template. Weighted actions are `create`, `stop_start`, `delete`, `snapshot`, `checkpoint_cycle`, `storage_pressure` and the optional `snapshot_restore`, `publication_restore` and `stream` (`internal/soak/config.go:63-76`, picked at `internal/soak/runner.go:553`). Limits: `workers` 1–64, `max_machines` 1–1024, `session_workers` 0–256 (`internal/soak/config.go:256-257`); `mix.create` must be positive (`internal/soak/config.go:271-272`). Each recorded step has an outcome of `success` or `failure` with an error category on failure (`internal/soak/runner.go:427-444`). It reads only the user API and the metrics listeners |
| `shapebox user user-create`, `project-create`, `member-set`, `project-quota-set`, `template-register` (`cmd/shapebox/user.go:68`) | create the tenants, as in [M3 fresh cycle D.4](m3-lab02-fresh-cycle.md#d4-users-projects-and-sessions) |
| Metrics listeners | CP `"metrics": {"listen": "127.0.0.1:9464"}`, node `"metrics_listen": "127.0.0.1:9465"` and `"metrics_filesystems"` ([soak runbook, what it needs](soak.md#what-it-needs)) |
| Alert rules and dashboards (#676, #695, #734) | `packaging/prometheus/*-alerts.yml` and `packaging/grafana/{control-plane,node-agent,backup}.json`; their drift tests prove every panel names an exported family ([observability, dashboards](../observability.md#dashboards)). No installed Grafana has rendered them. They are **not** evidence here; the harness samples are |

## What is missing

- **Several tenants in one process.** One harness is one tenant. N tenants
  are N harness processes, each with its own account, project, state and
  output directory, started together. Each harness's leak checks compare its
  own baseline with its own final sample on **shared** targets, so on their
  own they are informational. Judge the runs together with
  `soak-harness combine --run DIR --run DIR ...`
  ([soak runbook](soak.md#several-harness-processes)): it compares the
  baseline taken before any run's steady phase with the final sample taken
  after every run drained.
- **Browser streams on an installed host.** The harness's optional `stream`
  action drives terminal, desktop and file WebSockets through
  `internal/streamdriver` ([soak runbook, browser stream sessions](soak.md#browser-stream-sessions-optional)),
  but it has run only against an in-process fake gateway. Preview is not
  driven (its WebSocket belongs to the guest application). Stream
  concurrency is `workers` sessions at most per harness process, each held
  for `stream.session_duration`, so `4429 capacity` at the node or project
  bound needs enough workers and machines, and the "other projects' streams
  continue" half needs a second harness process for another project. A
  procedure that does this is **MISSING** (BRW-24 stays
  `needs-lab-evidence`).
- **Two control-plane processes.** The installer writes one CP unit. No page
  documents two CP processes on one database as a supported layout. The
  shared budgets were tested only with several limiter instances in
  containers (`docs/operator/request-limits.md:507-511`). The SEC-28 probe
  below needs a reviewed layout first: **MISSING**. Do not start a second CP
  process ad hoc. Its background loops would run twice against the install's
  database.
- **Metrics from the Mac.** The M3 forwarding account's `PermitOpen` allows
  only `127.0.0.1:18443` (route tests in
  [M3 fresh cycle D.2](m3-lab02-fresh-cycle.md#d2-route-account-and-tunnel)),
  so the Mac cannot reach `9464`/`9465`. The harness therefore runs **on
  lab02** (below). Widening `PermitOpen` would be a reviewed install change
  and is not needed.

## Prerequisites

| Item | Requirement |
| --- | --- |
| Window | LW1 passed; LW2 passed or its failures are understood (a workflow defect makes load numbers meaningless) |
| Install | Release N's install receipt shows both metrics listeners and `metrics_filesystems` set to the helper runtime, checkpoint and snapshot roots. If LW1 did not set them, adding them is a reviewed config change plus a CP and node restart. Do it before this window, not during it |
| Node age | Release N contains #632 and #633, so the soak node-age limit does not apply ([soak runbook step 3](soak.md#multi-day-soak-procedure-lab-hosts)). Without them, stop |
| Harness binary | Built from release N's commit with the pinned toolchain in a network-less container, `GOOS=linux` and `GOARCH` = lab02's `uname -m` (read in A.4). Two byte-identical builds; record the SHA-256 |
| Human inputs | None to measure. **H-SOAK** (D-06) is the owner's confirmation of the proposal this page produces; it is needed by LW11, not here |

## Conventions

The [M3 fresh cycle conventions](m3-lab02-fresh-cycle.md#conventions-for-every-phase)
apply: QGA `send` for every lab02 command, `upload.py` for files (targets
under `/opt/agents-cloud-lab/` only), and pins checked before use.

Lab02 layout (root, `0700`): `R=/opt/agents-cloud-lab/lw7-load-$DAY` holds
`soak-harness`, `ca.pem` (the install's public server CA), and per tenant
`t<k>/password` (`0600`), `t<k>/state/`, and per step and tenant
`L<s>/t<k>/config.json` with `output_directory` `$R/L<s>/t<k>/out` (the
harness writes `run.json`, `events.jsonl` and the report straight into
`output_directory`, so every step needs its own). Never print a password.

Tenant `k` config: the example in [soak runbook, configuration](soak.md#configuration)
with `origin` `https://127.0.0.1:18443`, `ca_file` `$R/ca.pem`, the tenant's
email, project and the shared template, and both targets on loopback:

```json
"targets": [
  {"name": "control-plane", "url": "http://127.0.0.1:9464/metrics"},
  {"name": "node-1", "url": "http://127.0.0.1:9465/metrics"}
],
"keep_buckets_for": [
  "shapebox_operation_step_duration_seconds",
  "shapebox_http_request_duration_seconds",
  "shapebox_node_helper_call_duration_seconds",
  "shapebox_node_vm_readiness_seconds",
  "shapebox_node_heartbeat_duration_seconds",
  "shapebox_node_helper_launch_stage_seconds"
]
```

`keep_buckets_for` repeats the defaults and adds the #734 launch-stage family,
so the report gets per-stage quantiles. Validate each config with
`soak-harness check-config --config $R/L<s>/t<k>/config.json` before the run.

## Load ladder

Read the node's allocatable capacity first (`shapebox user nodes` as admin, and
`shapebox_capacity_allocatable` in one baseline scrape). Let `M` be the
largest machine count of the fixture shape that fits. Steps, each a separate
run with new output directories:

| Step | Tenants (harness processes) | `max_machines` each | `workers` / `session_workers` each | `duration` |
| --- | --- | --- | --- | --- |
| L0 smoke | 1 | 1 | 1 / 1 | 20m |
| L1 | 1 | ⌈M/4⌉ | 2 / 2 | 30m |
| L2 | 2 | ⌈M/4⌉ | 2 / 2 | 30m |
| L3 | 4 | ⌈M/4⌉ | 2 / 2 | 30m |
| L4 (only if L3 had no capacity refusal) | 4 | ⌈M/2⌉ | 4 / 4 | 30m |

Mix for every step: `{"create": 3, "stop_start": 3, "delete": 2, "snapshot": 1, "checkpoint_cycle": 2, "storage_pressure": 2}` (the soak default).

Start every harness of one step within 5 s of the others, each as a transient
unit so it survives a dropped QGA call and Mac sleep:

```bash
systemd-run --unit=ac-lw7-L<s>-t<k> --property=MemoryMax=512M --property=TasksMax=256 \
  /opt/agents-cloud-lab/lw7-load-$DAY/soak-harness run --config /opt/agents-cloud-lab/lw7-load-$DAY/L<s>/t<k>/config.json
```

Wait for every unit to exit (`systemctl show -p ActiveState,ExecMainStatus`:
0 PASS, 1 FAIL with a report, 2 usage or execution error). Then run
`soak-harness report --run $R/L<s>/t<k>/out` and `--format json` for each.
Between steps, run `observe-settled.sh` and confirm zero machines, zero holds
and no VMM.

## What to measure

From each `report.json`. The families are the CP and node exports listed in
[observability](../observability.md#control-plane) and the #734 helper rows.

| Measurement | Source |
| --- | --- |
| Client latency p50/p90/p99/max per action | report "client-observed action latency" and the [private latency check](#private-latency-check) for lifecycle p95 and p99 |
| CP route-class latency | `shapebox_http_request_duration_seconds` by `route_class` (`docs/observability.md:76`) |
| Operation step latency (`queue`, `execute`, `total`) per `op_class` | `shapebox_operation_step_duration_seconds` (`docs/observability.md:94`) |
| Helper call latency per call | `shapebox_node_helper_call_duration_seconds` (`docs/observability.md:247`) |
| Launch stages (start, resume) | `shapebox_node_helper_launch_stage_seconds` and `…_failures_total` (`docs/observability.md:259-260`) |
| VM readiness | `shapebox_node_vm_readiness_seconds` |
| Capacity peaks | reserved machines, vCPU, memory and disk against allocatable; peak running machines, holds and sessions; minimum free bytes per node volume |
| Process cost | RSS, heap, goroutines, open fds, `shapebox_go_gc_pause_p99_seconds` for CP and node; helper cgroup pids and memory; `shapebox_node_helper_open_fds` |
| Relay traffic | `shapebox_node_relay_bytes_total`, `shapebox_node_relay_connections` (zero unless real streams ran) |
| Refusals | failure categories per action; `429` and `no_capacity` answers |
| Alerts | evaluate the rule files against the samples offline is **MISSING**; record instead every sample where an alert expression's input crossed its threshold, by reading the rule file |

## Stop conditions

- Any harness exits 2.
- `helper_oom_kills` or `host_oom_kills` above zero (that is LW7's OOM drill,
  not a load result).
- A machine reaches `recovery_required` or `resume_refused`. Do not run the
  next step. The harness's drain will still try to resume and delete it
  (`internal/soak/runner.go:918-943`); record the drain's answer, and
  diagnose whatever remains with
  [checkpoint resume diagnostics](checkpoint-resume-diagnostics.md). The
  load ladder does not set `preserve_on_failure`, so it does not preserve
  failed machines; a failure that must be preserved belongs in a gate that
  sets it (D100) or has its own driver.
- `drain_complete` fails. Clean up through the typed path before any next
  step.
- Node `Validating`, a boot ID change, or an unequal parent comparison.
- Free bytes on any node volume below 10 GiB.

The first step where `action_failure_ratio` exceeds its tolerance, or a
capacity refusal appears, ends the ladder. The previous step is the measured
capacity point.

## SEC-28 shared-budget probe (blocked: needs a reviewed layout)

Once a reviewed layout for two CP processes exists, the probe is: from two
processes, with one ordinary account, issue terminal tickets above the
`ticket_issue` burst (default 60, refill 1/s;
[request limits, shared budgets](../operator/request-limits.md#shared-budgets)).
It passes when the total admitted across both processes is at most
`60 + elapsed_seconds`, each refusal is
`429 {"error":"rate_limited","scope":"user"}` with `Retry-After`, and no
`shared_request_limit … outcome=fail_closed` log line appears while the
database is healthy. Repeat for `project_mutation` (burst 30, 0.5/s) and for
`login_address` with a wrong password (the `429 try_later` answer).

## Teardown

Each harness drains what it created. Then, as admin: delete each tenant's
leftover machines and snapshots, `user-disable` each tenant account, and
remove `$R` after copying the run directories to the Mac evidence directory
(`$TOOLS/lw7-load-$DAY/`). `observe-settled.sh` shows zero machines, holds and
VMMs. The parent comparison is equal.

## Evidence and report

Private (never in Git): every `events.jsonl` (it holds operation IDs), the
configs without passwords, and the unit status outputs. In Git:
`docs/reports/lw7-load-baselines-<DAY>.md` with each step's sanitized
`report.md`, the harness SHA-256, release N's commit, host facts (vCPU,
memory, filesystem, nested VM) and the proposal below.

### Private latency check

The [soak report](../../internal/soak/report.go) records p90 and p99.
Neither establishes p95. For each tenant and step, run the
[offline check](../../scripts/lab/capacity-latency/main.go) on a private,
unchanging copy of its output directory using the matching source revision.
For example, from the checkout with the Go toolchain and modules cached,

```bash
GOPROXY=off GOTOOLCHAIN=local go run ./scripts/lab/capacity-latency \
  --run "$TOOLS/lw7-load-$DAY/L2/t1/out"
```

The check verifies the version 1 recording manifest against the event,
sample and stream files. It compares the recomputed action and latency
summaries, steady duration and phase counts with `report.json`. Keep
the original numeric spellings in the report. The comparison ignores
object field order and whitespace. Event durations must be present
even for zero seconds. A null sample value or duplicate JSON key
invalidates the row. Each configured target needs a successful steady
scrape. The selected control plane needs ordered observations within
the recorded phase windows.
A lifecycle action must finish in the steady phase and its duration
cannot exceed that phase. Preserve the original receipts privately.
The output contains counts and seconds for fixed action and route names.
Record it under the step and tenant in the report. Never publish raw
events, operation IDs or scrape payloads. A matching manifest detects
changed files only if the corresponding `run.json` is trusted.

- Client ranks use sorted successful create, suspend and resume events,
  at positions ⌈0.95 n⌉ and ⌈0.99 n⌉. Zero successes give null percentiles.
- HTTP ranks use cumulative bucket deltas from the first successful
  baseline to the last successful final scrape of `control-plane`
  (override with `--control-plane-target`). Every successful scrape of
  that target must use the [reviewed route classes](../../cmd/control-plane/metrics.go)
  and bucket boundaries. An extra label, unexpected bucket, missing
  bucket, reset or inconsistent interval blocks the appendix even if
  the first and last scrapes agree. The sum must
  remain unchanged with zero new requests. For each scrape interval
  the new observations in each bucket bound the total duration, with
  allowance for floating-point rounding. Overflow has no upper bound. A null HTTP rank
  means it fell in `+Inf`. The [last finite bucket](../../internal/metrics/http.go)
  is 30 s. The summary writes 30 s for both that bucket and overflow.
- Keep tenant windows separate. They can overlap on the same CP.
  Do not sum their request counts or average percentiles. Review the
  worst observed tenant at each percentile with its sample count.
  An incomplete appendix leaves evidence outstanding. The check neither
  judges the load step nor establishes a D-06 target.

## Capacity proposal ("you generate, I confirm")

The decisions brief sets the method for D-06: the coordinator measures on
lab02 and proposes, and the owner confirms (`docs/decisions-brief.md:154`). The
brief gives no format, so the report ends with this table. The owner answers
each row `confirm` or a changed value; until then nothing is a supported
limit.

| Item | Measured (step, value) | Proposed | Margin rule | Owner answer |
| --- | --- | --- | --- | --- |
| Machines per node, fixture shape | last passing step's peak running machines | 75 % of the measured capacity point | headroom for checkpoint resume copies and staging | |
| Concurrent tenants per node | last passing step's tenant count | that count | — | |
| Lifecycle latency SLO (create to running, p99) | client p99 at the proposed load | measured p99 × 2, rounded up | nested-VM numbers are not reference hardware | |
| Suspend and resume latency (p99) | client p99 of the `suspend` and `resume` events (a `checkpoint_cycle` pick records those two, `internal/soak/runner.go:686-697`) | measured × 2 | as above | |
| CP API p99 per route class | server-side p99 | measured × 2 for finite upper bounds | a 30 s summary leaves the proposal blank pending the private latency check | |
| CP and node RSS at the proposed load | peak | alert at 1.5 × peak | — | |
| `gc_pause_p99` | highest final value per target across tenants | the soak tolerance if at or below it | the report does not retain a worst sample | |
| Soak concurrency for LW11 | — | the proposed tenants and machines, `workers` 2 each | the 72 h run must stay under capacity | |

Every value carries its source (step and report file) and the statement that
it is a single nested-VM host with a test signing key, not reference hardware
(OPS-02's LW18 part).

Generate the table from the receipts instead of by hand. Copy the run root to
the Mac evidence directory (Teardown), then run:

```bash
python3 scripts/lab/capacity_proposal.py --run-root "$TOOLS/lw7-load-$DAY" \
  --output "$TOOLS/lw7-load-$DAY/proposal.md"
```

It reads only each `L<s>/t<k>/out/run.json` and `report.json`, never
`events.jsonl`. It picks the capacity point by the rule in
[stop conditions](#stop-conditions), where a capacity refusal is an
`api_no_capacity` event error. A failed check counts against a step, except
a shared-target check (leaks, reservations, holds, process counts, disk free,
GC pause) of a harness that did not finish last: that one is informational, as
"What is missing" says, and is listed in the notes. It fills one row per route
class, per RSS target and per GC target, and splits the LW11 `max_machines` so
that the tenants' sum never exceeds the machine proposal. It adds the
statement above. Exit 0 means a proposal was produced. Exit 1 means no step
passed, so there is no proposal. Exit 2 means the receipts are missing or
inconsistent (mismatched or duplicate run IDs, duplicate step numbers, or a
missing start or finish time, where Go's zero time `0001-01-01T00:00:00Z`
counts as missing). For version 1 recordings, it checks the manifest
structure, report timestamps and `recorded_run` verdict against the run
ID. A failed verdict ends the ladder. A passing one also needs a matching
steady duration and positive integer counts for reported HTTP percentiles.
At the proposed step, version 1 control-plane HTTP p50, p90 and p99 must
follow the [histogram buckets and ranks](../reports/s34-http-ranks-2026-12-14.md).
Quantiles at the same rank must report the same bucket.
For a passing multi-tenant step with any version 1 recording, the earliest
drain must follow the latest steady start across all tenants. Missing or
disjoint phase times give exit 2. Read the shared steady time beside the
tenant count and check the workload over that interval before accepting
the result. Older steps with no versioned receipts omit this measurement.
The [summary checks](../reports/s34-recording-accounting-2026-12-14.md)
also reconcile phase, action and stream session totals with the manifest,
verify failure counts by category and check action percentile ranks.
Read the success and attempt counts beside each client p99 and the
observation count beside each HTTP p99. Each count covers the tenant
whose percentile appears in that row. Below 100 successes the harness
reports the slowest successful action as p99.
Only the private latency check reads and verifies the underlying records.
A step whose harness exited 2 before it finished therefore
also gives exit 2. An OOM kill or an incomplete drain already fails the
report. The other stop conditions are not in the reports: node `Validating`, a
boot ID change, an unequal parent comparison, and free bytes below 10 GiB.
Check those from the window log before you use the table.
Its tests use synthetic fixture receipts (`scripts/lab/capacity_proposal_test.py`).
The [supported-capacity page](../operator/supported-capacity.md) takes the
confirmed values.

### Checking each tenant's workload

For version 1 recordings with a passing `recorded_run`, keep both
`mix.checkpoint_cycle` and `mix.storage_pressure` in `run.json`, including
zero weights. A positive weight requires exactly one corresponding
`run_checkpoint_cycles` or `run_storage_pressure` verdict in that tenant's
`report.json`. A disabled action has no such verdict. Each count must fit
the successful action totals.

For positive `session_workers`, require one `run_guest_sessions` verdict
for the tenant. Passing requires steady guest sessions. Their count cannot
exceed successful `session` actions. Browser streams and ordinary commands
do not qualify. Disabled session workers produce no session actions.

When `snapshot_budget` is set, require one `run_snapshot_budget` verdict.
Count every `snapshot_create`, including refusals and uncertain outcomes.
The count must match `snapshot_attempts` and fit the budget to pass.
Zero attempts can pass this check. See the [reader comparison](../reports/s34-recording-accounting-2026-12-14.md#session-and-snapshot-checks-on-26-december).

With `state_canary` enabled, require a `run_canary_verifications` verdict
even when checkpoint cycles are disabled. The count must cover every
verified checkpoint cycle. Stop/start and snapshot restore checks can
raise the total. It cannot exceed successful `canary_verify` actions.

A positive `mix.publication_restore` requires `run_publication_restores`.
The harness can omit a zero weight. Passing requires at least one attempt
and verification of every attempt. One unverified restore fails the run
even when the verified count is positive.

For version 1, retain the process verdict for every target. Compare
the resident memory peak with both endpoints and the final garbage
collection pause with the recorded tolerance. Go omits the final value
when the pause is zero. Keep the check itself. Review the running
machine count on every successful control-plane scrape and investigate
any extra labels before using the peak for a proposal.

A failed verdict stops the ladder even if another tenant passes. Missing,
skipped, duplicate or contradictory evidence gives exit 2. If a version 1
report predates these checks, regenerate it from that tenant's original
private recording using the current `soak-harness report`. Preserve the
original evidence. The proposal reader still accepts historical unversioned
summaries. See the [local workload checks](../reports/s34-recording-accounting-2026-12-14.md#workload-verdicts-on-15-december).
