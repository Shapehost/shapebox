# Versioned long-running guest exec mode, 2026-11-18

Branch `t3/versioned-long-running-exec`, base
`codex/network-retention-integration` (`00e4a1d7`; work started at `b8ed3dbf`). Source and tests only. No
lab access, no image rebuild, no deployment.

## Problem

The guest exec is bounded to 30 s in three places: `guestexec.Command.Validate`,
the guest agent's `validateExec`, and the host runtime deadline. A real package
install in the M3 workflow took 29.8 s (step 3, run 3). PR #409 worked around
this in the lab runner only, with a detached `systemd-run` unit polled by short
execs. Users had no supported way to run a longer command.

## Design

A job is started once, then observed and optionally canceled through short,
independent requests on every hop:

```
vmctl/userclient ──HTTPS──▶ control plane (machine_exec_jobs, desired state)
                                 ▲  next / authorize(action) / report   (node mTLS, pull)
                              node agent  (RunExecJobWorker, every 2 s, stateless)
                                 │  /v1/linux-runtime/exec-job {action, command, grant}
                              local helper (hostruntime.ExecJob, root-owned one-shot start journal)
                                 │  vsock: v1 ready → v2 exec_job_start|status|cancel
                              guest agent job manager (process group, tails, hard runtime)
```

* **Contract** (`internal/guestexecjob`): `Command` is domain-separated from
  `guestexec.Command` (`kind: "guest_exec_job"`), so the two hashes can never
  collide. It also defines `Observation` (bound to the command hash, state
  invariants, truncation consistency), the states and error codes, and every
  limit.
* **Grants** (`internal/executiongrant/exec_job.go`): three new scopes,
  `linux_guest_exec_job_{start,observe,cancel}`, bound to the job ID and
  command hash. They are mutually non-interchangeable and are not accepted by
  the 30 s exec, and the reverse also holds.
* **Guest** (`internal/guestprotocol/exec_job_linux.go`): the v1 `ready`
  advertises `protocol-v2` and `exec-job-v1`. Version-2 frames carry job ops
  only, bound to the listener's agent epoch. Jobs belong to the listener's work
  lifetime, not to a connection. Start is idempotent by job ID and payload hash.
  Each stream keeps a ring-buffer tail with total counters and a `truncated`
  flag. The hard runtime is a SIGKILL to the process group. Cancel is SIGTERM,
  then SIGKILL after 2 s. Agent shutdown kills and reaps every job. Limits: 4
  running, 32 records, finished records kept 1 h. V1 frames are unchanged byte
  for byte; a v1 frame carrying `exec_job` is refused.
* **Helper** (`internal/hostruntime/guest_exec_job.go`,
  `internal/localhelper/runtime_exec_job.go`): verifies the scoped grant twice
  (around the live runtime check), the node generation and the running
  incarnation. Negotiation is explicit: without both capabilities nothing more
  is sent, and a start becomes the typed refusal `rejected/unsupported_by_guest`.
  There is no fallback to the 30 s exec. Before the start frame is sent, an
  exclusive root-owned intent (`guest-exec-jobs/<id>.json`, with the agent
  epoch) is written. Any later start for that job is answered by observing it,
  so a node retry, a replayed grant or a helper restart cannot start a second
  process. An epoch change becomes `lost/guest_agent_restarted`, and a
  forgotten job becomes `unknown/job_not_found`. Job calls have their own helper
  gate (4 slots), so polling never takes bounded-exec or lifecycle slots.
  Lifecycle cancellation (`cancelGuestExec`) cancels in-flight job calls.
* **Control plane** (`internal/machines/guest_exec_job.go`, migration 0066):
  admission repeats the bounded-exec authority. That means write membership, the
  current running incarnation on a ready qualified node, no raw Android access,
  and the configured maximum runtime. Caps: 2 active jobs per machine, 16 per
  node, 1024 rows per project. A start grant needs the requester's membership,
  a pending job and no cancel request, and records `start_authorized_at`.
  Observe and cancel grants need only the node and the job's current
  incarnation. Reports move only forward. Terminal states are final, and the
  private command is dropped once a job is final. A cancel before any start
  grant is final at once; otherwise the node delivers it. If the helper's
  journal proves the start was never sent, a pending canceled job becomes
  `canceled`. Some states are derived at read time: `lost/machine_stopped`
  (incarnation gone), `unknown/start_unconfirmed` and
  `unknown/observation_lost`.
* **Node agent** (`internal/nodeclient/exec_job.go`): stateless. The control
  plane holds desired state and the helper journal makes start one-shot. A
  failure in one job never blocks the others or slows the poll. As a host-side
  backstop, a job observed running past its runtime plus slack is canceled.
* **API and CLI**: `POST/GET …/exec-jobs[/{id}[/cancel]]`; `vmctl user
  exec-job-start|status|cancel|wait`.

### Semantics across events

| Event | Effect on a job |
| --- | --- |
| Relay reconnect, node-agent restart, node certificate rotation (cf. #407) | None. Each hop is an independent short request; each node request snapshots the current TLS identity (`execPost`). |
| Helper restart | None. The journal makes a retried start an observation. |
| Guest agent restart or guest reboot | Job `lost` (`guest_agent_restarted`): epoch mismatch, or a v1-only agent after a downgrade. |
| VM stop | Stop admission ends active jobs `lost` (`machine_stopped`). |
| Machine delete (any path) | `lost` (`machine_deleted`). Every retained command and output of the machine is dropped by the 0066 trigger on `machines.desired_state → 'deleted'`. |
| Suspend / checkpoint | **Refused** (`409 exec_job_active`) while a job may run. Idle and max-runtime suspension wait. The window is bounded by the job deadline. |
| Reboot fence | Rows are frozen by their own trigger. The reboot recovery inventory accepts the job journal family as typed `intent` nodes (`inspectGuestExecJobs`). |

### Authorization, limits, audit

* Authorization is the same as bounded exec. Viewers, non-members, unknown or
  foreign projects, machines and job IDs all answer `403 unauthorized` (#406).
  All three new browser routes are rows in the authorization matrix.
* Request limits (#388): browser routes are charged before database work.
  Node routes are classified by `isMachineRoute` and use the per-node bucket.
* Body bounds: the private 64 KiB strict exec envelope. The encoded command is
  at most 32 KiB, helper requests 64 KiB, guest frames 64 KiB. Each output tail
  is at most 8 KiB.
* Log correlation (#335): request logs carry the job ID as `operation_id` and
  the machine (`exec_job.start|status|cancel|authorize_*|report`). The node
  agent's `exec_job` helper call carries the job ID to the helper. New metric
  labels: `exec_job_private_purge` loop, `exec_job` worker and helper call.
* Configuration: `exec_job_max_runtime_seconds` (0 means 3600; allowed
  60–21600).

## Migration number

`0066_guest_exec_jobs.sql`. While this work was in progress, `0065` belonged to
open PR #429 (`shared_request_limits`). #429 has since merged into the base
(`8b5a4e9b`), and this branch is rebased on `00e4a1d7`, so the plan is
contiguous (…, 64, 65, 66). Before pushing, the remote branches were checked:
no other branch uses `0066`. The migration adds `machine_exec_jobs`, its own
reboot-fence trigger, and an `AFTER UPDATE OF desired_state` trigger on
`machines` that ends jobs and drops private payloads when a machine is deleted.

## Tests

All runs used `golang:1.27.3` (linux/arm64 Colima VM, root) with the source
streamed in, and a tmpfs `postgres:16.15`, on the rebased tree (`00e4a1d7` +
this change, no overlay).

| Run | Result |
| --- | --- |
| `go build ./...`, `go vet ./...` (and `-tags integration` for machines/httpapi/migrations), `gofmt -l` on changed files | clean |
| `go test -p 1 ./...` (unit) | all packages pass except `internal/hostruntime`. Its 124 failures have exactly the same test names as the base tree `b8ed3dbf` run in the same container. They are environmental: cgroup delegation, `operation not supported` on the container filesystem, root-owned namespaces. None is new. A re-run of the new base `00e4a1d7` was stopped when the lab gate closed |
| `go test -p 1 -tags integration` for migrations, machines, httpapi, control-plane, node-agent, nodeclient, userclient, localhelper, guestexecjob, executiongrant, guestprotocol, config | pass |
| `cmd/vmctl -tags integration` | 3 pre-existing environment-gated failures: the OIDC, local recovery and diagnostics tests need a loopback DB named `agents_cloud_test`. They are unrelated to this change; the unit tests and the new job command tests pass |
| `-race` on every job test (guestprotocol, hostruntime, nodeclient, localhelper, userclient, httpapi, vmctl) | pass |

New tests:

* `guestexecjob`: command and observation invariants, domain separation from
  `guestexec.Command`, configured maximum, and the bounded exec still refusing
  45 s.
* `executiongrant`: the three scopes are distinct, bound, expire, and are not
  accepted by the 30 s exec (and the reverse).
* `guestprotocol` (real agent code over TCP, root): negotiation and the golden
  v1 exec encoding; old-guest refusal (legacy handler plus a strict v1 decoder);
  a 45 s job beyond the bounded-exec cap that survives fresh connections;
  idempotent replay and conflict; tail truncation with counters; cancel with
  SIGTERM (marker) and with SIGKILL after the grace; hard-runtime kill (300 ms,
  test-shortened minimum); concurrency cap, eviction and start failure; agent
  shutdown reaping; the v1 job-payload guard.
* `hostruntime` (fake vsock guest; the old guest is the real legacy handler):
  no job frame and no fallback to a v1-only guest; one-shot start across
  retries and a helper restart (reconnect); epoch change and downgrade become
  `lost`; a forgotten job becomes `unknown`; scope, foreign-signer,
  stale-incarnation, expiry, tampered-status and oversize-tail refusals;
  lifecycle cancellation of an in-flight call; reboot-inventory acceptance and
  corruption refusal of the job journal.
* `localhelper`: per-action grant scope, generation, node, unknown-field and
  privacy checks on `/v1/linux-runtime/exec-job`.
* `machines` (PostgreSQL): admission authority (viewer, non-member, admin,
  unknown or foreign project, machine or job → `ErrUnauthorized`), replay,
  conflict, configured maximum, per-machine cap; node next, authorize and
  report flow, monotonic observations, terminal finality, foreign node; cancel
  before and after a start grant; typed old-guest refusal; suspend refused
  while active; stop and delete (generic and a direct `desired_state='deleted'`
  path) cleanup; purge and derived `observation_lost`.
* `httpapi`: route shape, 64 KiB strict bodies and method refusals before any
  store call; browser and per-node rate limiting of job routes; three new rows
  in the authorization matrix (integration probes pass).
* `nodeclient`: start → observe → cancel against a fake CP with a lost report
  reply and an agent restart (one start only); unauthorized start reported
  without calling the helper; one broken job isolated; runtime-overrun
  backstop cancel; foreign-node work refused.
* `userclient`, `vmctl`: stable request identity across a lost reply without
  persisting private input or output; wait and cancel; flag validation.

**Revert sensitivity.** Eighteen targeted mutations were each applied alone and
run against their tests. All 18 were detected: negotiation skipped, start
resent after intent, epoch not checked, guest runtime kill removed, ring keeps
head, cancel without SIGTERM, v1 job payload accepted, suspend not refused,
admission without membership, machine cap removed, report before grant,
stop keeps jobs, delete keeps output, node does not report an unauthorized
start, node job routes unlimited, job grant usable by bounded exec, helper
accepts any scope, reboot inventory ignores job binding.

## Compatibility and rebuilds (not done here)

The current rootfs guest agent `57bd6854…` (source `c6c46dd7`) refuses jobs.
For each start, the helper records the typed refusal
`rejected/unsupported_by_guest` after the v1 `ready`, and nothing else is sent.
To enable jobs, rebuild the static `guest-agent`, then the Linux rootfs with
`scripts/lab/build-linux-rootfs.sh` (each variant in use) and the desktop
rootfs with `scripts/lab/build-desktop-rootfs.sh`. Register new artifact
policies and qualify nodes. Update the M3 installer pins in
`scripts/lab/m3_lab02_install.py`, and upgrade the control plane (migration
0066), the node agent with its helper, and `vmctl`. The Android rootfs is not
needed, because raw exec and jobs are refused for Android runtimes. See
[the operator page](../operator/guest-exec-jobs.md#compatibility-and-rebuilds).

## Not done / residual risk

* No lab qualification and no real microVM run. The guest tests run the real
  agent code over TCP in a Linux container as root. The helper tests use a fake
  vsock guest, plus the real legacy handler as the old guest.
* No output streaming or full-output download. A tenant process that leaves
  its process group can outlive cancellation or the runtime kill (no per-job
  cgroup).
* The M3 runner keeps the `systemd-run` workaround until a rebuilt image is
  qualified.
* `docs/implementation-tracker.md` is not edited (per instructions).

## Independent review fixes (2026-11-18)

An independent adversarial review found four defects. Each is fixed on this
branch with a test that fails when its fix is reverted.

| Defect | Fix | Test |
| --- | --- | --- |
| The 1024-row project cap counted every job row ever admitted, and job rows are never deleted. After 1024 jobs a project could never start another. | Only rows inside their private retention window count. Older rows keep metadata and their request key, so an exact retry still replays its job and never starts a second one. | `TestExecJobProjectCapCountsOnlyRetainedRows` |
| The node reports `rejected/unauthorized` when a start authorization is denied. If an earlier start grant existed (its helper reply lost), that start may run in the guest, but the report made the job final and untracked. | Once a start grant exists, the control plane refuses that refusal (`409`). The job stays active and is observed after its start command expires. | `TestExecJobLateUnauthorizedRefusalKeepsGrantedJobActive` |
| A helper cancel or observe that arrived while a start of the same job was still in flight (before its intent was written) answered `job_not_found`. The control plane then finalized the cancel as "never started" while the start went on to launch the job. | The helper marks starts in flight. Every concurrent call for that job gets `ErrBusy` (helper `409`) and the node retries next poll. | `TestGuestJobCallsDuringInFlightStartAreBusy` |
| The private purge stored `unknown/observation_lost` for a job whose incarnation was gone, although it had been shown as `lost/machine_stopped`. | The purge stores the same outcome `scanExecJob` derived (`lost/machine_stopped`, `unknown/start_unconfirmed` or `unknown/observation_lost`). | `TestExecJobPurgeKeepsDerivedOutcome` |

Added coverage: `TestV1FramesKeepPreJobEncoding` pins the version-1 request and
response bytes. It needs no root, and it passes unchanged on the pre-job base
`00e4a1d7`. `TestExecJobRebootFenceFreezesRowsAndPurgeSkipsThem` checks that
a fenced machine's job rows refuse writes and that the purge skips them
without failing the batch.

Residual, not changed: helper start intents of a deleted machine stay on disk
until they expire on a later job call. There are at most 256 per machine, and
they hold no command or output. A guest agent crash kills jobs, including
`setsid` escapes, through the unit's default systemd `KillMode=control-group`.
Job start, like the bounded exec, is not a `project_mutation` in the shared
limiter. Admission is bounded by the per-machine and per-node active caps.
