# Versioned long-running guest exec mode, 2026-11-18

Branch `t3/versioned-long-running-exec`, base
`codex/network-retention-integration` (`b8ed3dbf`). Source and tests only. No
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

`0066_guest_exec_jobs.sql`. Open PR #429 (`t3/cross-process-rate-limits`)
already uses `0065`. This branch's plan therefore goes from 64 to 66 and
**cannot apply on its own**: `migrations.apply` requires contiguous versions.
Merge #429 first; the `migrate.go` plan line and constants then need a trivial
textual merge. If #429 is renumbered or dropped, renumber this migration to the
next free contiguous number (file name, embed, plan entry, `SHA256`). All
PostgreSQL tests below ran with #429's `0065` overlaid **only inside the test
container**; it is never committed here.

## Tests

PASS_PLACEHOLDER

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
