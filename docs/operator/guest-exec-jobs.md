# Long-running guest exec jobs

Status: DRAFT. Source-complete on this branch; **not lab qualified**. It needs
a rootfs rebuilt with the new guest agent (see [Compatibility](#compatibility-and-rebuilds)).
Until then every job on an existing machine ends `rejected`
(`unsupported_by_guest`).

The bounded guest exec (`shapebox user exec`, `POST …/exec`) still stops a command
after 30 seconds. A long-running job is a separate, versioned mode for commands
that need longer, such as a package install. You start a job, get its ID, poll
its status and output tail, and can cancel it. The 30-second exec is unchanged.

## CLI usage

Every command takes the usual user flags: `--origin`, `--state-dir`, `--ca-file`
and `--dev-loopback`, plus `--project` and `--machine`.

```sh
# Start. Pass the private JSON on stdin (never as arguments). --request names
# the local request; reuse it to retry exactly the same start.
shapebox user exec-job-start --project P --machine M --request install-hello \
  --command-stdin < job.json
shapebox user exec-job-start … --command-stdin --wait --timeout 45m < job.json

shapebox user exec-job-status --project P --machine M --job JOB_ID
shapebox user exec-job-wait   --project P --machine M --job JOB_ID --timeout 2h
shapebox user exec-job-cancel --project P --machine M --job JOB_ID
```

`job.json` is a strict JSON object. Unknown fields are refused.

```json
{
  "argv": ["/usr/bin/apt-get", "install", "-y", "hello"],
  "env": ["DEBIAN_FRONTEND=noninteractive", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"],
  "cwd": "/",
  "max_runtime_ms": 1800000,
  "tail_bytes": 4096
}
```

| Field | Rule | CLI default |
| --- | --- | --- |
| `argv` | 1–64 entries, `argv[0]` absolute, no NUL, ≤4096 bytes each. No shell; call one explicitly. | required |
| `env` | ≤64 `NAME=value` entries, unique names. Empty means empty: nothing is inherited. | `[]` |
| `cwd` | absolute path | `/` |
| `max_runtime_ms` | 1000 to the configured maximum (default 1 h, at most 6 h) | 600000 |
| `tail_bytes` | 1–8192. The bytes kept per stream (stdout and stderr each). | 4096 |

The command runs as guest root (uid/gid 0, no supplementary groups), the same
identity as the bounded exec. `--timeout` bounds only the CLI's own wait, at
most 7 h. When it expires the job keeps running, and `exec-job-wait` can resume.

## HTTP API

| Method and path | Body | Answer |
| --- | --- | --- |
| `POST /v1/projects/{p}/machines/{m}/exec-jobs` | `{"key":…, argv, env, cwd, max_runtime_ms, tail_bytes}` | 202 `{"job":record,"replayed":bool}` |
| `GET /v1/projects/{p}/machines/{m}/exec-jobs/{id}` | none | 200 record |
| `POST /v1/projects/{p}/machines/{m}/exec-jobs/{id}/cancel` | `{}` | 202 record |

A record holds `id`, `state`, `error_code`, `cancel_requested`,
`max_runtime_ms`, `issued_at`, `expires_at`, `private_until`, `observed_at`,
`finished_at` and `observation`. The observation holds `exit_code`, the base64
`stdout`/`stderr` tails, `stdout_bytes`/`stderr_bytes` totals, `truncated`
and `elapsed_ms`.

* **Authorization** is the same as for the bounded exec: project write
  membership. A viewer, a non-member, an unknown or foreign project, a
  machine the job does not belong to, and an unknown job ID all get the same
  `403 unauthorized`.
* **Body bounds**: the private exec envelope applies. Bodies are at most 64 KiB,
  strict JSON, with no unknown fields or trailing data (`400 invalid_request`).
  The encoded command is at most 32 KiB.
* **Request limits**: every route is charged by the general request limiter
  before any database work, like every other route. Node job routes use the
  per-node bucket. See [request limits](request-limits.md).
* **Idempotency**: the same `key` with the same input returns the same job
  (`replayed: true`). The same key with different input gets `409 conflict`.
* **Log correlation**: the request log annotates each request with the job ID
  as `operation_id` and the machine. The node agent's `exec_job` helper call
  carries the same ID to the helper (`X-Agents-Cloud-Operation`).

## States

| State | Meaning |
| --- | --- |
| `pending` | Admitted, not yet started by the node. |
| `running` | Started in the guest. `observation` is refreshed about every 2 s. |
| `exited` | The process exited. `exit_code` is 0–255; a signal nobody requested reports 128+signal. |
| `canceled` | Canceled on request. SIGTERM goes to the process group, then SIGKILL after 2 s. A job canceled before any start grant never ran. |
| `timed_out` | Killed (SIGKILL to the process group) at `max_runtime_ms`. |
| `start_failed` | The guest could not start the program, for example a missing binary. |
| `rejected` | Never started: `unsupported_by_guest`, `unauthorized`, `runtime_unavailable`, `guest_busy`, `invalid_command`. |
| `lost` | `machine_stopped`, `machine_deleted` or `guest_agent_restarted`. |
| `unknown` | The outcome cannot be known: `job_not_found`, `outcome_unknown`, `observation_lost`, `start_unconfirmed`. |

Output is a bounded tail per stream. `truncated` is true when either stream
produced more bytes than `tail_bytes`; the totals show how many. There is no
streaming or full-output retrieval. Write large output to a file in the guest
and fetch it with the file commands.

## Limits

| Limit | Value | Source |
| --- | --- | --- |
| Maximum runtime | configured `exec_job_max_runtime_seconds`, default 3600, allowed 60–21600 | `internal/config/config.go`, `guestexecjob.MaxRuntimeCeiling` |
| Active jobs per machine | 2 | `guestexecjob.MaxActivePerMachine` (`409 exec_job_limit`) |
| Active jobs per node | 16 | `guestexecjob.MaxActivePerNode` |
| Job rows per project inside their private retention window | 1024 | `guestexecjob.MaxRetainedPerProject` (`409 quota_exceeded`). Older rows keep only metadata and their request key, so an exact retry still replays its job; they do not count. |
| Guest table | 4 running, 32 records, finished records kept 1 h | `guestexecjob.Guest*` |
| Start window | 5 min after admission | `guestexecjob.CommandLifetime` |
| Private retention | command and output kept until admission + 5 min + `max_runtime_ms` + 32 s + 1 h; the command is dropped as soon as the job is final | `guestexecjob.Command.PrivateUntil` |

The control plane purges private payloads every 30 s. The
`exec_job_private_purge` background-loop metric tracks this purge.

## Stop, delete, suspend, checkpoint, reconnects

* **Stop**: admitting a stop ends the machine's active jobs as `lost`
  (`machine_stopped`). The guest processes die with the VM.
* **Delete**: active jobs end as `lost` (`machine_deleted`), and every retained
  job command and output of the machine is dropped at once. A database trigger
  from migration 0066 does this, so every path that deletes a machine is
  covered: generic delete, checkpoint delete, transition or ordinary-resume
  cleanup, and publication restore abort.
* **Suspend and checkpoint are refused** (`409 exec_job_active`) while a job of
  the current incarnation may still run. The same applies to idle and
  max-runtime suspension: they wait until the job ends, and the job's own
  runtime bounds that wait. Cancel the job, or wait for it, then suspend.
  Freezing a job into a checkpoint is not supported. Its runtime bound,
  host-side journal and agent epoch would not survive a restore.
* **Relay reconnect, node-agent restart, node certificate rotation, helper
  restart**: these do not affect a job. A job lives in the guest agent, tied
  to the agent's lifetime, not to any connection. Every CP→node, node→helper
  and helper→guest exchange is a short request; the next poll resumes.
  The helper writes a root-owned one-shot start journal
  (`<workspace>/guest-exec-jobs/<id>.json`) **before** it sends a start. A
  retried or replayed start is then always answered by an observation, never
  by a second process.
* **Guest agent restart or guest reboot**: jobs are lost. The agent epoch
  changes, and the next observation reports `lost`
  (`guest_agent_restarted`).
* **Reboot fence**: rows of a reboot-fenced machine are frozen by their own
  fence trigger (migration 0066). A fenced machine's jobs show as `lost`.
  Like the rest of its fenced history, their private command and output are
  kept: the private purge skips fenced machines until a typed recovery
  action handles them.
* **Purge**: when private retention ends, a job that never reported a final
  state is stored with the outcome it was already shown with (`lost`
  `machine_stopped` when its incarnation is gone, `unknown`
  `start_unconfirmed` when no start grant was issued, otherwise `unknown`
  `observation_lost`).

## Compatibility and rebuilds

Job support is negotiated explicitly. Before every job action, the helper sends
the version-1 `ready` request. Unless the guest lists both `protocol-v2` and
`exec-job-v1`, the helper sends nothing more. A start ends `rejected`
(`unsupported_by_guest`). It never falls back to the 30-second exec. The
current rootfs agent (`57bd6854…`, source `c6c46dd7`) advertises neither, so
**every existing image refuses jobs** until it is rebuilt. If a v1-only agent
ever got a version-2 frame, it would refuse it before running anything: its
strict decoder rejects the unknown `exec_job` field (`invalid_frame`).

Version-1 frames are unchanged byte for byte. A new guest agent works with
old hosts: it only adds two strings to the `ready` capability list.

To enable jobs, rebuild in this order. **Not done in this change.**

1. **Guest agent**: build the static `guest-agent` from this source (release
   build `internal/releasebuild`, or `CGO_ENABLED=0 go build ./cmd/guest-agent`).
   Its hash replaces `57bd6854…`.
2. **Linux rootfs**: rebuild `scripts/lab/build-linux-rootfs.sh STATIC_GUEST_AGENT`
   (and the `--network-rebind` and `--preview` variants that are in use).
3. **Desktop rootfs** (the M3 workflow image): rebuild
   `scripts/lab/build-desktop-rootfs.sh STATIC_GUEST_AGENT`.
4. **Not needed for jobs**: `scripts/lab/build-android-rootfs.sh`. Raw guest
   exec, and so jobs, are refused for Android runtimes (`403
   raw_android_access_not_offered`).
5. New root image hashes need a new artifact policy and node qualification. A
   machine keeps the image it was created with, so only machines created from
   the new template get jobs. The M3 installer pins
   (`scripts/lab/m3_lab02_install.py`: guest agent and desktop candidate) need a
   reviewed update.
6. **Host side**: upgrade `control-plane` (it applies migration 0066,
   `guest_exec_jobs`), `node-agent` (job worker and the helper's
   `/v1/linux-runtime/exec-job` route) and `shapebox`. The node worker runs when
   `exec_reconciliation` is enabled, the same switch as the bounded exec.

## Not provided

* No live output streaming, stdin, PTY or full-output download for jobs. Use the
  [terminal](../runbooks/linux-user-workflow.md) or the file commands.
* No lab qualification yet. The M3 workflow keeps the detached `systemd-run`
  workaround (`scripts/lab/persistent_user_workflow.py`) until a rebuilt image is
  qualified.
* A tenant process that deliberately leaves its process group (`setsid`) can
  survive cancellation or the runtime kill. A guest agent is not a sandbox;
  there is no per-job cgroup. Such a process does not survive the guest agent:
  the rootfs `guest-agent.service` uses systemd's default
  `KillMode=control-group`, so when the agent stops or crashes, systemd kills
  every process left in the agent's cgroup, jobs included, before restarting
  it. The jobs then report `lost` (`guest_agent_restarted`).
