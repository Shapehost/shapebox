# Checkpoint resume failure diagnostics

An authorized ordinary checkpoint resume that fails in the helper emits one
bounded JSON event to the existing helper logger. The installed systemd service
captures stderr in its journal. The event identifies the checkpoint, resume
operation, exact resume-command digest, host-side stage and error class. A
network qualification failure may also include an allowlisted probe label.
Since CKP-12 the same event may also carry an `errno`, its `errno_name` and a
short host-only `message`; the event stays version 1 and its other fields keep
their meaning.

The HTTP failure response remains `409 checkpoint unavailable; inspect owned
journal`, byte for byte. Since CKP-12 it also carries the optional header
`X-Agents-Cloud-Failure-Cause` with the same typed cause (below), so the node
agent can journal it and report it to the control plane. Authentication and
authorization refusals and successful resumes emit neither the event nor the
header. Emission does not retry a launch, alter a gate, create an ownership
record, or prove cleanup. Transition-resume endpoints are separate and gain
neither the event nor the header.

Example shape (IDs and digest below are placeholders):

```json
{"version":1,"event":"checkpoint_resume_failure","checkpoint_id":"CHECKPOINT_ID","operation_id":"RESUME_OPERATION_ID","command_sha256":"RESUME_COMMAND_SHA256","stage":"network_rebind","class":"unknown","message":"restore gate guest route: ip exit 2"}
```

Stages distinguish fleet admission, protected manager metadata, backend startup,
guest readiness, clock synchronization, network rebind, block probe, network
qualification, runtime inspection, runtime identity, result validation and
running-ownership/receipt publication. Wrapped backend errors preserve the
inner stage even when cleanup adds another error. Classes are fixed enums;
unrecognized errors are `unknown`. The optional probe is the qualification
routine's reported substage; a failed network restoration may replace an earlier
probe label. It is not a complete ordered trace of all failures.

## The typed cause

`hostruntime.FailureCause` has these fields, all built from host code only:

| Field | Content |
| --- | --- |
| `version` | `1` |
| `stage`, `class`, `probe` | the fixed enums above |
| `errno`, `errno_name` | the first kernel error number in the error chain (1–4095) and its symbolic name, for example `13`/`EACCES` |
| `message` | at most 96 bytes, `[a-z0-9 _:-]` only, joined with `: ` from: host-authored step names (for example `network setup interface-configuration`, `restore gate link up`, `restore gate guest route`, `restore activation kernel verification`), a bounded host command's program name and exit status (`ip exit 2`, or `ip did not exit`), and a Firecracker API refusal's method, endpoint and status (`firecracker put snapshot load http 400`) |

No raw error message (`err.Error()`), guest stdout/stderr, Firecracker fault
text, file paths, addresses, manifests, grants, credentials, request bodies or
arbitrary diagnostic strings enter the event, the header or the control plane.
Every reader re-validates the cause against these sets and drops an invalid
one. Underlying Go errors retain their original text and `errors.Is` behavior
for existing internal callers, and the node client's error text stays `helper
probe rejected`. The cause is diagnostic evidence, never execution or recovery
authority.

## Node journal and control-plane record

The node agent logs one `checkpoint_resume_failure_cause` event per failed
resume delivery: `checkpoint_id`, `operation_id`, `command_sha256` and either
`cause=helper` with the cause's fields, or `cause=unavailable` when the helper
sent none (a REV_S3 helper, or a transport failure). It then posts a valid
cause once to `/v1/nodes/checkpoints/resume-failure` (5-second bound) and logs
`checkpoint_resume_failure_report` with `outcome` `recorded`, `not_recorded` or
`unsupported` (`404`), plus the HTTP `status` of a refusal. A REV_S3 control
plane does not route the path: its browser router refuses the Origin-less POST
with `403 invalid_origin`, logged as `not_recorded` with `status` 403 (this
control plane's own refusal of the route is `403 unauthorized` or
`409 conflict`). The delivery fails with the original error either way; nothing
is retried.

The control plane accepts a report only for the authenticated node's own
attempt of that checkpoint, with the exact resume-command digest and no resume
receipt. The request body is bounded to 4 KiB. It keeps the latest report per
attempt in `checkpoint_resume_failures` (migration 0074, at most 2 KiB); an
identical report is a replay. Causes are kept for 30 days: every accepted
report first deletes up to 64 causes recorded more than 30 days earlier, oldest
first. The per-node request budget bounds the report rate. The record
changes no checkpoint, machine, operation, hold or reservation state and is not
part of any tenant response. Operators read it with SQL, for example
`SELECT report, recorded_at FROM checkpoint_resume_failures WHERE operation_id='<resume operation>'`.

## Guest console tail

The jailed Firecracker process writes the guest serial console and its own log
lines to stdout/stderr. The helper used to count those bytes and discard them.
It now also keeps a bounded tail on the node:

- `/var/lib/agents-cloud-helper/console/<owner>/<runtime>.log` and `.log.1`,
  where `<owner>` is the fleet owner operation ID (`base` for a non-fleet
  profile) and `<runtime>` the runtime operation ID;
- at most 32 KiB per file (the older half rotates to `.log.1`), 4 runtimes per
  owner and 64 owners, oldest first; foreign files are never touched;
- directories root-owned `0700`, files `0600`, opened with `O_NOFOLLOW`; a
  symlinked or non-private directory disables the tail;
- every byte other than printable ASCII, newline and tab (and the backslash) is
  written as `\xNN`, so the file is safe to print on a terminal.

Console bytes are untrusted guest output: they are never parsed, never enter the
helper response, the node journal, the cause or the control plane, and must not
be forwarded to tenants or other teams without review. Writes are plain appends:
the tail survives a helper or VM death (tested with a SIGKILLed helper), but the
last writes may be lost on a host crash. Any I/O failure disables the tail for
that runtime and never affects the runtime. The tail lives outside the runtime
workspace on purpose: the reboot inventory, the reboot graph and every disposal
enumerate each owner directory exactly and would refuse an unknown file there.
Tails of deleted owners remain until the bounds prune them; remove
`/var/lib/agents-cloud-helper/console/<owner>` by hand when an owner's data must
go sooner.

No installation teardown tool removes `/var/lib/agents-cloud-helper`
(`m3teardown`, its M5 r4 form, `d03teardown`, and `serviceinstall` neither
create nor inventory it). The teardowns keep `/var/lib` as a preserved listing
compared by kind, inode, owner and mode only, so a directory present when the
plan is taken is left unchanged and never refuses the teardown. One first
created between plan and apply (the first guest started after the plan) is
refused as an unexpected new path; take the plan again. Remove
`/var/lib/agents-cloud-helper` by hand after a teardown when the node's guest
console data must go.

## After a failure

After an authorized failure, collect the exact boot and bounded time interval
from the owning helper unit's journal and select `checkpoint_resume_failure`
events. Match operation and command digest against the protected resume intent
and the node journal's `checkpoint_resume_failure_cause` event; read the
control-plane record and, on the node, the runtime's console tail. Preserve
original records before considering a separately authorized recovery. Do not
infer successful cleanup or safe replay from any of them.

Journal persistence, rotation and rate limits remain host configuration. This
change does not install persistent journald storage, synchronously fsync an
application receipt, or guarantee survival across host failure. Export the
bounded journal evidence promptly. A process crash before the helper emits the
event can still leave only the existing protected launch records and the
console tail.

The 17 November 100-cycle run `d03ddde7` used older source `e6c21ba` and failed
at resume 13 after twelve recorded cycles. Its retained records reach launch
and guest network activation; network release occurred before final harness
cleanup. The exact failing probe remains unknown. These changes improve future
diagnosis and are not a causal fix or acceptance of that failed run.

Validation uses an actual helper HTTP handler with synthetic runtime errors:
wrapped stage/class retention, unknown-message redaction, exact unchanged 409,
no event on denied/successful requests, and one runtime call without retry.
The cause crosses the real handler and the real node client over a Unix socket;
forged, duplicated, oversized or out-of-set headers are dropped. The node
delivery test covers journaling and the CP report against REV_S3 helpers and
control planes, and a PostgreSQL integration test covers the record's bindings,
replay, bounds and the unchanged completion path. Console tail tests cover a
real process writing through the serial bound, survival of a SIGKILLed helper,
size caps, rotation, escaping, pruning and refusal of symlinks and non-private
directories. Manager refusal tests preserve cancellation/profile fences without
invoking a backend. These tests do not boot a microVM or qualify a lab workload.
