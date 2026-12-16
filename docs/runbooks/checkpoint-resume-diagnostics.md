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
`X-Shapebox-Failure-Cause` with the same typed cause (below), so the node
agent can journal it and report it to the control plane. Authentication and
authorization refusals and successful resumes emit neither the event nor the
header. Emission does not retry a launch, alter a gate, create an ownership
record, or prove cleanup. Transition-resume preparation and launch have their
own event and the same header ([below](#transition-resume-failures)).

Example shape (IDs and digest below are placeholders):

```json
{"version":1,"event":"checkpoint_resume_failure","checkpoint_id":"CHECKPOINT_ID","operation_id":"RESUME_OPERATION_ID","command_sha256":"RESUME_COMMAND_SHA256","stage":"network_rebind","class":"unknown","message":"restore gate guest route: ip exit 2"}
```

Stages distinguish fleet admission, protected manager metadata, backend startup,
guest readiness, clock synchronization, network rebind, block probe, network
qualification, runtime inspection, runtime identity, result validation and
running-ownership/receipt publication. Wrapped backend errors preserve the
inner stage even when cleanup adds another error. Classes are fixed enums;
unrecognized errors are `unknown`. During `network_probe`, `deny-probe-table` means the
host could not prepare the temporary deny counter table. `deny-probe-cleanup`
means its removal failed, possibly after an earlier probe failure. Cleanup or
network restoration can replace a previous label. A single event records only
the reported substage. Older helpers can omit these labels, and the frozen M5
observer treats them as unlisted. Use the command-bound summary below for a
current helper.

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

## Transition resume failures

A failed transition resume preparation (`transition-resume-prepare`) or launch
(`transition-resume`) keeps its typed cause the same way (CKP-12 remainder).
The status and body of every refusal are unchanged, byte for byte:
`409 transition preparation unavailable`, `409 transition execution
unavailable; use exact lookup`, `403 invalid transition authority`,
`403 transition generation changed` and `409 preparation deadline
unavailable`. Each now carries the optional `X-Shapebox-Failure-Cause`
header, and the node client's error text stays `helper probe rejected`.

The helper logs a separate version-1 event, so the ordinary event and the lab
parser that lists its stages keep their exact set:

```json
{"version":1,"event":"checkpoint_transition_resume_failure","phase":"prepare","checkpoint_id":"CHECKPOINT_ID","operation_id":"TRANSITION_OPERATION_ID","command_sha256":"TRANSITION_COMMAND_SHA256","stage":"transition_provenance","class":"unknown","message":"root host generation changed"}
```

`phase` is `prepare` or `launch`; `command_sha256` is the transition
command's digest. The event is written for a manager failure and for a stale
node generation or lost write deadline after the grant verified. A refusal of
the grant itself, or of a missing helper transition configuration, carries
only the header and is not journaled.

The launch shares the ordinary runtime boot stages (`runtime_*`,
`snapshot_load`, `guest_ready`, `network_rebind`, `network_probe` and the
rest). The steps before the boot have their own stages, which appear only in
transition causes:

| Stage | Step |
| --- | --- |
| `transition_validation` | the preparation request, its context or the helper's transition configuration |
| `transition_route` | the source fleet entry, an already-routed target or a retired route (W5) |
| `transition_provenance` | the qualification provenance pins; the message names the step: `root qualification pin`, `lane qualification pin`, `source capture`, `target capture`, `capture order`, `source window`, `policy window`, `target acceptance window`, `qualification workspace changed`, `root host observation`, `lane host observation`, `root host generation changed`, `lane host generation changed`, `root compatibility changed`, `lane compatibility changed` |
| `transition_absence` | the never-launched, deleted and network absence checks of the target |
| `transition_payload` | pinning or re-validating the checkpoint payload |
| `transition_source_fence` | the source fence, before or after the claim |
| `transition_session` | the retained preparation session (unknown, closed, replaced or ended) |
| `transition_authority` | the launch authorization or the preparation grant (expired or refused) |
| `transition_journal` | the durable execution and route records written before the claim |
| `transition_generation` | the helper's node generation check; the message is `historical generation helper`, `node generation unavailable`, `foreign node`, `node generation observation failed`, `node generation changed` or `runtime profile changed` |

Reused stages name the shared steps: `fleet_activity`, `fleet_entries`,
`fleet_capacity` and `fleet_runtime` (fleet admission), `manager_ownership`
and `manager_fence` (session and profile lock), and the launch core's
`manager_receipt`, `manager_source`, `manager_open`, `manager_claim`,
`manager_intent`, `backend_start`, `backend_contract`, `manager_inspect`,
`runtime_identity`, `result_validation` and `resume_receipt`. The first stage
tag in the error chain wins, so a source-fence refusal inside the boot's
before-spawn guard is `transition_source_fence`, not a runtime stage.

The node agent logs the same `checkpoint_resume_failure_cause` event with
`attempt_kind=transition` and `phase`, and reports a valid cause once to the
same `/v1/nodes/checkpoints/resume-failure` route with the optional fields
`attempt_kind` (`transition`) and `phase`. An ordinary report has neither
field and is byte-identical to the #663 form. The control plane binds a
transition report to the node's own transition attempt: the checkpoint's node
(`checkpointNode`, which refuses another node `403 unauthorized` before it
takes any lock, the same answer as an unknown checkpoint), the attempt row of
that node and checkpoint, the stored command's transition digest and
checkpoint, and no launch receipt (`checkpoint_transition_attempts.result`).
An ordinary report never binds a transition attempt and the reverse. A
transition attempt is also a `checkpoint_resume_attempts` row, so the cause
goes to the same `checkpoint_resume_failures` table with the same bounds and
retention; no migration is needed. Read transition causes with
`SELECT report, recorded_at FROM checkpoint_resume_failures WHERE report->>'attempt_kind'='transition'`.
A #663 control plane decodes strictly and refuses a transition report with
`400 invalid_request` (logged `not_recorded`, `status` 400); a REV_S3 control
plane answers `403 invalid_origin` as above. The delivery fails with the
original error either way, and the transition launch journal and its
recovery rules are unchanged.

### Helper routes that still answer without a cause

Every other non-200 helper answer still reaches the node as `helper probe
rejected`. Since #663 the node keeps the HTTP status (`HelperRejection`), but
not the manager's stage, class, errno or host detail. Remaining routes, by
family:

| Family | Routes (under `/v1/linux-runtime/`) | Lost |
| --- | --- | --- |
| Ordinary checkpoint | `checkpoint/discover`, `suspend`, `suspend-lookup`, `resume-lookup`, `collect`(`-lookup`), `cleanup`(`-lookup`), `abort`(`-lookup`), `refusal-probe`, `recovery-probe`, `damage-probe` | manager error (store, compatibility, ownership, snapshot create) |
| Transition lookup and lifecycle | `checkpoint/transition-resume-lookup`, `transition-ownership-observation`, `transition-terminal`, `transition-ambiguous`, `transition-disposal`, `transition-ambiguous-disposal`, `transition-predecessor-disposal` (each with `-prepare`/`-lookup`), `transition-cleanup`(`-lookup`), `transition-collect`(`-lookup`) | lookup and executor errors |
| Ordinary resume lifecycle | `checkpoint/resume-retirement`, `resume-disposal`, `ordinary-resume-recovery`(`-repair`), `ordinary-resume-disposal`, `ordinary-resume-cleanup` (each with `-prepare`/`-lookup`/`-progress`) | executor errors |
| Cold recovery | `checkpoint/cold`, `cold-disposal`, `cold-launch-recovery`, `cold-contained-recovery` (each with `-lookup`) | fresh-boot errors (the boot is not stage-tagged without a restore manifest) |
| Runtime and guest | `start`, `inspect`, `stop`, `lookup`, `authorized-stop`, `delete`, `retained-stopped`, `retained-delete`, `exec`, `exec-job`, `exec-retirement`, `file`, `pty`, `pty-discovery`, file stream, preview, desktop, `snapshot`(`-lookup`), snapshot export, publication restore | runtime manager errors |
| Host | `/v1/probe`, `/v1/linux-smoke`, generation, reboot fence, retirement and collection | probe, smoke and reboot errors |

The two transition routes were chosen first: they are the other resume path
(the same boot as an ordinary resume), and a failed preparation or launch
otherwise left only `helper probe rejected` and a status. The routes above are
the CKP-12 remainder; the cold-recovery launch, suspend and discover are the
next candidates by operator value.

## Guest console tail

The jailed Firecracker process writes the guest serial console and its own log
lines to stdout/stderr. The helper used to count those bytes and discard them.
It now also keeps a bounded tail on the node:

- `/var/lib/shapebox-helper/console/<owner>/<runtime>.log` and `.log.1`,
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
`/var/lib/shapebox-helper/console/<owner>` by hand when an owner's data must
go sooner.

No installation teardown tool removes `/var/lib/shapebox-helper`
(`m3teardown`, its M5 r4 form, `d03teardown`, and `serviceinstall` neither
create nor inventory it). The teardowns keep `/var/lib` as a preserved listing
compared by kind, inode, owner and mode only, so a directory present when the
plan is taken is left unchanged and never refuses the teardown. One first
created between plan and apply (the first guest started after the plan) is
refused as an unexpected new path; take the plan again. Remove
`/var/lib/shapebox-helper` by hand after a teardown when the node's guest
console data must go.

## After a failure

After an authorized failure, collect the exact boot and bounded time interval
from the owning helper unit's journal and select `checkpoint_resume_failure`
events (`checkpoint_transition_resume_failure` for a transition). Match
operation and command digest against the protected resume intent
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

## Export a bounded resume summary

Use the [offline reducer](../../scripts/lab/resume-failure-summary/main.go)
while the journal is still available. Build it from the reviewed checkout
matching the helper. It is a lab tool outside the signed release. Keep
the original journal selection with boot, unit, time zone and collection
interval in protected evidence storage off the affected host. The helper
clock in default logs has no UTC offset. Check it against journal timestamps.

Use the protected intent to set `CHECKPOINT`, `OPERATION` and `DIGEST`
to the checkpoint ID, attempt operation ID and command SHA-256. Set
`KIND` to `ordinary` or `transition`. Confirm the exact helper unit,
boot ID and narrow start and end times independently. On the authorized
host, in Bash with a fresh private output directory and verified binary,
run the following. Choose a new output name for every invocation.

```bash
set -euo pipefail
umask 077
set -C
[[ $OPERATION =~ ^[0-9a-f]{32}$ ]]
journalctl --quiet --no-pager -o cat --boot="$BOOT" --unit="$HELPER_UNIT" \
  --since="$SINCE" --until="$UNTIL" \
  --grep="checkpoint_(transition_)?resume_failure.*$OPERATION" |
  "$REDUCER" "$KIND" "$CHECKPOINT" "$OPERATION" "$DIGEST" > "$PRIVATE/summary.json"
```

Check the entire pipeline status before retaining the output. Alternatively
feed the reducer an exact private copy of that command's stdout on the
review host. Never treat a partial export as success. Check collection
bounds and journal availability on refusal. Preserve every interval if
splitting a large selection.

The reducer accepts 1–64 newline-terminated helper events, at most
1,024 bytes each before the newline, in the default, JSON or text logger
format. It rejects mixed identities, malformed records and unknown fields.
The summary keeps event order, helper clock, attempt kind, transition
phase where present, stage, class, optional probe and numeric errno.
It omits identifiers, command digest, message and symbolic errno. Review
even this summary before sharing. Only the original records can establish
the journal source. Compare them with the node and control-plane records.

On 14 December 2026 the [reducer tests](../../scripts/lab/resume-failure-summary/main_test.go)
passed five runs under the Go race detector. A local test overlay also
passed output from the actual helper logging functions through the built
binary for ordinary, transition preparation and transition launch failures
in all three logging formats. Commands and causes were synthetic. No
installed journal or host loss was exercised. CKP-23 remains open.
