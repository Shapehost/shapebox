# Checkpoint resume failure diagnostics

An authorized ordinary checkpoint resume that fails in the helper emits one
bounded JSON event to the existing helper logger. The installed systemd service
captures stderr in its journal. The event identifies the checkpoint, resume
operation, exact resume-command digest, host-side stage and error class. A
network qualification failure may also include an allowlisted probe label.

The HTTP failure response remains `409 checkpoint unavailable; inspect owned
journal`. Authentication/authorization refusals and successful resumes do not
emit this failure event. Emission does not retry a launch, alter a gate, create
an ownership record, or prove cleanup. Transition-resume endpoints are separate
and do not gain this event in this change.

Example shape (IDs and digest below are placeholders):

```json
{"version":1,"event":"checkpoint_resume_failure","checkpoint_id":"CHECKPOINT_ID","operation_id":"RESUME_OPERATION_ID","command_sha256":"RESUME_COMMAND_SHA256","stage":"network_probe","class":"deadline_exceeded","probe":"http-allow"}
```

Stages distinguish fleet admission, protected manager metadata, backend startup,
guest readiness, clock synchronization, network rebind, block probe, network
qualification, runtime inspection, runtime identity, result validation and
running-ownership/receipt publication. Wrapped backend errors preserve the
inner stage even when cleanup adds another error. Classes are fixed enums;
unrecognized errors are `unknown`. The optional probe is the qualification
routine's reported substage; a failed network restoration may replace an earlier
probe label. It is not a complete ordered trace of all failures.

No raw error messages, guest stdout/stderr, file paths, manifests, grants,
credentials, request bodies or arbitrary diagnostic strings enter this event.
Underlying Go errors retain their original text and `errors.Is` behavior for
existing internal callers. The event is diagnostic evidence, never execution
or recovery authority.

After an authorized failure, collect the exact boot and bounded time interval
from the owning helper unit's journal and select `checkpoint_resume_failure`
events. Match operation and command digest against the protected resume intent;
preserve original records before considering a separately authorized recovery.
Do not infer successful cleanup or safe replay from the event alone.

Journal persistence, rotation and rate limits remain host configuration. This
change does not install persistent journald storage, synchronously fsync an
application receipt, or guarantee survival across host failure. Export the
bounded journal evidence promptly. A process crash before the helper emits the
event can still leave only the existing protected launch records.

The 17 November 100-cycle run `d03ddde7` used older source `e6c21ba` and failed
at resume 13 after twelve recorded cycles. Its retained records reach launch
and guest network activation; network release occurred before final harness
cleanup. The exact failing probe remains unknown. This change improves future
diagnosis and is not a causal fix or acceptance of that failed run.

Validation uses an actual helper HTTP handler with synthetic runtime errors:
wrapped stage/class retention, unknown-message redaction, exact unchanged 409,
no event on denied/successful requests, and one runtime call without retry.
Manager refusal tests preserve cancellation/profile fences without invoking a
backend. Focused Linux regression tests cover existing paused-load, manager
admission/receipt fences and guarded-stop behavior in an isolated container;
they do not boot a microVM or qualify a lab workload.
