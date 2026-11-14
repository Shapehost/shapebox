# Fresh generation validation measurement

The helper exposes `GET /v1/linux-smoke/generation-metrics` on its existing
peer-credential-checked Unix socket only. The allowed node UID is unchanged. No
TCP listener, credentials, readiness grant or new configuration is introduced.
The readout requires an empty GET without query or transfer encoding, is no-store,
and returns bounded process-lifetime aggregates. Restart resets the counters.

Each existing generation invocation is measured exactly once. Operation labels
are fixed: observation, export, import, other. Exact known helper routes select
these groups; unknown paths never become labels. Artifact roles are firecracker,
jailer, kernel, rootfs, data, initrd and the running helper executable. Outcome
indices are success, error, canceled and deadline. The response carries these
label arrays alongside the fixed-size counters.

Operation nanoseconds measure the complete existing generation callback, including
profile validation and current installer policy/host checks. Artifact nanoseconds
measure bounded open/stat/read/hash validation (including digest comparison for
profile artifacts), not isolated CPU hashing time. Bytes count logical bytes read
by that validation, not disk-device throughput or unique physical reads. The helper
executable uses its existing bounded read and digest. A failed executable read may
report zero bytes because the existing reader discards partial results.

Duration buckets are exclusive with upper bounds 1 ms, 10 ms, 100 ms, 1 s, 10 s,
60 s, 600 s, and infinity. Active/max-active count concurrent generation callbacks,
not queued HTTP requests. Cancellation nanoseconds measure from the context callback
observing cancellation until generation returns; samples only exist when that
callback ran. Scheduling delay means this is an observation of cancellation response,
not the exact instant a client disconnected or a lease drained. Errors are classified
without retaining their messages. No IDs, hashes, paths, URLs or tokens are labels.

Collector locks protect short in-memory updates and snapshots only. No lock is held
while validating or reading disk. The measurement's cancellation callback is joined
before returning, without changing the existing operation cancellation, grants,
lease/drain ordering or validation result. Every request still performs fresh,
sequential full-artifact validation. There is no cache, singleflight, parallel
hashing or metadata shortcut.

Compare counter deltas around an isolated workload and record source revision,
operation counts, logical bytes, elapsed time, active peak and outcome counts.
Concurrent workloads combine in the same aggregates and must be identified by
separate orchestration evidence. These counters alone do not prove durability,
readiness or improved performance.
