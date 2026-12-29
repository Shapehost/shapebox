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
executable is opened afresh and hashed in 64 KiB chunks. Failed reads count
bytes already returned, including the extra byte that detects an executable
larger than 128 MiB. A failed validation returns no digest.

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
lease/drain ordering or validation result.

## Heartbeat timing

The [fourth Paris rehearsal](reports/r8-fresh-install-drill-2026-12-14-fourth.md)
recorded seven deadlines in nine generation observations. The generation
GET now allows 45 seconds including queue time. The heartbeat client allows
50 seconds including transport for this GET alone. The helper preflight,
control-plane heartbeat and qualification have separate deadlines. Other generation clients retain 35 seconds.
An earlier caller deadline still wins. A canceled or incomplete observation
cannot supply a generation digest.

The node targets 30 seconds between starts of successful heartbeat
attempts. It counts inline qualification and reconciliation work toward
that interval. After an overrun it skips missed ticks and pauses at least
one second. Retryable failures keep the existing backoff. Heartbeats
remain serialized. Qualification and lifecycle work can still delay the
next observation beyond two minutes.

To investigate a long gap, compare consecutive control-plane heartbeat
timestamps with the node's [helper call events](observability.md#trace-context).
The earlier heartbeat can be followed by `qualification_smoke`. The next
heartbeat starts with `heartbeat_preflight` and, on a passing preflight
with automatic qualification enabled, `heartbeat_generation`. Both run
before the next POST. These durations include local transport and waiting.
Do not add them to the node heartbeat duration, which already includes
the probes and any inline qualification. Certificate work, reconciliation
and the loop delay can also contribute to spacing. A missing event gives
no timing evidence.

For two consecutive acknowledged heartbeat POSTs whose local start times
are at least one minute apart, the node logs one `heartbeat_spacing`
event after the second attempt finishes inline qualification. An attempt
without a valid acknowledgement breaks the pair. Acknowledged attempts
with deferred qualification still count. Compare `spacing_us` with these
four consecutive intervals, each rounded down to whole microseconds.

- `previous_post_us` covers the first POST through acknowledgement validation.
- `previous_after_ack_us` covers the rest of that call, including inline
  qualification and any spacing log.
- `between_attempts_us` includes reconciliation, loop delay, identity
  checks and any wait to enter the next serialized heartbeat.
- `before_post_us` includes sequence persistence, preflight and generation
  before the second POST.

The local monotonic clock measures request starts. The control plane
records receipt separately, so the two gaps can differ. The one-minute
logging threshold has no effect on readiness or scheduling.

The opt-in [timing test](../cmd/node-agent/heartbeat_timing_linux_test.go)
has a `preflight` mode. On isolated Linux, run
`SHAPEBOX_TEST_HEARTBEAT_TIMING=preflight go test -count=1 -v -timeout=175s -run '^TestSerializedHeartbeatTiming$' ./cmd/node-agent`.
Compare with `28s` in a separate process. Both script 83 seconds of smoke
and 28 seconds for generation. The first adds nine seconds of preflight.
The test checks ordering and reports the observed interval. Its fixture
does not enforce the control plane's freshness rule.

On 15 December 2026 the `preflight` case at `05975d3f6` ran under Go
1.27.3 on Linux ARM64 in a one-CPU container with loopback only. The
smoke reply arrived 83.087 seconds after the first heartbeat. Preflight
started 1.016 seconds later and took 9.009 seconds. Generation took
28.004 seconds. The second heartbeat arrived **121.122 seconds** after
the first, 1.122 seconds beyond the limit. The earlier [28-second
control](reports/heartbeat-spacing-2026-12-15.md) used a different
revision. Neither synthetic run establishes the cause of an installed
delay.

To reproduce the local test revision in a fresh checkout, apply
`git cherry-pick --no-commit 4b9394c34` on `1035d18f0`. Verify that
`git write-tree` returns `cbc479286e532b838bd8a5d7143f887f035aa5e8`
before running the fixture.

Distinguish these outcomes when reading inventory.

- If only the heartbeat expires, the last policy approval can remain
  visible. A fresh report for the same generation can restore readiness
  while qualification is still valid.
- If the node reports no generation, the control plane invalidates the
  current qualification. A subsequent matching digest alone cannot
  restore it. Require a newly accepted qualification.
- A missing stack digest on a host without a baseline does not establish
  a change in hardware. Check the generation observations and heartbeat
  sequence before assigning a cause.

Verify the first Ready observation and at least two subsequent increasing
sequences on the installed node. Record timestamps, smoke and policy flags
and generation outcomes, including any intervening demotion. Repeat through
qualification renewal under workload. Report elapsed time and grant
refusals separately. The two-minute freshness limit, signed execution
grant lifetimes and full-artifact verification remain unchanged.

## Coalesced validation

Every request is served against a fresh full-artifact validation
that **started at or after the request arrived**. Concurrent requests may share
one such validation (`internal/localhelper/generation_coalesce.go`):

- At most one validation runs at a time. A request that arrives while none runs
  starts one.
- A request that arrives while a validation runs never joins it. It waits for
  the next run, which starts when the current one ends, and which every
  request that arrived in the meantime shares.
- Nothing is cached. When a run has ended, the next request starts a new run.
  A failed run returns its error to every request that shared it, and never
  falls back to an earlier success.
- A request whose context ends stops waiting at once. The run continues for
  the other requests. When the last request of a run leaves, the run is
  canceled, and that request returns once the run stops. A pending run whose
  requests all left never starts.

The public observation, runtime requests and reboot preparation share this
one coalescer. Both `ObserveGenerationWithPolicy` and `RunWithPolicy`
check the root and data disks concurrently. Each qualification performs
its own fresh validation outside the observation coalescer, before the
smoke journal lock. The public generation GET and smoke POST share
one admission slot. When a runtime request observes a generation in a
separate slot, the two validations can overlap with four disk reads.
The generation counters do not include the separate smoke validation.
After both path and digest format checks, two workers each verify one full
disk against its pinned SHA-256. No metadata can replace a content check.
Other artifacts remain sequential. Profile loading and initial validation
in plain `Run` retain serial disk reads. The helper validates the fleet
before reporting readiness. This initial fleet check, persistent manager
construction and `Start` each launch a fresh pair of root and data checks.
Each pass reads the disks independently of any earlier result or generation
observation. Persistent destination cloning remains sequential.

The [Linux smoke runner](../internal/hostruntime/runner_linux.go)
copies the kernel first. Two workers then clone the root and data images
into separate files inside the disposable jail. Each worker uses the
existing [reflink checks](../internal/hostruntime/storage_linux.go),
including exclusive creation, a full SHA-256 check of the destination,
ownership, mode and syncs. There is no copy fallback. Both workers finish
before the optional initrd copy, either clone flag, network setup or
cleanup. A failure can leave both destinations for the existing disposable
jail cleanup. The 90-second run budget and heartbeat freshness requirement
are unchanged.

The [staging test](../internal/hostruntime/smoke_boot_linux_test.go)
substitutes the clone ioctl while exercising the file checks. It covers
overlap, ordering, cancellation, a worker exit, clone refusal and wrong
digests. Run `go test -race -count=3 -run '^TestSmokeBootPair$' ./internal/hostruntime`
on Linux. The [XFS fixture](reports/heartbeat-spacing-2026-12-15.md#offline-paired-disk-staging-on-15-december)
exercised the real ioctl. The [sixth installation](reports/r8-fresh-install-drill-2026-12-15-sixth.md#heartbeat-evidence)
measured the heartbeat intervals and smoke calls. Individual clone
times remain unknown. Generation counters exclude this staging work.

After successful smoke teardown, if both source disks were cloned, the
Linux runner checks both sources again with a fresh pair of workers.
These reads use the remaining run budget. They share neither results
nor a deadline with the independent 15-second teardown. A failed
verification retains the cleanup result and prevents a successful smoke.
The smoke path uses its existing generic error and does not enter the
observation coalescer.

Both workers finish before the validation returns, even on cancellation.
A root failure can cancel the data read. A panic or `runtime.Goexit`
in either worker takes priority over an ordinary read error. The root
error wins ties. A valid result still requires all checks, including the
disk budget where configured, the release pins, host generation and policy
observation.

On an abnormal worker exit, the coalescer returns the existing generic
validation failure and no observation to waiting callers. After releasing
callers and starting any pending run, it logs one diagnostic with the
disk role, exit kind and worker stack. The stack contains function names,
source file names and line numbers. Panic values and arguments are omitted.

Effect on the counters (field names and schema unchanged, `version` 1):

- **Operations** still count each request once, with that request's outcome.
  Operation nanoseconds now include the time spent waiting for the shared run,
  up to about two validations for a request that arrives during a run.
- **Artifacts** count the validation work actually done: once per run, under
  the operation label of the run's first request. Artifact counts can therefore
  be lower than operation counts, and the labels split differently. For
  example, a PTY request that shares a pending run first registered by a
  heartbeat observation is counted under `other`, and that run's artifacts
  under `observation`. The sum of a role's artifact counts across operations
  (for example `helper`) counts the runs whose first request was measured.
  Reboot preparation uses the measured callback. When its worker registers
  first, the run's artifacts count under `other`. Requests sharing that run
  retain their own operation labels. Root and data durations can overlap.
  Use operation duration for elapsed time. A root failure may now also
  record data bytes and a data outcome.
- **Active/max-active** count requests in the generation callback, including
  those waiting for a shared run, not concurrent validation runs. Validation
  runs no longer overlap.

Compare counter deltas around an isolated workload and record source revision,
operation counts, logical bytes, elapsed time, active peak and outcome counts.
Concurrent workloads combine in the same aggregates and must be identified by
separate orchestration evidence. These counters alone do not prove durability,
readiness or improved performance.
