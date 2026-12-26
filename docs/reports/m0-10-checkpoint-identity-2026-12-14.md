# M0-10 checkpoint identity review

On 2026-12-14, local tests exercised the [managed Android acceptance driver](../../internal/androidacceptance/driver.go)
with [simulated runtime receipts](../../internal/androidacceptance/checkpoint_evidence_test.go).
The [installed acceptance gate](../runbooks/android-managed-acceptance.md)
remains open. No machine, device, container or lab guest ran.

The earlier fixture could pass with an empty suspend receipt, a version and
action alone for resume, and removal flags alone for collection and cleanup.
The driver now checks the runtime's typed receipt validators and correlates
the admission, checkpoint, guest boot and machine observation for each cycle.

| Injected evidence fault | Expected failure |
| --- | --- |
| Foreign project, machine or node, empty suspend receipt, missing exit proof | M0-10.suspend |
| Missing resume receipt, different checkpoint, operation or assignment, missing runtime identity | M0-10.resume |
| Ready observation for another Android container | M0-10.binder_display_ready |
| Removal flags without a collection receipt chain | M0-10.collect |
| Removal flag without a cleanup receipt chain | teardown.checkpoint_delete |

At `bff94cc19` the twelve checkpoint response faults left the simulated API's source records
intact. Each failed its intended assertion. Teardown still succeeded for the
eleven faults outside teardown. The separate readiness case rejected a
container mismatch. The positive 100-cycle simulation still passed.

The independent clock review found the ordered positive bracket, bounded
conversion to milliseconds, and subtraction-based tolerance checks consistent
with the runbook. The race run included missing, inverted and overflowing
samples. The observation remains dependent on the node's host clock readings.

## Follow-up verification at `d7c595d4f`

The [driver](../../internal/androidacceptance/checkpoint_evidence.go) now
retains a checkpoint ID and manifest digest from each verified suspend.
Collection compares both the previous and successor manifests against
those observations. Cleanup must cover the original digest even when
the admission and final response agree with each other.

The [machine command validator](../../internal/machines/checkpoint_command.go)
checks the v5 resume against the digest of the complete outer command.
Both admission and the running checkpoint must supply valid v5 commands
with matching digests. The driver also compares the assignment epoch and
node generation with the machine inventory at suspend and resume.
The fixture creates complete v5 envelopes using the
[admission procedure](../../internal/machines/checkpoint_resume.go).

In a disposable archive of `bff94cc19`, the new tests used the historical
driver's string checkpoint ID in place of its new pin field. All eleven
negative cases below produced false passes in that archive. The current
driver refused all eleven.

| Evidence changed | Cases | Check that now fails |
| --- | ---: | --- |
| Assignment epoch or node generation at suspend and resume | 4 | `M0-10.suspend` or `M0-10.resume` |
| Node generation on the admitted command or template name on the returned command | 2 | `M0-10.resume` |
| Cleanup admission and receipt both name a substituted manifest | 1 | `teardown.checkpoint_delete` |
| Already-deleted machine with a missing receipt, wrong cleanup operation, unretired checkpoint or substituted manifest | 4 | `teardown.checkpoint_delete` |

The already-deleted control passed with a valid receipt and the matching
[lifecycle operation](../../internal/machines/admission.go). Its fixture
exposes only the two read calls used for that check. The seven invalid
suspend observations in the expanded suite still exercised ordinary
cleanup. The fixture machine reached deleted, but teardown verification
also failed because the driver had no trustworthy original digest.
The 100-cycle simulation passed with the complete command envelopes.
These are local acceptance-driver checks only. L15 remains open.

## Local verification

```sh
go test -p 1 -count=1 ./internal/androidacceptance ./cmd/android-acceptance
go vet -p 1 ./internal/androidacceptance ./cmd/android-acceptance
go test -p 1 -race -count=1 -run '^Test(InvalidResumeClockEvidence|CheckpointCycleRejectsUnboundEvidence|HundredCyclesClaimsM010AndReportsP95|PassingRunRecordsEveryAssertionAndMetrics|DeletedMachineRequiresOriginalCleanupEvidence|TeardownRejectsChangedManifestDespiteMatchingCleanup)$' ./internal/androidacceptance
go test -p 1 -race -count=1 -run '^TestEveryAssertionFailsClosed$/^M0-10.binder_display_ready' ./internal/androidacceptance
```

## Cycle completion and input continuity

The [simulation](../../internal/androidacceptance/cycle_completion_test.go)
injected a single extra tap during the post-resume swipe at cycle 1 or
cycle 100. Both runs originally reported 100 passes and clean teardown.
The swipe colour was correct, but the driver adopted the changed tap
count for future cycles. It now checks the settled button-region digest
against the pre-suspend value before changing its expected state. Both
cases failed `M0-10.input_after_resume` at the injected cycle and still
completed simulated teardown.

A separate test mutated an otherwise passing 100-cycle report in memory
before finalization. All eleven variants previously passed. The
[final consistency check](../../internal/androidacceptance/cycle_completion.go)
rejected each variant.

| Mutation | Cases |
| --- | ---: |
| Missing last cycle, duplicate ordinal, reused older checkpoint | 3 |
| Failed cycle, conflicting failure list, missing clock sample | 3 |
| Last input assertion absent or collection attributed to the wrong cycle | 2 |
| Missing resume-to-frame sample or extra collection sample | 2 |
| Missing teardown verdict | 1 |

The unchanged 100-cycle control passed. This checks evidence at creation
time. It does not authenticate a saved report or establish L15 acceptance.
All frames, runtime responses and timing samples came from local fixtures.
No Android device or installed workload ran.

```sh
go test -p 1 -race -count=1 -run '^Test(ResumeSwipeMustPreserveTapState|HundredCycleReportRequiresCompleteEvidence|HundredCyclesClaimsM010AndReportsP95|PassingRunRecordsEveryAssertionAndMetrics)$' ./internal/androidacceptance
```

## Resume clock evidence

At `29e76f1c3`, replacing the last midpoint skew in a passing 100-cycle
simulation with the largest signed 64-bit integer still produced a pass.
The driver had discarded the underlying readings. The CLI also accepted
negative tolerances and a millisecond value that overflowed when converted
to a Go duration.

New reports retain the effective tolerance and the node observer's clock
sample for each verified resume. The final check rejects a missing sample,
a different machine, inverted host times, guest seconds that overflow in
milliseconds, inconsistent skew and a guest time outside the allowed
interval even when the reported skew agrees. Tests also cover an asymmetric
interval, arithmetic near the signed limit and reading older reports.
The [runbook](../runbooks/android-managed-acceptance.md#reviewing-the-clock-readings)
describes the calculation.

These local checks still depend on the observer's host clock. They cannot
establish the authenticity of a saved report or qualify installed Android.

```sh
go test -p 1 -race -count=1 -run 'TestResumeClockEvidence|TestHundredCycleReportRequiresCompleteEvidence|TestLoadConfigRefusesUnsafeOrUnpinnedInputs|TestInvalidResumeClockEvidence' ./internal/androidacceptance ./cmd/android-acceptance
```

### Full race test of the combined source

On 14 December, both packages passed the full race test on macOS ARM64
with Go 1.27.3. The run used a clean export of the local integration commit
`75b6423f2a3afd5fb62940706c4dc66c599dc051`. Both package trees matched
the clock change at `1cf1c9dce`. The run used cached dependencies and
simulated Android observations. It did not contact the lab.

From 19:18:42 to 19:22:54 UTC the command took 251.67 seconds of wall
time, including compilation. Go reported 227.142 seconds for the acceptance
package and 1.305 seconds for the command package.

```sh
GOPROXY=off GOMAXPROCS=3 go test -race -p 1 -count=1 ./internal/androidacceptance ./cmd/android-acceptance
```

## Verification timing on 25 December

The driver starts the verification timer before Binder and display
readiness and stops it after the post-resume input check. Collection
runs separately. The [report reader](../../internal/androidacceptance/cycle_completion.go)
requires verification time to cover the interval between those assertions,
allowing one nanosecond for rounding.

The [two-cycle and 100-cycle simulations](../../internal/androidacceptance/clock_review_test.go)
accepted the exact interval and rejected a duration two nanoseconds
short in both live and serialized reports. The full acceptance package
passed locally with Go 1.27.3. These simulations do not establish an
installed Android lifecycle result.

Using the reader from `c2585db4f` with the new regression tests reproduced
the false acceptance in both report forms at both cycle counts. The
focused cases passed with the race detector at `a60a366d0`.

## Initial and cold launch evidence on 25 December

The [reader](../../internal/androidacceptance/cycle_completion.go) now
checks the initial and cold probe sequences in order, separated by the
new boot. Both must start with the same untapped button, change to the
same tapped state and retain that state through left and right swipes.
Each launch needs initial and final PNG digests. The final digest must
match its screenshot assertion. The reader checks digest syntax and
agreement within the report. It does not open the PNGs.

With the reader from `09b812438`, removing either initial digest or
replacing it with malformed text still passed both live and archived
review in the two-cycle and 100-cycle simulations. The updated reader
rejected all 16 combinations. The focused race test, acceptance package
and CLI tests passed. Checkpoint IDs must also match the manifest's
32-character lowercase hexadecimal format. Installed testing remains open.

## Restored frame chronology on 25 December

Resume timing ends before binder readiness. The viewer then records
its initial display before the probe reads the settled frame. The
reported resume-to-frame latency must cover at least the resume time
plus the interval from readiness to display, allowing one nanosecond
for rounding.

The [simulations](../../internal/androidacceptance/clock_review_test.go)
recomputed the measurement summary after changing the last sample.
Live and archived reports at 2 and 100 cycles accepted the exact
minimum and rejected a latency two nanoseconds short. The Android
acceptance package passed with the race detector. Installed checkpoint
timing remains unverified.

## Cold restart identity on 25 December

The driver compares the node’s ready boot and container with the API
description before adopting the restarted instance. In simulation,
changing either identity stopped the run before the first checkpoint
cycle and cleanup succeeded. Both live and archived reviews at 2 and
100 cycles rejected a missing or malformed original binding and a cold
restart that reused the original boot. The acceptance package passed
under the race detector. No installed Android run was performed.

## Setup and clock ordering on 26 December

At `01cc31736` two changes to otherwise passing reports escaped both
the live and archived checks at 2 and 100 simulated cycles. One moved
the first visible probe ahead of the initial node binding while keeping
assertion times ordered. The other copied the previous clock bracket
and guest time into the final cycle and updated the runtime ID and skew
assertion to match.

The [shared review](../../internal/androidacceptance/cycle_completion.go)
now requires binding before the probe and a later host bracket for each
new cycle. The [regressions](../../internal/androidacceptance/clock_review_test.go)
also exercise equality at the previous endpoint and a one-millisecond
advance. Only the latter establishes ordering. The full acceptance package
passed under the race detector in 271.980 seconds. A wall clock adjustment
can invalidate this evidence. The checks cannot authenticate clock readings
or substitute for installed cycles.

## Left swipe and interrupted dwell on 26 December

At `38350dc92` a settled left frame with a changed button followed by
a correct right frame passed both launch scenarios. Both reviewers
accepted a skipped checkpoint step in otherwise passing two-cycle and
100-cycle simulations. Cancelling during the second dwell left an empty
cycle failure list and only a generic step error.

The [driver](../../internal/androidacceptance/driver.go) now compares
the left frame with the tapped image on both launches. The shared
[review](../../internal/androidacceptance/cycle_completion.go) checks the
digest in that observation and rejects skipped steps. Cancellation
records the cause on cycle two, allows no second resume and still runs
cleanup. The full Android acceptance package passed. Seven focused
tests and the Android CLI package passed with the race detector. Both
vet configurations passed. These simulations do not establish device
readiness, tap counts from text, or 100 installed cycles.

## Launch screenshots and readiness on 26 December

At `d69126a94`, both the live and archived reviews accepted an initial
PNG digest copied from the post-input frame on either launch. The two
frames must show different swipe and button states. Each launch now
requires different before and after digests. The same state can recur
on another launch.

Both reviews also accepted readiness two nanoseconds before the measured
dwell and resume could finish. Moving the input assertion by the same
amount preserved the verification interval. The [shared check](../../internal/androidacceptance/cycle_completion.go)
now requires the elapsed time from the suspend assertion to readiness
to cover both timers, allowing one nanosecond for conversion. The
resume assertion can precede the end of its timer.

The [regressions](../../internal/androidacceptance/clock_review_test.go)
passed at two and 100 simulated cycles, including acceptance at the
exact timing boundary. Eight focused tests passed with race detection
and both vet configurations passed. These comparisons cannot authenticate
screenshots or replace 100 installed cycles.
