# S35 soak and resilience evidence, 14 December 2026

## State canary verification

[OPS-01](../security/findings-register.md#ops-01) still needs an installed
multi-day run. The [local rehearsal](../../internal/soak/canary_evidence_test.go)
used synthetic timestamps for a 72-hour run and a second run lasting an
hour longer. It ran no live workload and claimed no elapsed soak time.

Before the fix a successful canary event timestamped one minute after the
first tenant's drain began passed both its standalone and combined reports.
The second tenant was still active. A separate fixture marked one of two
successes with a typed disk mismatch and the summary reported two verified
checks and zero losses.

The [report](../../internal/soak/report.go) and [combined report](../../internal/soak/combine.go)
now check each tenant's own steady interval, lifecycle step, machine label
and error-free success. Earlier or later timestamps, the drain phase, a
create step, a missing or invalid machine label and contradictory error
fields fail the per-run check when no other qualifying event exists.
The [loss summary](../../internal/soak/canary.go) retains typed mismatches
even if another field claims success. A valid verification still passes the
rehearsal. This checks recorded evidence and cannot establish continuous
traffic, journal authenticity or marker survival on a real guest.

The [soak procedure](../runbooks/soak.md) still requires the installed
smoke run, host inventories, authorized capacity and workload selection,
multi-day execution, drain and independent review.

Both soak packages passed locally with race detection using
`go test -race -count=1 ./internal/soak ./cmd/soak-harness`.

## Host power loss duration

[OPS-20](../security/findings-register.md#ops-20) still requires installed
evidence for the [eight drills](../runbooks/resilience-drills.md). No
fault was injected. The local [record fixture](../../internal/resiliencedrill/record_test.go)
reproduced a passing host power loss record with a zero-length outage and
another with a duration one nanosecond short of the five-minute minimum.

The [validator](../../internal/resiliencedrill/record.go) now rejects both
pass claims. Exactly five minutes and five minutes plus one second passed
the boundary checks. Failed or aborted attempts remain recordable at all
four durations. The validator cannot confirm the physical outage or its
timing against the independent power log. The rule applies only to
`m7-host-power-loss`. Other drill variants have their own procedures.

Both drill packages passed locally with race detection using
`go test -race -count=1 ./internal/resiliencedrill ./cmd/lab-resilience-drill`.

## Restoring a test publication

The [optional restore action](../runbooks/soak.md#publication-restore)
uses a pre-existing, pinned publication to avoid creating retained remote
objects. The [local tests](../../internal/soak/publication_test.go)
exercised the real user client against a loopback HTTP fixture. A changed
source manifest resulted in zero restore requests. A matching source
allowed a single restore admission. A temporary file check ran the guest
shell probe locally and distinguished missing, changed and correct content.

A simulated fleet enforced the machine limit and released the reservation
after refusal. Timeout and marker failure left the fork available to drain.
Preservation retained the failed fork instead. Single and combined reports
rejected missing, late, contradictory and misidentified restore events.
Both packages passed with race detection.

```sh
go test -p 1 -race -count=1 ./internal/soak ./cmd/soak-harness
```

[TST-009](../security/findings-register.md#tst-009) remains partial.
These checks used no live publication, guest, storage backend or lab host.
They do not cover remote upload and collection, checkpoint cold recovery,
or an installed multi-day soak.

## Interrupted publication admission

The [replay tests](../../internal/soak/publication_replay_test.go) used a
loopback HTTP fixture with the real [client](../../internal/userclient/client.go).
A truncated success reply and a server error each recovered with one
replay using the same key. A conflict caused no replay. Loss of the
private request file prevented a second request. Persistent server
failure and loss of login during replay both left admission unresolved.
No case generated a second key or renewed login during replay.

A simulated runner with one known machine and one unresolved admission
stopped scheduling and kept the second capacity slot charged. Drain
deleted only the known machine and reported one remaining. See the
[operator procedure](../runbooks/soak.md#publication-restore).

Ordinary checkpoint cycling cannot exercise
[cold recovery](../../internal/machines/checkpoint_cold.go). Admission
requires a suspended target with a refused resume, a completed abort with
a valid receipt, the same host boot and explicit acceptance of RAM and
process loss. The harness leaves this to a separate authorized drill.
No fault injection or installed action took place.

The soak, soak-harness and userclient packages passed with race detection.
The drain counts unresolved admissions separately from ordinary in-flight
reservations. Existing preservation and snapshot cleanup tests passed.

## Offline storage path comparison

The [soak report](../runbooks/soak.md#storage-path-comparison) and combined
report now compare supplied host paths with independent control-plane
claims under runtime, checkpoint and snapshot roots. The
[comparison](../../internal/soak/storage.go) retains counts and input
digests in report JSON. Private paths and owner IDs stay in the inputs.

[Fixture tests](../../internal/soak/storage_test.go) covered removal of a
baseline orphan, a retained orphan, a file losing its owner, a missing
expected snapshot file and a path owned only in another root. Missing
kernel nodes, conflicting runs, duplicate and malformed inputs, links,
oversized evidence and a final capture before the last tenant finished
were refused. The soak and harness packages passed with race detection.

Only temporary evidence files were read. No host tree or live database
was inventoried. TST-009 still needs reviewed collection and mapping of
installed paths, coverage of each participating node and real soak data.

## Kernel inventory timing and completeness

The [fixture](../../internal/soak/inventory_window_test.go) reproduced a
passing leak check with both inventories taken before the workload. It
also reproduced passes with a baseline one nanosecond late, a final
capture one nanosecond early and a combined report whose final capture
covered only the first tenant. The [report](../../internal/soak/inventory.go)
now marks those inventories incomplete. Captures at the exact boundaries
pass. Standalone file comparison has no run timestamps to compare against.

Conflicting same-time copies could hide a leaked TAP device in a combined
report. [Combination](../../internal/soak/combine.go) now rejects either
argument order and accepts identical copies. The reader also rejected
duplicate JSON keys, trailing JSON, missing or malformed object lists,
noncanonical ordering, a file above 64 MiB and excess objects per kind.
The storage path tests still pass with the shared bounded JSON reader.

Only temporary fixture trees and recorded data were used. The command
test that reads the host root was excluded. Installed kernel inventories
and a real multi-day soak remain outstanding.

```sh
go test -p 1 -race -count=1 -skip '^TestInventoryOfNodeRequiresRoot$' ./internal/soak ./cmd/soak-harness
```

## Interruption and drain accounting

At `75edd69e8` the [replay tests](../../internal/soak/drain_evidence_test.go)
used two synthetic 72-hour timelines. An interrupted tenant with a
zero drain count failed both the single and combined reports. Its
`drain_complete` check passed while `run_complete` failed. A peer with
valid observations could not supply the missing evidence.

Before the fix, missing and null counts, duplicate keys overriding an
interruption or a positive count, and inconsistent preservation flags
could yield passing reports. Three large counts could also sum to zero
by integer overflow. Both [report](../../internal/soak/report.go) and
[combine](../../internal/soak/combine.go) now use the same
[metadata reader](../../internal/soak/record.go). Malformed counts and
contradictory preservation metadata cause a read error. The combined
report rejects a sum that cannot fit in an integer.

A final scrape before drain start or after finish previously passed.
So did failed machine and snapshot deletions with a zero balance.
Each tenant's `recorded_run` now checks final scrape times and drain
actions, including their phase, outcome and completion by the first
final scrape. Exact time boundaries passed. Failed deletes count
against the balance unless preservation already disqualifies the run.
A failed resume followed by successful deletion can still drain cleanly.

From a clean archive, all three offline packages passed with race
detection. The four new tests passed three additional repetitions.
The host-root inventory test was excluded.

```sh
go test -p 1 -race -count=1 -skip '^TestInventoryOfNodeRequiresRoot$' ./internal/soak ./cmd/soak-harness ./scripts/lab/capacity-latency
```

These checks compare recorded claims. They cannot establish which
resources remain on a live installation or authorize deletion. No
installed workload ran. The [soak procedure](../runbooks/soak.md) still
requires a reviewed smoke run, an uninterrupted approved window and
independent inspection of actual cleanup.

## Filesystem measurements across scrapes

At `5f1cd61c6` the [report](../../internal/soak/report.go) checks the
volumes observed on each target across successful scrapes. On a failed
filesystem read the [node exporter](../../cmd/node-agent/system.go)
drops free bytes and emits a zero readability gauge. Looking only at
the final free byte series previously let eight incomplete or invalid
histories pass, including a failed read followed by recovery.

The [tests](../../internal/soak/filesystem_test.go) now require both
gauges on every successful scrape for each observed volume. They cover
missing, negative and contradictory values and the exact boundary of the
configured tolerance. Combined reports fail when one tenant records an
unreadable volume even though the other records a healthy one. A target
that never reports either gauge cannot establish monitored disk coverage.
Operators must still configure the intended node volumes. No reclamation
duration or physical release is inferred.

Native ARM64 `go test -race -count=1 ./internal/soak` passed 107 top-level
tests with the two Linux shell canaries skipped. Vet passed. The Linux
ARM64 test binary passed all 109 in a network-disabled, capability-dropped
container with private temporary storage, including both canaries.

### Earlier tenants in the capacity ladder

The follow-up separates missing evidence from measured disk growth.
In a shared workload a later tenant can finish cleanup, so the load
ladder treats earlier tenants' disk usage comparisons as informational.
A later tenant cannot recover a missing reading. The report now emits
`filesystem_evidence_<volume>` for that failure, which disqualifies the
step regardless of finish order. All 79 proposal tests, the native soak
race run and 109 Linux soak tests passed after the change.

## Capacity at the measured peak

The [capacity replay](../../internal/soak/capacity_evidence_test.go)
reproduced a five-machine peak that inherited disk reservation and
available CPU values from an earlier one-machine observation. A missing
final disk reservation also passed as zero. The [report](../../internal/soak/report.go)
now takes both resource maps from the selected peak scrape. Its
[measurement check](../runbooks/soak.md#report-and-leak-checks)
rejects missing gauges, extra label variants, invalid counts and
an exporter that has yet to complete its first database snapshot.
Combined replay failed when one tenant lacked a memory measurement.
The [proposal tests](../../scripts/lab/capacity_proposal_test.py)
also rejected an earlier tenant's failed measurement.

On macOS ARM64, 17 selected soak tests and the capacity latency package
passed with race detection. Vet passed for the soak package and all
87 proposal tests passed. These tests used local fixtures. They establish
neither database freshness nor installed capacity. The multi-day soak and
owner decision remain open.

```sh
go test -p 1 -race -count=1 -run 'Test((Combined)?(Capacity|Filesystem)Evidence|Combine|MissingLeakEvidenceFails|LeakAfterIdleBaselineFails)' ./internal/soak
go test -p 1 -race -count=1 ./scripts/lab/capacity-latency
go vet ./internal/soak
python3 -B -m unittest discover -s scripts/lab -p capacity_proposal_test.py
```

## Latency measurements and recorded zeroes

The [offline appendix tests](../../scripts/lab/capacity-latency/zero_test.go)
used a successful zero-duration resume and an explicit zero metric.
Eight malformed variations passed before the fix even with matching
file counts and hashes. The [shared readers](../../internal/soak/record.go)
now reject missing, null or duplicate event durations and null or
duplicate sample values. The [private check](../../scripts/lab/capacity-latency/main.go)
also rejects missing, null or duplicate summary ranks. It compares
the writer's numbers without rounding adjacent integers above 2⁵³
or reducing a small decimal to zero. Object order and spacing can vary.

The [Markdown test](../../internal/soak/latency_evidence_test.go)
separates no successful observations, zero and positive sub-millisecond
durations. Existing JSON output fields remain unchanged. No installed
latency, throughput or SLO follows from these synthetic recordings.

On macOS ARM64, 29 selected soak tests and all eight latency appendix
tests passed with race detection. Vet passed for both packages.

```sh
go test -p 1 -race -count=1 -run '^Test(ClientLatencyRows|ReplayChecksEveryRecordedFile|RecordedSampleConsistency|SteadyScrape|Drain|CleanupEvents|CanaryMust|CanarySuccess|CapacityEvidence|FilesystemEvidence|Combine|MissingLeakEvidenceFails|LeakAfterIdleBaselineFails)' ./internal/soak
go test -p 1 -race -count=1 ./scripts/lab/capacity-latency
go vet ./internal/soak ./scripts/lab/capacity-latency
```

### Decimal precision on replay

Five further synthetic changes passed at `beddcc6b2`. Tiny positive
durations and gauges became zero, a duration rounded to 120 seconds,
an adjacent gauge above 2⁵³ rounded down and a changed steady interval
rounded to 179 seconds. The tests updated each affected JSONL digest.
The readers now require event durations and sample values to match the
recorder's JSON spelling, so even equivalent reformatting such as `0.0`
in place of `0` is rejected. The appendix checks the raw
`steady_seconds` against the regenerated report, as it does for ranks.
The round-trip control covers signed zero, finite extremes and the
recorder's transitions between decimal and exponent forms.

## Control-plane admissions and interrupted cleanup

The [lifecycle test](../../internal/httpapi/soak_lifecycle_integration_test.go)
used the production soak client and HTTP handler with PostgreSQL 16.16.
It admitted a second machine and checked desired and observed state
through create, stop, restart and suspend admission. The fixture supplied
the node acknowledgements, running observations and stop receipt. It
verified that stopping released compute while retaining disk reservations.
No guest memory was captured or uploaded.

The [snapshot test](../../internal/httpapi/soak_snapshot_integration_test.go)
polled four seeded snapshots over loopback TLS and compared them with a
separate recovery catalog client. A transfer hold refused deletion. An
eligible deletion entered `deleting` with its 256 MiB reservation intact.
Before the fix, the soak client discarded both the suspend and snapshot
deletion operation IDs. Both now match the committed database rows.
A separate decoding test distinguishes the resume command from the
earlier suspend operation in the same response.

The connection-loss test discarded an HTTP 202 response after a real
create committed. PostgreSQL held one additional machine. The runner
and regenerated report both failed `drain_complete` with one unresolved
admission. The test removes the disposable schema after checking the row.
The [interrupted admission fixtures](../../internal/soak/runner_admission_test.go)
also cover lost snapshot capture and restore responses in memory.

A [separate HTTP fixture](../../internal/soak/api_rotation_test.go) drove
1,025 synthetic creations through three client directories with 400,
400 and 225 retained request files. A failed replacement login formerly
left the inventory reader without a client. The prior client now survives
the failed rotation. A login failure before submission incurs no unresolved
charge and the next attempt submits once.

Run with a dedicated disposable PostgreSQL test database configured
through `SHAPEBOX_TEST_DATABASE_URL`.

```sh
go test -race -count=3 -tags integration -run '^TestSoak' ./internal/httpapi
go test -race -count=1 ./internal/soak ./cmd/soak-harness ./scripts/lab/capacity-latency
```

All three HTTP tests passed three times with race detection. No test
schemas remained. The local metrics fixture supplies no capacity or
latency baseline. Installed storage pressure, concurrent snapshots and
the uninterrupted 72-hour workload remain open.

## Workload timing on 15 December

At `d0140b131` the [workload check](../../internal/soak/report.go)
requires every non-drain event to belong to that tenant's steady interval.
Previously a valid failure followed by a success after drain could pass
the run check. A success with an error could also count as valid. Both
[regressions](../../internal/soak/drain_evidence_test.go) now refuse
the single and combined run evidence. The runner joins workers before
starting drain. The independent canary verdict remains separate.

The soak package and harness passed three times with Go race detection
at `a78017aba`. No installed time accrued toward the 72-hour requirement.

## Storage pressure evidence on 15 December

At `211c7e015` a runner configured for storage pressure passed with
only a successful create. It also passed with a failed pressure command
at the allowed action failure ratio. In both cases its combined report
passed when a second tenant completed a pressure command.

At `9b6b97615` the [per-run check](../../internal/soak/report.go)
requires a successful command in the configured runner’s own steady
interval. The [offline tests](../../internal/soak/pressure_evidence_test.go)
exercise the runner with simulated guest exit codes 0 and 1, then replay
single and overlapping recordings. They cover missing, failed, malformed
and mistimed events, valid evidence and a tenant with pressure disabled.

```sh
go test -race -shuffle=on -count=3 ./internal/soak -run '^TestStoragePressure'
```

All three tests passed in three shuffled race-enabled runs on macOS
alongside 36 related reporting tests. Go vet passed for the soak package
and harness on macOS ARM64 and for Linux AMD64 with cgo disabled.
No guest data was written. Sustained disk pressure, concurrent snapshots
and the 72-hour installed run remain open for M7-04.

## Checkpoint cycle evidence on 15 December

At `a7792440e` a successful stop/start canary could satisfy a runner
configured for checkpoint cycles even when only another tenant completed
a suspend and resume. Both the single and combined reports passed.
The [new check](../../internal/soak/checkpoint_evidence.go) follows
the worker and machine across the cycle. It accepts unrelated concurrent
traffic and rejects split, failed, out-of-order or incomplete sequences.

The [offline regression](../../internal/soak/checkpoint_evidence_test.go)
exercised 12 recording cases and two repeated simulated cycles with
canaries on and off. All 43 selected tests passed in three shuffled
race-enabled runs on macOS. Go vet passed for the soak package and
harness on macOS ARM64 and Linux AMD64 with cgo disabled.

The drain fixture without steady deletes now leaves snapshots to the
mixed workload. Otherwise all slots can end up stopped before either
pressure or checkpoint work begins. Both clean drain tests passed eight
times each under race detection with a temporary in-memory metrics
transport in place of loopback HTTP. This evidence establishes report
behavior only. The installed 72-hour workload remains open.

### Loopback and operation IDs

At `796d914ae` the two clean drain tests each passed 100 times with
a loopback HTTP metrics server and race detection. A separate single-core
run passed both tests and three canary tests eight times each. No random
workload failure reproduced. Three shuffled race runs of the soak package
and harness on macOS recorded 420 top-level passes. The two Linux guest
script tests skipped in each run.

Three additional recording cases exposed a different problem at that
revision. Single and combined reports credited cycles missing either
operation ID or using one ID for both actions. The checker now requires
distinct, nonempty IDs. The fake cluster returns a separate handle per
admitted action. These comparisons use private event records. No operation
ID goes into the report.

After the correction, the three operation and cycle tests and both clean
drain tests each passed 20 times with race detection. The full command
below again recorded 420 top-level passes with the same six skips.

```sh
go test -race -shuffle=on -count=3 ./internal/soak ./cmd/soak-harness
```

## Overlapping snapshot waits under simulated pressure

The [S35 rehearsal](../../internal/soak/snapshot_overlap_test.go) uses the
runner from `526443147` with an in-memory cluster. Two workers stop
distinct machines and reserve slots for restored machines. The fixture
holds both snapshot readiness responses until a third worker attempts
another create at the five-machine limit and runs a simulated pressure
command on the remaining running machine. The runner refuses the extra
create and records one successful pressure command.

When both workers finish, the recording contains two restores, two
successful disk marker verifications and two snapshot deletions. Drain
deletes five machines. Canceling one worker after snapshot admission
instead records one canceled capture wait and one verified restore.
The canceled worker releases its fork reservation. Drain removes its
tracked snapshot and all four machines. Neither case leaves a tracked
snapshot or saved canary record.

```sh
go test -race -count=100 -shuffle=on -run '^TestSnapshotRestoreOverlapWithPressure$' ./internal/soak
GOMAXPROCS=1 go test -race -count=20 -run '^TestSnapshotRestoreOverlapWithPressure$' ./internal/soak
```

Both commands passed on macOS ARM64. Go vet passed for that platform
and Linux AMD64 with cgo disabled. An isolated Go overlay that omitted
the reservation release in the failed capture path caused the cancellation
case to fail. The fixture overlaps client waits only. It simulates the
guest write and does not measure storage contention or concurrent disk
copies. Installed overlap and the uninterrupted 72-hour run remain open.

### Session and endpoint replay on 25 December

The [guest session cases](../../internal/soak/guest_session_evidence_test.go)
give the second tenant a valid session. The first must supply its own
successful guest command from a configured session worker. An ordinary
exec, failed command or late result cannot meet the check. Browser replay
also checks the selected kind, worker and machine. A reported integrity
error with a zero count fails, as does a set of counts whose sum would
wrap an integer.

The [endpoint cases](../../internal/soak/active_endpoint_test.go) exercise
both directory orders for simultaneous active counts. A missing sparse
series and an explicit zero agree. A conflicting count fails even when
the other tenant would have supplied a clean final sample.

Race tests passed locally for the soak package and CLI on macOS ARM64.
Vet passed for macOS ARM64 and Linux AMD64. These synthetic replays
establish [report behaviour](../runbooks/soak.md#session-evidence-and-simultaneous-leak-readings).
They provide no installed guest, sustained load or elapsed soak evidence.

### Browser action correspondence on 25 December

[Replay tests](../../internal/soak/stream_actions_test.go) cover missing
and surplus records, failure attribution and independent worker ordering.
The latency reader applies the same check. Capacity proposal tests also
reject inflated session counts when a kind lacks traffic, and inconsistent
integrity verdicts. A matching summary alone cannot establish that the same
worker performed both actions. This fixture evidence leaves the installed
72-hour run and independent host observations open.

### Shared browser coverage and restore checks on 25 December

[Browser tests](../../internal/soak/browser_coverage_test.go) exercise
staggered tenants, shared boundaries, unused kinds and missing action
records. A gap exactly at the chosen limit passes. Shortening that limit
by one nanosecond fails. Replay rejects repeated and unknown kinds.

[Restore tests](../../internal/soak/snapshot_restore_evidence_test.go)
exercise the runner and a pair of tenants where only one restored a
snapshot. A mismatched worker, reused machine or operation, or misplaced
canary cannot earn credit. The event sequence does not independently
identify the snapshot bytes. Compare the source and restored data in the
installed rehearsal. Capacity tests bound the sum of checkpoint and
restore verifications by the recorded canary count.

### File transfers and step latency on 26 December

The [replay cases](../../internal/soak/stream_evidence_test.go) require
one upload and at least one verified download before a file session
earns coverage. Stream count, transfer limit and payload bytes must
agree with completed steps. An interrupted download can leave partial
traffic in a failed session.

Each completed step contributes one latency observation. Replay checks
the bucket count, total observations and the bucket containing the
maximum. Pooling refuses step-count overflow. Removing the sum or
maximum, or replacing a zero bucket with null, initially passed the
reader. All three are now rejected and explicit zero durations pass.
The soak and capacity latency packages passed under the race detector
and vet. The required uninterrupted 72 hours remain outstanding.
