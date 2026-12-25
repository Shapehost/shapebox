# S35 local resilience drill rehearsal, 14 December 2026

All eight [drill templates](../runbooks/resilience-drills.md) passed a
[synthetic CLI replay](../../cmd/lab-resilience-drill/main_test.go).
Each filled template validated. Removing each required observation in
turn, omitting cleanup confirmation or reporting a deviation invalidated
a pass. A failure with a deviation and an abort without observations kept
their original verdicts. CLI status `valid` means the record is acceptable
for its stated verdict.

Before the fix, the [validator](../../internal/resiliencedrill/record.go)
accepted PostgreSQL outage passes at zero and at 119.999999999 seconds.
The [boundary tests](../../internal/resiliencedrill/record_test.go) now
reject both, accept 120 and 121 seconds and retain shorter failed or
aborted attempts. They also cover the five-minute power loss minimum.
Timestamps alone cannot confirm the fault or its effects.

## Rehearsal coverage

| Drill | Local checks exercised | Examples still requiring installed evidence |
| --- | --- | --- |
| Network partition | Runtime preservation and command retry | Guest continuity during the selected partition variant |
| Host power loss | Checkpoint authority and single use | Independent power log, fencing and journal survival |
| Database outage | Readiness failure and probe cache bounds | In-flight mutation responses and recovery under load |
| Object store outage | Three interruption points and acknowledgement loss | Three worker passes during outage and cross-node restore |
| Node certificate rotation | Lost replies, restart and journal preservation | Installed rotation and resume across the change |
| Execution key rotation | Retired key limits and live trust changes | Execution during the installed transition |
| Node drain | Maintenance safety, provenance and transitions | Placement and bound resume while draining |
| Upgrade with suspended checkpoints | Dependency refusal and compatibility checks | Installed upgrade and checkpoint disposition |

All 26 distinct non-integration tests referenced by the
[catalog](../../internal/resiliencedrill/catalog.go) passed across macOS
and Linux ARM64. The native run passed 19. Six node client tests needed
Linux journal support and one installer test was Linux-only. Both packages'
catalog tests passed in a local Linux container with networking disabled,
all capabilities dropped and private temporary directories. Database
integration references were outside this rehearsal.

`go test -race -count=1 ./internal/resiliencedrill ./cmd/lab-resilience-drill ./internal/soak ./cmd/soak-harness`
passed on macOS, as did vet for both drill packages. The
[short soak checks](s35-soak-evidence-2026-12-14.md) and this replay
provide no installed drill verdict or elapsed soak time. The 72-hour
run remains on hold.

## Network partition timing on 25 December

The earlier validator allowed a network partition pass with identical
injection and removal timestamps. A nonempty `fault_window` observation
could describe either variant without identifying the transition.

The [record cases](../../internal/resiliencedrill/record_test.go) cover
the five-minute blackhole boundary, the 30-second RST boundary, absent
and out-of-window transitions and removal at the instant partial access
starts. They retain short failed or aborted attempts and reject a network
variant attached to another drill. The [CLI cases](../../cmd/lab-resilience-drill/main_test.go)
use both variants in the generated template. Race tests and vet passed
locally for the validator and CLI. These synthetic timestamps
cannot establish actual isolation, guest continuity or cleanup. Installed
execution remains pending.

## Object store outage timing on 25 December

The [record validator](../../internal/resiliencedrill/record.go) requires
a named injection point, an explicit stored chunk count and three distinct,
ordered publication worker passes inside the outage for a passing record.
The local drill library and CLI race tests passed. They check the structure
of the record. Independent review must still compare the object listing,
request trace and publication journal with the stated injection point.

The [node fixture](../../internal/nodeclient/publication_outage_test.go)
previously allowed two backoff deferrals after the first rejection. It now
advances the retry clock and checks for a new backend refusal on each pass,
with zero, one or two stored chunks as appropriate. The Linux CI step
requires all three named variants. Local execution stopped at the Linux
journal prerequisite before injection. Linux vet passed. Real S3 timeout,
staging pressure and cross-node restore results remain open.

The [hosted Linux node job](https://github.com/Shapehost/shapebox/actions/runs/51852631477/job/160308814095)
at `b3bf35aa2` passed the named `before_first_put`, `mid_upload` and
`at_manifest` cases. Each reached three new backend refusals, preserved
the pending journal and recovered with one completion. The backend and
retry clock were simulated.
