# LW7 recording counts and latency ranks, 14 December 2026

The [proposal generator](../../scripts/lab/capacity_proposal.py) at
`a593a6eea` checks version 1 summaries before selecting any ladder step.
A passing `recorded_run` with contradictory totals causes exit 2 without
writing a proposal. A failed recording still ends the ladder and leaves
earlier valid steps eligible. Historical unversioned receipts retain
their original output.

| Manifest file | Corresponding report total |
| --- | --- |
| `samples.jsonl` | All samples grouped by phase, including unsuccessful scrapes |
| `events.jsonl` | Attempts across distinct actions, including drain and failed events |
| `streams.jsonl` | Sessions across distinct stream kinds, with an omitted summary allowed for zero sessions |

Failure categories must sum to failures for each action or stream kind.
The [Go harness](../../internal/soak/report.go) computes client percentiles
from successes alone. For 99 successes, p99 and maximum refer to the same
observation. For 100 successes they can differ. The generator checks
ordering, equal ranks and zero values when there are no successes. The
[LW7 table](../runbooks/lab-load-test.md) now reports the counts for the
tenant selected independently for each latency row.

## Local verification

The new tests reproduced 20 failures before the fix. In a clean archive
at `a593a6eea` the following checks passed.

- All 79 [proposal tests](../../scripts/lab/capacity_proposal_test.py) on
  Python 3.9.6, 3.12.13 and 3.13.13, with warnings treated as errors.
- The [private latency suite](../../scripts/lab/capacity-latency/main_test.go)
  and the soak tests for manifest publication, incomplete runs and missing
  steady actions under the Go race detector.
- A temporary export of the Go latency fixture supplied only `run.json`
  and `report.json` to the Python loader. It accepted three samples,
  102 events and zero sessions. The synthetic events included one resume
  and 101 create attempts. The 100 successful creates had a p99 of 99
  seconds and a maximum of 100 seconds.

These checks establish internal consistency. Verification of the file
digests and recomputation of the measured percentiles still require the
private recordings. No installed LW7 ladder, LW11 soak, reference host
qualification or owner approval of [capacity limits](../operator/supported-capacity.md)
is implied by this synthetic exercise.

## Timing and verdict consistency

At `09eed67f3` the generator preserves integer nanoseconds when comparing
Go timestamps, including different offsets. Previously two finishes one
nanosecond apart counted as a tie. A shared leak failure on the earlier
tenant could wrongly disqualify the step. Equal instants still count as
ties. A steady phase one nanosecond shorter than the configured duration
now refuses even if a rounded report would otherwise appear consistent.

For version 1 reports the loader also checks each verdict and compares
the boolean pass flag with the Go harness rule before classifying shared
failures. Seven invalid or inconsistent verdicts previously passed through
the reader. The historical `recorded_run` check predates manifests
(`ced503458` before `b6da5bbc2`), so its presence alone does not require
a manifest. Historical unversioned receipts cannot establish digest coverage.

All 84 tests passed on Python 3.9, 3.12 and 3.13 with warnings treated
as errors. A temporary export from the real Go latency test fixture
passed the Python loader with one baseline, one steady and one final
sample. The Go latency package passed with race detection. All inputs
were synthetic. The recorded duration and worker limits for an installed
load test still require their own review.

## Intermediate HTTP histogram series

The [private latency checker](../../scripts/lab/capacity-latency/main.go)
now checks the series keys of every successful scrape of the chosen
control plane. A series present only during the steady phase can disappear
from the baseline and final comparison. The checker derives the permitted
keys from its fixed routes and the [instrument's bucket boundaries](../../internal/metrics/http.go).

Five [synthetic recordings](../../scripts/lab/capacity-latency/main_test.go)
previously produced an appendix with an unknown route, an excluded
streaming route, an extra tenant label, an unexpected bucket or an
unlabeled count in the intermediate scrape. The fixtures recompute the
recording digests and report after each change. All five now return a
fixed histogram error with no appendix. An unrelated metric sharing the
name prefix still passes.

The following local checks passed. They used no live scrapes and establish
no installed capacity or latency target.

```sh
go test -p 1 -race -count=1 ./scripts/lab/capacity-latency ./internal/metrics
go vet -p 1 ./scripts/lab/capacity-latency
```

## Shared steady time across tenants

Two synthetic harness processes started together and each recorded at
least 20 minutes of steady time. The [capacity proposal](../../scripts/lab/capacity_proposal.py)
previously counted both tenants when the first drain coincided with the
second steady start or preceded it by one nanosecond. Both cases now give
exit 2 without writing a proposal, matching the [combined soak check](../../internal/soak/combine.go).
The [fixtures](../../scripts/lab/capacity_proposal_test.py) also cover a
one-nanosecond overlap across time zones, a third tenant missing phase
times and a failed recording after a valid step.

All 87 capacity tests passed locally on Python 3.9, 3.11, 3.12 and 3.13.
The overlap establishes only that all processes reported a common steady
interval. Installed workload measurements and owner approval remain open.

```sh
(cd scripts/lab && python3 -B -W error -m unittest capacity_proposal_test)
go test -p 1 -race -count=1 -run '^TestCombineRequiresConcurrentSteadyPhases$' ./internal/soak
```

## Workload verdicts on 15 December

At `3605bee8a` the [proposal generator](../../scripts/lab/capacity_proposal.py)
accepted a version 1 run with checkpoint cycles and storage pressure enabled,
no pressure actions and neither workload verdict. The loader now checks
the tenant ID, verdict and count for both configured workloads. It rejects
duplicate JSON members before a repeated zero weight can hide a workload.
A failed recording still ends the ladder and preserves earlier valid steps.

The [proposal suite](../../scripts/lab/capacity_proposal_test.py) passed
94 tests each with warnings as errors on Python 3.9.6, 3.11.15, 3.12.13
and 3.13.13. The private latency tests passed under the Go race detector.

A temporary Go fixture used the [recorder](../../internal/soak/record.go),
`BuildReport` and `Combine` with synthetic events. It varied checkpoint
cycles, storage pressure and state canaries independently, then repeated
all eight combinations with the first tenant omitting the pressure and
checkpoint actions. The Python loader imported 32 individual version 1
reports. All 16 two-tenant ladder decisions matched the combined harness
verdict. Six failed because the first tenant lacked required work.

Only the Go harness checked private event order and operation identities.
The summary checks establish count bounds. Installed load measurements,
storage pressure and guest recovery remain open.

### Canary and publication verdicts

At `2463c2f1e` the reader accepted five checkpoint cycles with canaries
enabled when only one verification qualified or the verification verdict
was absent. It also accepted a passing publication verdict for four of
five attempts. The updated reader rejects those reports. A report that
correctly fails with four verified restores and one failed attempt still
ends the ladder normally.

A temporary fixture generated twelve version 1 recordings using the Go
[recorder](../../internal/soak/record.go) and [BuildReport](../../internal/soak/report.go).
With canaries on and off, it covered disabled publication, success,
missing attempts, invalid operation identity, a failed attempt and mixed
success and failure. The Python step decisions agreed with all twelve
reports, including eight failures. This comparison used synthetic events
and single-tenant steps only.

All 98 proposal tests passed with warnings as errors on Python 3.9.6,
3.11.15, 3.12.13 and 3.13.13. Four focused Go tests passed with the race
detector. Historical unversioned receipts keep their previous treatment.
Installed workload evidence remains outstanding.

## Session and snapshot checks on 26 December

The version 1 proposal reader now validates each tenant's guest sessions
and snapshot budget when the recording check passes. The summary bounds
the successful session count. Only the harness sees worker identity and
event timing. Historical unversioned receipts retain their prior treatment.

A temporary Go test overlay exported the single-run reports generated by
`TestGuestSessionEvidence` and `TestSnapshotAttemptReconciliation`. The
negative duration case was rejected before a report was produced.
The Python workload reader accepted all 16 consistent reports, preserving
one passing and eleven failing session verdicts and one passing and three
failing budget verdicts. Removing the relevant verdict in each case left
all 16 acceptable to the workload reader at `a8c25555a`. The corrected
reader refused all 16 shortened inputs.

The 108 Python proposal tests passed with warnings treated as errors.
The Go guest session, snapshot budget and reconciliation tests passed
three times with the race detector. These synthetic reports supply no
installed capacity point or soak duration.

## Machine and process readings on 26 December

At `4d5d131de` an additional labeled running series could inflate the
peak. Duplicate samples could overwrite one another and negative or
fractional counts could pass. The [scrape tests](../../internal/soak/accounting_scrape_test.go)
and [replay tests](../../internal/soak/capacity_evidence_test.go) now
reject these cases. The peak uses only the exact running series. When
machine states appear, every successful scrape of that target must
include running, even at zero. Legacy recordings without the entire
family remain readable.

A temporary comparison passed 17 Go fixture reports to the Python
process checker. Removing the process verdict or garbage collection
check in turn caused 34 refusals. The version 1 recording preserved the
zero pause omitted by Go during serialization. The other 16 reports
were unversioned and retained the earlier treatment of absent readings.
The proposal suite passed 112 tests with warnings treated as errors.
No installed measurement or D-06 decision follows from this comparison.
