# Supported capacity (skeleton)

Status: **SKELETON. No value on this page has been measured or confirmed.**
Every value reads "pending LW7 measurement". This page sets out the layout,
what each limit means and how each will be measured, so that the LW7 numbers
and the owner's D-06 answers can go straight in. Until they do, **this release
documents no supported capacity.** Do not size a deployment from this page.
OPS-02 (a proposed beta blocker) stays open
([register](../security/findings-register.md#ops-02)).

It answers the M7 exit-gate clause "documented supported capacity"
(`docs/implementation-tracker.md:558`) once it is filled in. The
[M6/M7 exit-gate audit](../reports/m6-m7-exit-gate-audit-2026-11-30.md) lists
it as G7.3 gap (b) and slice M7-S4.

## How a value gets onto this page

1. **Measure (LW7).** The coordinator runs the
   [multi-process load test](../runbooks/lab-load-test.md) ladder on lab02,
   L0 to L4 (`docs/runbooks/lab-load-test.md:112-125`). Each step's
   `report.json` is a receipt. LW7 needs LW1 first
   (`docs/lab-evidence-plan.md:172`). It has not run.
2. **Propose.** `scripts/lab/capacity_proposal.py --run-root <copy of the LW7 run root>`
   turns those receipts into the D-06 proposal table
   (`docs/runbooks/lab-load-test.md`, "Capacity proposal"). The capacity point
   is the last step before the first step that failed or hit a capacity
   refusal, which the runbook defines (`docs/runbooks/lab-load-test.md:180-182`).
   Each proposed value names its step and the report file it came from.
   Keep the [p95 and p99 appendix](../runbooks/lab-load-test.md#private-latency-check)
   for each tenant. The summary alone cannot establish p95 or distinguish
   the last HTTP bucket from overflow.
3. **Confirm (D-06).** The owner answers each row `confirm` or with a
   changed value. Decisions brief item 7 sets the method, "You generate, I
   confirm" (`docs/decisions-brief.md:154`); S3 covers the related recovery
   objectives (`docs/decisions-brief.md:252-253`).
4. **Publish.** Only confirmed values replace "pending LW7 measurement" below,
   each with a link to the LW7 report (`docs/reports/lw7-load-baselines-<DAY>.md`)
   and the owner's answer. The page then names the release it applies to.

## Scope of the statement

| Question | Answer today |
| --- | --- |
| Which release? | pending LW7 measurement (LW7 measures release N, installed in LW1) |
| Which host? | pending LW7 measurement. LW7 measures one **nested-VM** host (lab02) with a test signing key. That is not reference hardware. Reference hardware is LW18 and needs H-HOST (`docs/lab-evidence-plan.md:194`). Whether nested numbers are enough for a *beta* statement is an open owner question (audit, G7.3 gap (d)) |
| Which workload? | pending LW7 measurement. The fixture template, with the soak mix `create 3, stop_start 3, delete 2, snapshot 1, checkpoint_cycle 2, storage_pressure 2` (`docs/runbooks/lab-load-test.md:127`) |
| How many control-plane processes? | One. Two processes on one database is not a documented layout (`docs/runbooks/lab-load-test.md:52-58`) |
| How many nodes? | One. Placement and quota across nodes are covered separately in [scheduling capacity evidence](../scheduling-capacity-evidence.md) |

## Limits

Each value is per node, for the workload above.

| Limit | What it means | Measured by | Margin rule (proposal) | Value |
| --- | --- | --- | --- | --- |
| Machines per node | Running machines of the fixture shape one node holds while lifecycle, snapshot and checkpoint actions keep succeeding | `capacity.peak_running_machines` at the capacity point | 75 % of the measured point, rounded down; the headroom is for checkpoint resume copies and staging | pending LW7 measurement |
| Concurrent tenants per node | Separate users, each with their own project, acting at the same time | number of harness processes at the capacity point | that count | pending LW7 measurement |
| Create to running, p99 | Client-observed time from the create request to the machine reported `running` | the `create` event p99 in each tenant's `report.json` (worst tenant) | measured × 2, rounded up to the second | pending LW7 measurement |
| Suspend, p99 | Client-observed time from suspend to `suspended` | the `suspend` event p99 (a `checkpoint_cycle` pick records it, `internal/soak/runner.go:638-649`) | measured × 2 | pending LW7 measurement |
| Resume, p99 | Client-observed time from resume to `running` | the `resume` event p99 | measured × 2 | pending LW7 measurement |
| Control-plane API p99 per route class | Server-side request latency, by `route_class` | `shapebox_http_request_duration_seconds` on the control-plane target (`docs/observability.md:76`). Verify the bucket delta for a reported 30 s. Overflow has no finite upper bound | measured × 2 for finite upper bounds | pending LW7 measurement |
| Control-plane and node-agent memory | Resident memory at the proposed load, and the alert threshold above it | peak of `shapebox_process_resident_memory_bytes` per target | alert at 1.5 × peak | pending LW7 measurement |
| GC pause p99 | Go GC pause p99 of each process | the final sample of `shapebox_go_gc_pause_p99_seconds` (the report keeps no worst sample) | the soak tolerance, if the measured value is at or below it | pending LW7 measurement |
| Soak concurrency (LW11) | The load the 72 h soak runs at | derived from the machine and tenant proposals | proposed tenants and machines, `workers` 2 each | pending LW7 measurement |

## What this page will not cover

These stay open after LW7. Each one is recorded where it belongs:

- **Browser streams.** Without its optional `stream` action the harness
  models sessions as guest exec. The `stream` action drives terminal,
  desktop and file WebSockets, but has run only against an in-process fake
  gateway; preview is never driven (BRW-24;
  `docs/runbooks/lab-load-test.md:41-51`). Stream and relay limits are the
  per-node shares in [request limits](request-limits.md) and
  [known gaps](known-gaps.md).
- **Several control-plane processes** and the SEC-28 shared-budget probe
  (`docs/runbooks/lab-load-test.md:52-58`).
- **Days-long behaviour.** p99, memory growth and GC over days are the LW11
  soak ([soak runbook](../runbooks/soak.md)).
- **Reference hardware and two hosts** (LW18, H-HOST).
- **Android machines.** The Android managed contract has its own host
  requirements. See the [M6/M7 exit-gate audit](../reports/m6-m7-exit-gate-audit-2026-11-30.md), G6.
- **Per-guest network limits** have their own page:
  [guest network limits](guest-network-limits.md). LW6 measures them, not LW7.

## Related

- [Multi-process load test](../runbooks/lab-load-test.md), the LW7 procedure and the proposal table
- `scripts/lab/capacity_proposal.py` and its fixture receipts in `scripts/lab/testdata/capacity_proposal/` (synthetic: they test the generator and are not measurements)
- [Lab evidence plan](../lab-evidence-plan.md), LW7, LW11 and LW18
- [Decisions brief](../decisions-brief.md), item 7 (D-06)
