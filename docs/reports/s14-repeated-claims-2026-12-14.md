# Repeated project claims and reservation release, 14 December 2026

The [integration test](../../internal/machines/scheduling_progress_integration_test.go)
uses eight projects sharing two simulated nodes with one slot each. Each
project can hold one machine, one vCPU, 768 MiB of memory and 768 MiB of disk.
Requests start together at a barrier. Each project reuses its key after
`no_capacity` and advances to a fresh key after admission.

## Progress under contention

The first 16 rounds keep demand at eight claims for two slots. Each
successful project can immediately compete again next round. The test
records each project's wins and longest consecutive run of refusals.
Neither statistic is an acceptance threshold. The scheduler uses first-fit
placement and supplies no queue position to an unsuccessful caller.

The final four rounds start with one pending claim per project. Clients
retry refusals and submit no further work after a win. Exactly two claims
must succeed per round as the backlog falls from eight to six, four, two
and zero. This bound depends on the fixture retiring both machines before
each new round. It does not bound waiting time for clients in production.

## Reservation lifecycle

Each admission must preserve the project, assignment, generation, request
event and resource charges. Every refusal must return an empty machine.
The simulated node acknowledges the create, then reports a stopped runtime
without a successful boot. Compute is released, but the disk stays charged
through delete authorization. The matching delete receipt releases the
disk. Replaying a retired key must recover the original admission.

The test checks project and node limits in independent database snapshots
at saturation and after release. Each round leaves zero live reservations.
Each admitted machine contributes one reservation, one incarnation, one
command receipt, two operations, three transitions and seven outbox events
to the cumulative totals.

The [queued retry test](s14-queued-placement-2026-12-14.md) separately covers
an interrupted commit. The [two-host drill](../runbooks/lw18-two-host-lab.md)
still requires independent hosts and physical resource observations.

## Verification

**All ten runs cleared the finite backlog. Under sustained competition,
two runs included a project refused 15 rounds in a row.** Across the 80
project observations, wins ranged from one to eight out of 16 attempts.
Five observations had only one win. Fourteen included at least ten
consecutive refusals. These runs show that a full pool can coexist with
long gaps in service to an individual project. They provide no guarantee
against starvation under continuing arrivals.

| Phase across ten runs | Rounds | Competing claims | Admitted | No capacity |
| --- | ---: | ---: | ---: | ---: |
| Continuing arrivals | 160 | 1,280 | 320 | 960 |
| Finite backlog | 40 | 200 | 80 | 120 |

The 400 additional post-deletion replays are excluded from competing
claims. All preserved the original assignment. No scheduler behavior or
quota defaults changed.

The test and vet passed on a clean archive of `55a9b0e07` with Go 1.27.3
on macOS ARM64. A disposable PostgreSQL 16.16 cluster used a private Unix
socket with no TCP listener. No `machines_test_%` schemas remained before
cluster shutdown and removal.

```sh
go test -p 1 -race -v -count=10 -tags integration -timeout=5m \
  -run '^TestSchedulingRepeatedClaimsAndDrain$' ./internal/machines
go vet -tags integration ./internal/machines
```
