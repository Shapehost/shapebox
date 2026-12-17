# M2-01 capacity during a queued resume, 14 December 2026

The [new integration test](../../internal/machines/scheduling_resume_capacity_integration_test.go)
checks a create from one project while a second project resumes a
suspended machine on its original node. Earlier [scheduler tests](../../internal/machines/scheduling_capacity_integration_test.go)
covered competing creates and a create racing checkpoint capture.

The test used the production store at `8a367e98c`, PostgreSQL 16.16 on
a private Unix socket, Go 1.27.3 and macOS ARM64. The two qualified
node records, runtime and suspend receipts were synthetic. No guest ran.

## Capacity boundaries

Each machine reserves one vCPU, 768 MiB of memory including overhead and
768 MiB of disk including snapshot headroom. Once the source exits, node A
still holds the machine's disk and a 1,728 MiB checkpoint reservation.
Node B has one free slot. Only node A can resume this checkpoint.

A PostgreSQL table lock delays the create's outbox insert after placement.
The test observes the create waiting for that lock and the resume waiting
for the create before releasing the lock. The driver reports a missing
commit acknowledgement after either committing or rolling back the create.
The caller retries with the same key.

| Node A memory / disk, MiB | Create outcome | Resume outcome | Create retry |
| --- | --- | --- | --- |
| 1,536 / 3,264 | Committed on A | Admitted on A | Replayed A |
| 1,535 / 3,264 | Committed on A | Refused until A gained 1 MiB | Replayed A |
| 1,535 / 3,264 | Rolled back | Admitted on A | New placement on B |
| 1,536 / 3,263 | Committed on B | Admitted on A | Replayed B |

The refused resume left the checkpoint suspended, both disk holds intact
and no resume attempt. Adding 1 MiB allowed a fresh admission with the
original key. Every successful resume produced generation two on A and
replayed the same command. The test checks both nodes' final resource
totals and the project and node limits.

## Reproduction

Set `SHAPEBOX_TEST_DATABASE_URL` to a disposable PostgreSQL 16 database
with permission to create schemas. From the repository root run

```sh
go test -tags=integration -race -v -shuffle=on -count=3 \
  -run '^TestScheduling(ResumeBehindUnconfirmedCreate|CountsCheckpointHeadroom|CreateRacesCheckpointReservation)$' \
  ./internal/machines
```

All three tests passed three times with the race detector and shuffle
seed `1797266303848318000`. All 12 queued resume cases passed. Integration
vet passed, no fixture schemas remained and the disposable cluster was
stopped and removed.

This verifies transactional decisions against declared capacities.
M2-01 remains open for measured capacity and installed host enforcement.

## Reservation checks on 16 December 2026

At `32c374797`, eight top-level tests passed with Go 1.27.3 on macOS ARM64
and PostgreSQL 16.16 over a private Unix socket. No fixture schemas remained.
The tests use synthetic runtime observations and real transactions.

- [Suspend and first resume](../../internal/machines/checkpoint_shape_integration_test.go)
  both fit at 2,496 MiB of disk in this fixture. Before `5ab552c20`, reducing
  the running machine's charge by 1 MiB allowed suspend at 2,495 MiB.
  Suspend now locks the charge and refuses changed CPU, memory or disk
  values. Repairing the row still leaves a 1 MiB shortfall. Raising the
  limit by 1 MiB admits the original key.
- Before `8d3b62468`, first resume could succeed with a project limit below
  retained usage. The test simulates inconsistent restored limits directly
  in SQL. A 1 MiB shortfall now returns the corresponding project or node
  refusal. Restoring both limits admits the original key without a second
  copy charge. [Retry accounting](../../internal/machines/checkpoint_resume_retirement_integration_test.go)
  still charges a new private copy after retirement.
- [Stopped snapshot checks](../../internal/machines/snapshot_stop_evidence_integration_test.go)
  at `ed54d0558` require the original held source disk through completion.
  In the [queued grant test](../../internal/machines/snapshot_charge_race_integration_test.go)
  at `32c374797`, committing a concurrent disk release blocked the grant.
  Rolling it back allowed the grant. Queued delete and start requests
  both conflicted while capture was pending.

Use the same disposable database setup as above.

```sh
go test -tags=integration -race -v -count=1 \
  -run '^Test(ResumeRequiresCapacityForRetainedDisk|SuspendRequiresRunningReservation|SuspendedResumeRequiresOriginalShape|ClaimedResumeRetirementRetryAccounting|SchedulingResumeBehindUnconfirmedCreate|SnapshotGrantWaitsForSourceDiskChange|SnapshotRechecksSourceDiskReservation|SnapshotHoldsSourceDiskChargeDuringCheck)$' \
  ./internal/machines
```

For [installed acceptance](../scheduling-capacity-evidence.md#still-requires-two-physical-hosts-m2-gate),
record concurrent placement on independently qualified hosts, including
the final slot and the next refusal. Correlate each admission with the
host's available memory, cgroup limits and observed runtime usage. Record
free XFS bytes and inodes before capture, during staging and publication,
on resume and after cleanup. Reconcile retained copies with the database
and verify refusal under insufficient headroom. The fixture's 2,496 MiB
is the scheduler charge for one shape. The host minimum remains unmeasured.

## Local disk snapshot and restore boundaries, 16 December

The [paired snapshot test](../../internal/machines/snapshot_capacity_integration_test.go)
used the store at `666a7baec` with synthetic clean shutdown and snapshot
receipts. A stopped source retained 768 MiB of disk after its compute
reservation ended. Capturing the two 128 MiB disks required 1,024 MiB in
total. Restoring to a new machine on the same node required 1,792 MiB,
including another 512 MiB of snapshot headroom for the new machine.

For both operations a project limit 1 MiB short returned `ErrQuotaExceeded`.
A node limit 1 MiB short returned `ErrNoCapacity`. Neither changed usage.
The same keys succeeded at the exact limits. Replaying the restore left
three separate disk holds of 768, 256 and 768 MiB. The queued restore
command carried the full 768 MiB reservation.

All three race-enabled runs passed on Go 1.27.3 and disposable PostgreSQL
16.16 over a private Unix socket. This covers database admission only.
Physical allocation and installed host contention remain unmeasured.

```sh
go test -race -tags=integration -run '^TestSnapshotLocalPairDiskBoundaries$' -count=3 -v ./internal/machines
```

### Reusing disk reservations after deletion

The same test against `4e0380bae` held both limits at 1,792 MiB.
After the fork reported running, requesting removal of the original
snapshot left all three charges in place. A second capture returned
`ErrQuotaExceeded`. Completing snapshot deletion reduced usage to
1,536 MiB. The same capture key then reserved 256 MiB for a new pair.

After the fork stopped cleanly, requesting its deletion still left
1,792 MiB charged. A restore from the new pair returned `ErrQuotaExceeded`.
Completing fork deletion reduced usage to 1,024 MiB. Retrying with the
same key admitted a new fork on the source node. After each replacement
the test replayed the old deletion receipt and checked the three live
reservations by ID as well as both usage totals. All three race-enabled
runs passed on disposable PostgreSQL 16.16 using synthetic runtime and
cleanup receipts.

### Restore queued behind another snapshot's deletion

The [concurrent restore test](../../internal/machines/scheduling_snapshot_capacity_integration_test.go)
used a stopped source and two separate pairs on one node. The store
at the original revision `ad7742973` matches the tree at `e1b7b32cd`.
The concurrent fixture landed separately in `128dff02d`.
The node had 512 MiB available and the fork needed 768 MiB. The test
paused deletion of one pair at the outbox insert after the reservation
update. PostgreSQL reported both the deletion waiting on the test lock
and the other pair's restore waiting on the deletion.

The driver discarded the deletion acknowledgement in both cases. When
the deletion committed, the queued restore used the released 256 MiB
and both retries replayed. When it rolled back, restore returned
`ErrNoCapacity` and 1,280 MiB remained reserved. Retrying deletion and
restore with the original inputs then succeeded. Both paths ended with
two machines and 1,792 MiB charged to the node and project.

Three shuffled race-enabled runs passed for both tests sharing the
outbox lock helper on disposable PostgreSQL 16.16. The runtime receipts
were synthetic.

```sh
go test -race -tags=integration -count=3 -shuffle=on -v \
  -run '^TestScheduling(ResumeBehindUnconfirmedCreate|RestoreBehindSnapshotRelease)$' ./internal/machines
```

### Competing restores at the project and node limits

At `5255f913e`, two restore requests with different keys competed for
the same retained snapshot. The first waited on a deletion of a separate
pair on the same node. PostgreSQL showed the second waiting on the first
at the project quota query. One limit was 1,792 MiB and the other was
4,096 MiB. The test swapped the limits to isolate each refusal.

| Limiting resource | Deletion commits | Deletion rolls back |
| --- | --- | --- |
| Node disk | First admitted, second returned `ErrNoCapacity` | Both returned `ErrNoCapacity` |
| Project disk | First admitted, second returned `ErrQuotaExceeded` | Both returned `ErrQuotaExceeded` |

Before retry, rollback left both pairs reserved, one machine, 1,280 MiB
charged at both scopes and no restore operation or reference. After
retrying the deletion and first restore with their original inputs,
each case had two machines, 1,792 MiB charged at both scopes and one
live restore reference linking the retained pair, requested event and
768 MiB fork reservation. The competing request gained no fork.

Three shuffled race runs on disposable PostgreSQL 16.16 passed the
four cases, the resume/create contention test and the paired disk
boundary test. Runtime receipts were synthetic. Installed disk
reclamation and placement under real host pressure remain open.
