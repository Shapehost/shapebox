# Two-node placement during concurrent import cancellation, 14 December 2026

The [PostgreSQL test at c8c6ad067](../../internal/machines/placement_abort_contention_integration_test.go)
admits two imports of one publication in the same project. Each simulated
node has one free import slot and a distinct qualified generation. The
project quota covers exactly two imports in addition to the stopped source
and its snapshot. Each import consumes one vCPU, 768 MiB of memory,
768 MiB of disk and 40 MiB of staging.

## Placement matrix for L18

Both commands have been acknowledged. Both aborts have drained.
The test locks A's import reference and waits for PostgreSQL to confirm
that A's release transaction is blocked. That transaction has already
updated the machine reservation. Another reader still sees both holds.

| Step | A | B | Active imports |
|---|---|---|---:|
| A blocked, first replacement exceeds quota | Original | Original | 2 |
| B commits release and loses its reply | Original | Free | 1 |
| Retry the replacement key | Original | Replacement | 2 |
| Cancel A's blocked release | Original | Replacement | 2 |
| Replay B's receipt and retry A's receipt | Free | Replacement | 1 |
| Request another replacement | Replacement | Replacement | 2 |

B's retry leaves the replacement in place. The original source disk,
snapshot and publication reservation remain accounted for throughout.
Four admissions leave four recorded imports and exactly two active
references. Each released reference shares its timestamp with the machine
and compute release. Active usage matches the project and node totals.

The authenticated event reader preserves each original revision-zero
request. The canceled imports end at revision one. Abort operations
end at revision two. Runtime observations stay outside that cursor.
Reading past the final revision returns no events. Replaying all four
admissions and both abort requests preserves the recorded outcomes.
These checks use the store behind event streaming. The test did not
exercise a live streaming connection.

## Verification

A clean export of `3b886ee24` with the test applied passed 18 top-level
race runs in 39.445 seconds. Integration vet and the audit suite passed.
The local runs used PostgreSQL 16.16 and Go 1.27.3 on macOS ARM64.
All temporary clusters stopped. In a separate temporary export, changing
the reference release timestamp by one second caused the new test to
fail at its first check after B's release. The scheduler, release policy
and installed services were unchanged.

Use an isolated database for `SHAPEBOX_TEST_DATABASE_URL`.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^Test(PlacementConcurrentImportCancellation|PublicationRestoreAbortDrainReceiptReleasesExactHolds|PublicationRestoreAbortTransactionRollbackAndStartRace|PublicationRestoreFillsEveryNodeUnderContention|PublicationRestoreRacesCreateForLastSlot|AdmissionQueuedRetryAcrossNodes)$' ./internal/machines
go vet -p 1 -tags integration ./internal/machines
go test -p 1 -count=1 ./internal/audit
```

[Independent host qualification](../runbooks/lw18-two-host-lab.md)
still requires installed hosts, actual helper receipts and measured
capacity. A synthetic placement cannot establish those results.
