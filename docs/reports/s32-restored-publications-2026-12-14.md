# Reconciling restored publications, 14 December 2026

A backup can contain an intact metadata dump and a separately consistent
artifact list that omits a publication from the database. At `2cade25f7`,
a local test removed the only reference from a copy of the list and updated
the copy's manifest count and file digest. Both the scratch check and the
fenced restore reported success. The restored publication had received no
object verification.

At `74bf92ec3`, both restore paths use the
[publication query](../../internal/cprecovery/artifacts.go) used by backup.
They compare each restored publication with the corresponding entry in
`artifacts.json`, including backend configuration, source disk identities
and manifest digest. They also compare excluded counts by state against
both files. This happens in the inventory transaction before a successful
restore can commit fencing and install keys. The comparison indexes existing
references by publication ID and streams restored rows through the index.

## Local checks

The [recovery test](../../internal/machines/recovery_integration_test.go)
used two disposable PostgreSQL 16.16 clusters with independent data
directories, Unix sockets only, Go 1.27.3 and an in-memory object backend.
The backup included 182 rows and one restorable publication.

- All four altered copies passed file verification. Scratch restore refused
  a changed backend digest, an extra publication, an incorrect tombstone
  count and an omitted publication. Each scratch database was dropped.
- Fenced restore of the omitted publication failed at `verify_and_fence`.
  It revoked node access, left no installed keys and produced no startable
  receipt. Valid fenced and takeover restores passed.
- All six recovery subtests passed in 14.26 seconds. The successful fenced
  restore reported 849 ms, including 134 ms for artifact verification.
  Six additional recovery package tests passed, including scheduled backup,
  role separation and scratch cleanup. Catalog checks counted zero remaining
  recovery and scratch databases on the tested targets. Both runs stopped
  their local servers and removed temporary directories.

Use the [two-cluster setup](s32-two-cluster-recovery-2026-12-14.md#setup-and-cleanup)
with disposable databases only. The recovery test now has six subtests.

```sh
go test -p 1 -race -v -count=1 -tags integration -timeout=10m \
  -run '^TestControlPlaneDisasterRecovery$' ./internal/machines
go test -p 1 -race -v -count=1 -tags integration -timeout=10m \
  -run '^Test(ScheduledBackupCycle|RoleSplitBackupRestoreRoundTrip|VerifyBackup.*|DropScratchRequiresNameAndOID)$' ./internal/cprecovery
```

The scratch check compares metadata and reads no remote object bytes.
The measured time excludes provisioning, deployment and guest recovery.
[L12](../plans/completion/delegation.md#l12) still requires an independent
installation, real artifact and key custody, guest proof and measured data
age and recovery time.

## Local MinIO recheck

At `2e26f55ed` all six recovery subtests passed under the race detector
with two private PostgreSQL 16.16 clusters and a disposable MinIO process.
The MinIO executable SHA-256 was
`003d8da2a01849cd5b590270d9c0c35799d01ed7dec56df223639f867ac3e540`.
All three listeners were on loopback. An unsigned request returned 403.
The shared-chunk collection test passed before the recovery run.

The backup contained 182 rows. The fenced restore reported 1,229 ms,
including 128 ms for artifacts. The full recovery test took 13.97 seconds
and the publication reconciliation subtest took 5.20 seconds. The tests
include a private copy for fault injection. Both database servers stopped
and the fixture removed its disposable storage. This run used one computer
and provided no independent failure domain or installed recovery objective.
