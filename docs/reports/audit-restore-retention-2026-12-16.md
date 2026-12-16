# Restored audit history and event ages, 16 December 2026

**Automatic expiry remains open.** At `b8d83cb5f`,
[ReviewRestoredSourceRetention](../../internal/audit/checkpoint_restore.go)
checks the signed backup and counts event ages in one read-only PostgreSQL
snapshot. A caller that ran the two earlier reviews separately could see
an append between them. The combined library call returns no source or age
evidence on failure. The original source-only review remains available.

## Restore after source removal

The [restore test](../../internal/cprecovery/audit_retention_restore_integration_test.go)
used two disposable PostgreSQL 16.16 clusters on one macOS ARM64 host.
The source recorded a signed checkpoint at sequence three and a verified
backup manifest digest. Three subsequent events produced two more
checkpoints, at four and six. Before restoring to the second cluster,
the test confirmed the source database was gone.

The restore ran in fenced mode. The test matched the manifest digest
and checked the restored database against the receipt. Ordinary checkpoint
verification refused the missing signed tail. The combined review accepted
the exact backup checkpoint and reported **two later signed checkpoints**
as lost with the source. It counted ages only for the three restored rows.

| Sequence | Age at setup | Finding |
| --- | --- | --- |
| 1 | 401 days | Overdue and at the end of the contiguous expired prefix |
| 2 | 390 days | Within the 400-day window |
| 3 | 402 days | Overdue but blocked by the younger event at sequence two |

All three original timestamps survived. A prefix cut after row one would
leave row three overdue. A cut through row three would remove row two
early. The review returned unknown hold status and no deletion authority.

## Independent checks

- The [paging test](../../internal/audit/retention_checkpoint_integration_test.go)
  appended another overdue event on a separate connection between two
  pages of the review. The first snapshot retained its original signed
  head, expired prefix, two blocked events and one future event. The next
  call refused the extra row and returned an empty result.
- The [signature tests](../../internal/audit/checkpoint_integration_test.go)
  exercised key succession, an incorrect backup, a mismatched earlier
  checkpoint, a later signature from the wrong key and a writer role.
  None of the refusal cases returned a partial review.
- A [signed zero timestamp](../../internal/audit/retention_time_integration_test.go)
  passed the source-only review. The combined call rejected event two
  as invalid for age calculations.
- The [actor lookup test](../../internal/audit/retention_account_integration_test.go)
  removed an isolated account row. The same signed head and the same
  401-day and 390-day event ages yielded the same boundary before and
  after removal. The fixture had no memberships, sessions or subject rows.

## Verification and limits

Go 1.27.3 ran the four audit tests and the restore test three times each
under the race detector. All 15 top-level runs passed without skips.
The audit package took 11.619 s and the recovery package 6.916 s.
The clusters used loopback connections and were stopped and removed.
A separate audit package race run on a private Unix socket passed 73
top-level tests in 52.765 s. It skipped the two opt-in cadence cases.
Both vet modes passed.

To repeat the focused tests, configure `SHAPEBOX_TEST_DATABASE_URL` and
`SHAPEBOX_TEST_RESTORE_DATABASE_URL` for two distinct disposable PostgreSQL
16 clusters and `SHAPEBOX_TEST_POSTGRES_BIN` for the PostgreSQL tools.

```sh
go test -tags integration -race -v -count=3 -shuffle=1797395737517322000 \
  -run '^Test(ReviewRestoredSourcePostgreSQL|RetentionWithCheckpointsPostgreSQL|RetentionPostgreSQLZeroEventTime|RetentionAfterAccountDeletionPostgreSQL)$' ./internal/audit
go test -tags integration -race -v -count=3 -shuffle=1797395737895688000 \
  -run '^TestRestoreAuditEventAges$' ./internal/cprecovery
go vet ./internal/audit ./internal/cprecovery
go vet -tags integration ./internal/audit ./internal/cprecovery
```

The [account-deletion decision](../design/audit-log.md#44-personal-data-and-gdpr-style-deletion)
covers pseudonymous events for up to 400 days from occurrence. Neither
restore nor account removal restarts that clock. This review covers the
initial unpruned epoch before any new append. The caller must independently
bind the backup checkpoint to the verified manifest and provide a fresh,
complete source history. The tests used disposable signing keys and
synthetic events. Production anchoring, MAC verification, restored epoch
initialization, hold resolution, scheduled expiry and account erasure
remain unverified.

## Full checkpoint count

At `58c772e9f`, the [cadence test](../../internal/audit/checkpoint_cadence_integration_test.go)
checked 115,200 current database events against 58,756,095 bytes of
checkpoint data. The signed timestamps modeled one checkpoint every
five minutes over 400 days. The combined review counted all events as
current, used the database clock and returned no deletion authority.
An independently re-signed but conflicting final anchor produced an
anchor mismatch and no source or age evidence. The separate input test
verified 115,200 signatures from 59,216,895 bytes.

All three selected tests passed without skips in 32.521 s on macOS ARM64
using Go 1.27.3 and disposable PostgreSQL 16.16 over a private Unix socket.
This run omitted race instrumentation. It exercised an unpruned database
at the modeled count. It did not run for 400 days or perform a large restore.

```sh
SHAPEBOX_TEST_AUDIT_CADENCE=1 go test -tags integration -timeout 20m \
  -count=1 -run '^TestCheckpointCadence' -v ./internal/audit
```

## Restored source command

At `6c198a0cb` the [operator command](../operator/audit.md#review-the-restored-source)
and ordinary checkpoint verification each passed three times with the race
detector in disposable PostgreSQL 16.16. The [command test](../../cmd/shapebox/audit_restore_integration_test.go)
constructed an unpruned three-event snapshot. It supplied a separately
pinned backup checkpoint at sequence 3 and the full signed history at
3, 4 and 6. The review counted two later checkpoints. Of the three
restored events, two were past the 400-day threshold. Only the first
belonged to the expired prefix. The report withheld deletion authority.

A writable role, conflicting signed backup, damaged later signature,
wrong digest for either file and an extra signed event in the database
each produced an error with no report. The test used constructed rows
and temporary keys. The earlier restore rehearsal above exercised the
library separately. Operators must still verify the manifest association
and obtain fresh independent evidence before running the command.

```sh
go test -race -count=3 -tags integration -timeout=5m \
  -run '^TestAudit(ReviewRestoredSource|VerifyCheckpoints)PostgreSQL$' ./cmd/shapebox
```

## Restoring after an account lookup disappears

The [restore test](../../internal/cprecovery/audit_retention_restore_integration_test.go)
now signs the three-event head while a synthetic account exists. It removes
that isolated account row, assigns the same email address to a different
account ID and backs up the database. After confirming the source database
is gone, the test restores to a second cluster in fenced mode.

Both before backup and after restore, the database owner confirmed the
original account was absent and the replacement owned the address. A
separate audit reader checked all three original pseudonymous actor IDs
and timestamps. The restored chain matched the pre-removal checkpoint.
Events one and three remained overdue. Event two still had about ten days
left, so a nine-day warning counted zero events and a ten-day warning
counted one. The candidate stayed at sequence one. Holds remained unknown
and neither review authorized deletion.

Two disposable PostgreSQL 16.16 clusters used private Unix sockets on
macOS ARM64. Both tests passed three times with the race detector and
no skips. Both clusters were stopped and removed. This covers a backup
taken after account removal. It does not exercise an account erasure API,
restore a backup predating erasure or test automatic expiry.

```sh
go test -tags integration -race -v -count=3 -shuffle=on \
  -run '^Test(RestoreAuditEventAges|RetentionAfterAccountDeletionPostgreSQL)$' \
  ./internal/audit ./internal/cprecovery
```

## When the backup predates removal

The companion `TestRestoreBeforeActorRemoval` takes the backup before
removing the synthetic account and assigning its email to another ID.
The source contained only the replacement of these two accounts when
checked after the change. The fenced restore contained only the original.
The signed checkpoint and the same nine-day and ten-day warning counts
passed in both backup scenarios. An operator must [review account changes](../runbooks/disaster-recovery.md#account-changes-after-the-backup)
separately. This test never started a login service or tested actual access.

Both restore scenarios and the isolated account test passed three times
each under the race detector on two disposable PostgreSQL 16.16 clusters.
The clusters used private Unix sockets and were removed after the run.

```sh
go test -tags integration -race -v -count=3 -shuffle=on \
  -run '^Test(RestoreAuditEventAges|RestoreBeforeActorRemoval|RetentionAfterAccountDeletionPostgreSQL)$' \
  ./internal/audit ./internal/cprecovery
```

## Warning interval check on 16 December

At `d84743457` the fixture placed event two 390 days and 12 hours in
the past. This puts its remaining lifetime halfway between the nine-day
and ten-day warning thresholds. A small difference between database
clocks no longer decides the result. The test still compares the exact
stored timestamp after restore.

The first setup used a port query parameter that target preflight refused.
With separate private socket directories and the default port, both
restore scenarios passed under the race detector in 4.366 seconds on two
disposable PostgreSQL 16.16 clusters. Both clusters stopped. They shared
a host clock, so this run did not measure drift between physical hosts.
