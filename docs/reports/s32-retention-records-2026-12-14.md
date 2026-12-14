# Scheduled backup verification records, 14 December 2026

**A record that reports failed scratch cleanup can no longer displace a
verified recovery point.** [Retention](../runbooks/control-plane-backup-schedule.md#retention)
preserves an inconsistent record and its backup for inspection, counts it
as foreign and excludes its snapshot time from the freshness metric.

## Reproduction

The [retention test](../../internal/cprecovery/schedule_test.go) uses three
entries, one daily slot and a size limit below their combined size. The
middle entry has a damaged record. A simulated clock correction gives the
current entry an earlier snapshot than either prior entry. The current
entry has separate protection by name.

With the new test against `50e7c8ab4`, 13 cases failed. For example, when
the restored row count disagreed with the inventory, retention ranked the
damaged record first and deleted the good prior backup. A record naming
an unrelated file could instead trigger deletion as an incomplete attempt.

At `142b41942`, the [scanner](../../internal/cprecovery/schedule.go)
checks the dates are present, confirms scratch identity and cleanup, compares
restore counts against the inventory and checks digest formats and the
expected set of sealed or plaintext files. Each damaged record in the test
is now foreign. The prior good backup supplies the newest verified snapshot
and all three entries stay on disk.

The scan does not rehash file contents or authenticate the record. A valid
record with missing or truncated files still follows the incomplete-entry
policy. The [copy and recovery drill](scheduled-copy-2026-12-14.md) tests
opening the sealed copy and restoring its contents.

## Verification

Go 1.27.3 on macOS ARM64 ran 14 checks three times with race detection
against disposable PostgreSQL 16.16 over a private Unix socket. All 42
executions passed. The scheduler accepted both real plaintext and sealed
records. Each retained copy restored 127 tables and 110 rows. A final
catalog query found zero scratch databases before cluster shutdown.
Integration-tagged `go vet` passed for recovery and its CLI.

Set `SHAPEBOX_TEST_DATABASE_URL` to an isolated disposable database and
`SHAPEBOX_TEST_POSTGRES_BIN` to its client tool directory. Run

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^Test(RecordMustDescribeItsEntry|ScheduledBackupCycle|ScheduledCopyAfterLocalRetention|ScheduledBackupKeyIdentityCheck|DropScratchRequiresNameAndOID|Retention|Prune|Damaged|Unreadable|FutureDated|InterruptedDeletion)' \
  ./internal/cprecovery
```

The operator still selects the off-site destination, retention policy
and recovery objectives. [L12](../plans/completion/delegation.md#l12)
requires an independent installation, restored artifacts and keys,
a working guest and separate data age and recovery time measurements.
