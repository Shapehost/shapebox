# Scheduled backup copy and recovery, 14 December 2026

**A complete sealed copy remained recoverable after local retention deleted
its source and the next transfer stopped at 100 bytes.** The
[copy test](../../internal/cprecovery/schedule_copy_integration_test.go)
used a private directory on the same machine. This proves local handling
of an interrupted hook. It leaves independent storage, an installed timer,
operator retention and the separate installation required by
[L12](../plans/completion/delegation.md#l12) unverified.

## Method and results

At `1b55083c5`, a clean export on macOS arm64 used Go 1.27.3 and a
disposable PostgreSQL 16 cluster on loopback. The source database,
wrapping key, backup root and destination were temporary. Set
`SHAPEBOX_TEST_DATABASE_URL` to an isolated test database and
`SHAPEBOX_TEST_POSTGRES_BIN` to its PostgreSQL tool directory before running

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^TestScheduled(BackupCycle|CopyAfterLocalRetention)$' ./internal/cprecovery
```

All six executions passed. The copy cases took 3.41, 3.77 and 4.91 seconds.
These durations include setup and verification and do not establish an
operator recovery objective.

1. The first hook copied the sealed archive and verification record. The
   scheduler recorded a successful transfer.
2. The next simulated day the hook wrote only the first 100 bytes and
   exited with code 14. The local backup succeeded and daily retention
   removed the first local entry. The previous successful copy time survived.
3. The partial copy lacked a verification record and failed to unseal.
   The first copy matched the original manifest digest. With the separately
   held key it restored into scratch PostgreSQL. Verification counted 127
   tables and 108 rows each time. The scratch database was dropped and
   the cluster stopped.

## Copy freshness after a clock correction

At `156f1ada3` the scheduler discards impossible copy timestamps before
writing status and metrics. Three regression cases failed on the earlier
code. The [clock test](../../internal/cprecovery/schedule_test.go) checks
a prior success through a failure, exact equality, rollback between and
during runs, a copy dated after the previous finish and a missing finish.
All six passed three times with race detection. An unknown time exports
zero for the [stale copy alert](../runbooks/alerts.md#shapeboxbackupoffsitestale).
Hook failure still allows local retention. A successful hook alone cannot
prove that the operator's destination remains available.

At `156f1ada3` all six PostgreSQL executions passed again in 53.066 seconds
for the package. At `a42ac3bc2` the [clock alert](../runbooks/alerts.md#shapeboxbackupclockskew)
also checks existing textfiles independently of the scheduler. Prometheus
2.55.1 and 3.7.3 fired for three future timestamps at minute 16 and cleared
at minute 20. A disabled hook and a five-minute difference stayed quiet.

A subsequent range test reproduced a year 1442 value that wrapped into
December 2026 in the old nanosecond conversion. The scheduler now drops
pre-epoch copy times. Run, snapshot and copy metrics use Unix seconds plus
fractional seconds, keeping a year 2500 timestamp visible to the clock
alert. These dates are synthetic regression inputs.

## Scratch database identity after a rename

Before `6a64a7267`, renaming the scratch database caused cleanup to report
success while its contents remained accessible. The [regression test](../../internal/cprecovery/schedule_integration_test.go)
reproduced this on PostgreSQL 16.16. It checks a rename, reuse of the
original name, removal under the correct identity and repeated cleanup
after removal. The fix verifies absence by both name and OID. Concurrent
administrative changes still require [coordination](../runbooks/control-plane-backup-schedule.md#scratch-cleanup).

Using the isolated database and tools described above, run

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^Test(DropScratchRequiresNameAndOID|ScheduledBackupCycle|ScheduledCopyAfterLocalRetention)$' ./internal/cprecovery
```

All nine executions passed in 37.961 seconds. Each retained copy restored
127 tables and 108 rows. A final catalog query found zero scratch databases
before the disposable cluster stopped. This local run leaves the installed
timer, independent recovery target and operator recovery objectives open.
