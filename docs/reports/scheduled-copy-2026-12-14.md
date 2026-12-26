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

## Scheduled takeover after a signing key rotation

At `dcc088bff`, the [scheduled takeover rehearsal](../../internal/cprecovery/schedule_takeover_integration_test.go)
restored **127 tables and 110 rows** on a second PostgreSQL cluster after
removal of the source database and source installation directory. The old
and current custody bundles used the same origin, node CA and wrapping
key. Only the current bundle held the rotated execution signing key.

1. Export both generations around the rotation. Update a project marker
   and run the scheduler with the current custody identity and a separate
   backup encryption key. A non-superuser with database creation rights
   verifies the scratch restore. Check scratch cleanup and preserve the
   sealed entry with its verification record in a private local directory.
2. Confirm source removal. Match the retained manifest digest, snapshot
   time and current bundle digest against the schedule result. Open the
   archive and prepare a fresh target owned by a non-superuser without
   database creation rights.
3. Attempt takeover without an attestation, then with a fixture attestation
   and the stale bundle. Each attempt must leave the target schema empty,
   write no authority keys or receipt and fail the startup receipt check.
   Only this isolated fixture can attest to the absence of subsequent writes
   by construction. Real takeover requires independent fencing evidence.
4. Retry with the current bundle. Check the persisted receipt against the
   database, configuration, manifest, attestation, snapshot time and key
   identity. Load the installed authority keys and read the updated marker.

| Run | Snapshot age at confirmed source removal | Removal through final checks, including both refusals |
| --- | ---: | ---: |
| 1 | 1.410 s | 0.876 s |
| 2 | 1.376 s | 0.899 s |
| 3 | 1.379 s | 0.984 s |

Both PostgreSQL 16.16 servers ran on one macOS ARM64 host with distinct
system identifiers and private Unix sockets. TCP was disabled. The tests
used Go 1.27.3. To reproduce, set the three environment variables in the
[two-cluster procedure](s32-sealed-metadata-2026-12-14.md#reproduction).

```sh
go vet -tags integration ./internal/cprecovery
go test -p 1 -race -v -count=3 -tags integration -timeout=10m \
  -run '^(TestScheduledTakeoverAcrossClusters|TestSealedMetadataAcrossClusters)$' ./internal/cprecovery
```

All six parent runs and their subtests passed. The separate fenced restore
checked 20,000 project memberships each time. Catalog checks found no
fixture databases or roles on either cluster. Both servers stopped and
temporary files were removed. The intervals exclude host provisioning,
timer activation, object storage, service startup and guest recovery.
Installed recovery and operator RPO and RTO acceptance remain open.

## Seal recheck in the drill record on 26 December

At `a8c25555a`, the scheduler measured a local seal recheck between
the offsite hook and retention. The LW12 evaluator rejected the resulting
stage sequence but accepted both observations with that stage removed.

A disposable PostgreSQL 16.16 run of `TestScheduledCopyAfterLocalRetention`
passed under the race detector. A temporary Go test overlay passed the
stage names, durations, encryption flag and hook result to the Python
reader. The corrected reader matched both sums and refused both shortened
records.

| Local hook result | Recheck | Total measured stages |
| --- | ---: | ---: |
| Completed | 5 ms | 1,144 ms |
| Interrupted copy | 5 ms | 929 ms |

The test passed again without the overlay, verifying 132 tables and
119 rows from the retained copy after local pruning. The fixture used two
local directories. It establishes neither independent storage nor an
installed recovery point. The runbook pins cover the updated evaluator
and its tests. The release binaries and host payloads are unchanged.
