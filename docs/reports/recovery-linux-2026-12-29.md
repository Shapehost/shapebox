# Linux recovery drills on 29 December 2026

**The replacement control plane reached TLS readiness, and the Linux
restore worker reconstructed both test disks in three fresh runs.**
OPS-19 and L12 remain open. These were isolated processes on one host.
They did not establish recovery in a separate site or boot a recovered
guest.

## Scope and reproducibility

The lab ran [`6957e4a88`](https://github.com/Shapehost/shapebox/commit/6957e4a88a8e4c9da8699ffb81cb981adbee284e)
on Linux amd64 with Go 1.27.3 and PostgreSQL 16.16. The integration
binaries used `-tags integration -race`. Test containers ran as the
unprivileged PostgreSQL user with private storage and networking
restricted to loopback. Compilation and dependency preparation happened
separately. The tests used only synthetic data and temporary credentials.

The [restore harness](../../scripts/ci/restore-tests.sh) supplies the
database setup, test names, expected subtests and cleanup assertions.
The lab ran those selected cases directly, with precompiled test binaries.
The following commands show the equivalent Go selections in prepared
environments. Keep the two PostgreSQL socket URLs, physical tool path
and startup opt-in from the harness. Use a new disposable loopback bucket
for each [disk run](scheduled-fenced-2026-12-16.md#reconstructing-published-disks-after-source-removal).

```bash
SHAPEBOX_TEST_RECOVERY_STARTUP=1 go test -tags integration -race -v -count=1 -timeout 8m \
  -run '^Test(RecoveryConnectionIdentity|ScheduledTakeoverAcrossClusters|ScheduledFencedStartup)$' ./internal/cprecovery

SHAPEBOX_TEST_RECOVERY_DISKS=1 go test -tags integration -race -v -count=1 -timeout 8m \
  -run '^TestScheduledFencedDiskRecovery$' ./internal/machines
go test -tags integration -race -v -count=1 -timeout 8m \
  -run '^TestPublicationRestore(OnDisposableS3|LateDataFailureAndRetry|TerminalAtFifthCountedFailure)$' ./internal/nodeclient
```

The startup suite passed 74 checks including subtests. Each of three
disk and publication suites passed 23. Across all four runs there were
**143 passes**, no skips, no failures and no race reports.

## Control-plane recovery

The [takeover](../../internal/cprecovery/schedule_takeover_integration_test.go)
and [fenced startup](../../internal/cprecovery/scheduled_fenced_integration_test.go)
tests used PostgreSQL clusters with distinct system identifiers. The
source database was removed. Its server remained available. The target
cluster already existed. The [connection test](../../internal/cprecovery/connection_identity_test.go)
checked that the driver and client tools resolve the same target.

The takeover restored 126 rows across 134 tables. It measured 1.000 s
from confirmed source loss through TLS readiness, metrics and marker
checks, including deliberate refusals.

For fenced startup, only attempt 0 starts at source removal. Each later
attempt starts at its own replay. Times include refusal checks. The
ready endpoint is `/readyz` over verified TLS, polled at 100 ms intervals.
The enrollment probe follows readiness. The inventory had no disk
references in these four attempts.

| Attempt | Recovery point | Rows | Snapshot age at loss | To ready | Restore | Enrollment probe |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 0 | Later, signer retained | 134 | 0.940 s | 1.518 s | 625 ms | 22 ms |
| 1 | Earlier, signer retained | 133 | 1.897 s | 1.655 s | 640 ms | 21 ms |
| 2 | Later, signer retained | 134 | 0.940 s | 1.623 s | 616 ms | 20 ms |
| 3 | Later, signer treated as compromised | 134 | 0.940 s | 1.645 s | 620 ms | 24 ms |

Each attempt verified the copied backup, checked custody with the real
recovery CLI and rejected the alternate recovery point. The replacement
refused the source ticket and certificate, then accepted fresh enrollment
and heartbeat. The fixture also checked the preparation warning when a
binary at epoch zero observed a restored floor of one. Both database
servers stopped cleanly. No restore target database, extra source
database or test role remained.

## Restoring published disks

Each run started a fresh SeaweedFS 4.53 process and an empty bucket. The
lab verified the pinned archive and executable digests from the harness.
Before using the bucket it confirmed loopback-only listeners, anonymous
refusal and authenticated access. The store stopped after every run.
The tests created their own PostgreSQL systems and used the Linux
[worker](../../internal/machines/recovery_worker_integration_test.go) and
[scheduled recovery fixture](../../internal/machines/recovery_scheduled_artifacts_integration_test.go).

| Run | Snapshot age at loss | Through checks | Dump bytes | Database restore | Worker import and initial refusal |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 1.197 s | 2.764 s | 911,278 | 791 ms | 968 ms |
| 2 | 1.200 s | 2.738 s | 911,249 | 783 ms | 928 ms |
| 3 | 1.190 s | 2.724 s | 911,258 | 820 ms | 929 ms |

The inventory verified one publication for 256 logical MiB and checked
197 rows across 134 tables. The drill included a truncated copy, a
corrupt chunk, the wrong manifest, restore admission, worker delivery
and a takeover check. Disk readback covered both 128 MiB test disks.
The worker checked the saved journal and reached an authorized start
after reopening. A fixture stopped execution before guest launch.
The through-checks interval ends before takeover. The publication
tests also covered late data failure, retry and terminal failure.

## Hosted confirmation

The [separate-cluster job](https://github.com/Shapehost/shapebox/actions/runs/52549542978/job/162587970479)
for [#1722](https://github.com/Shapehost/shapebox/pull/1722) at head
`3f14d0379` recorded the four CLI custody refusals and four fenced timings.
It also confirmed the disk inventory, worker, takeover, store shutdown
and database cleanup. The [unit job](https://github.com/Shapehost/shapebox/actions/runs/52549543040/job/162587970702)
recorded `TestRecoveryConnectionIdentity` and all five subtests as passing.
The relevant tests and restore script were unchanged from the lab revision.
The counts and times above refer only to the lab.

## Still required

The [recovery objectives](../plans/completion/recovery-objectives.md)
still require owner-approved targets and a timed installation on an
independent recovery host. Measure detection, operator decisions,
retrieval from independent storage, key custody, provisioning, routing
and a usable recovered workload. These lab times cannot set a production
recovery guarantee.
