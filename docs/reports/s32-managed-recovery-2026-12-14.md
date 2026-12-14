# Store integration and local disaster recovery

At `a82d2e92a`, the full machine package selection matching `^Test`
ran with race detection on macOS ARM64 and loopback PostgreSQL 16.16.
Go reported 734 top-level passes, two skips and zero failures in
2,219.112 seconds. The wrapper returned 1 because it rejects any skip.
The skipped restore and drill seed require separate servers and tooling.
These results predate the later transaction and snapshot queue changes.

## Separate recovery fixtures

At `5883d2419`, all six subtests of
[TestControlPlaneDisasterRecovery](../../internal/machines/recovery_integration_test.go)
passed with race detection, separate disposable PostgreSQL servers and
a loopback SeaweedFS S3 fixture. They exercised refusal without target
changes, fenced restore, artifact reconciliation, post-restore mismatch,
replacement of compromised signing authority and attested takeover.
Ten selected snapshot-store contract tests also passed, covering versioned
writes, compressed rollback, bucket protection reporting, cross-project
separation, multipart cleanup, retained shared chunks and resumed collection
and sweeping.

Three [measured drills](evidence/s32-managed-recovery-2026-12-14.json)
ran the previously skipped seed with the CLI, a fresh source, separate
non-superuser target with database creation rights and a fresh local
SeaweedFS instance each time. The native wrapper replaced the outer
Docker orchestration as in the [earlier measurements](local-storage-recovery-2026-12-13.md).
It removed the source before invoking the checked-in
[inner script](../../scripts/lab/control_plane_dr_drill_inner.sh).
One additional attempt stopped at the local port check before setup.
The remaining runs waited for all fixture ports to become available.

| Run | Dump bytes | Snapshot age (s) | Create DB (s) | Restore CLI (s) | Startup (s) | Declaration to serving (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 907,636 | 2.813 | 0.140 | 0.915 | 0.460 | 1.515 |
| 2 | 907,645 | 2.845 | 0.163 | 0.791 | 0.080 | 1.034 |
| 3 | 907,639 | 2.914 | 0.164 | 0.850 | 0.082 | 1.095 |

Each drill covered 127 tables, 180 rows and a 256 MiB logical artifact
pair. The original project and one restorable publication survived.
The later marker, active node identities and unrevoked sessions were absent.
All five negative startup probes passed. Local servers stopped and private
fixtures were removed.

These timings exclude detection, operator decisions, obtaining a fresh
host, re-enrollment and starting a recovered guest. They cannot establish
a production recovery target or independent failure-domain behavior.
