# Machines integration and recovery checks, 16 December 2026

At `f989e0e4864f291ee1d4b4dacd7b23a904b9e62a` the complete
`internal/machines` integration command **failed** on macOS ARM64.
With Go 1.27.3 and a socket-only PostgreSQL 16.16 cluster it recorded
821 top-level passes, nine skips and two failures in 1,734.962 seconds.
No test schemas remained after the run. Each of the eleven exceptions
passed separately on the same revision with its required fixture.
These separate runs do not establish one uninterrupted suite pass.

| Test or group | Required fixture and result |
| --- | --- |
| [Database outage](../../internal/machines/database_outage_integration_test.go) and [queued admissions](../../internal/machines/database_outage_pool_integration_test.go) | The proxy needs TCP. Both failed on the Unix socket. Both passed three times with password authentication on loopback. |
| [Publication collection](m4-collection-provider-2026-12-16.md) | Two runs passed before MinIO refused the third write for insufficient storage. Three new runs with separate disposable stores and databases each passed under the race detector. Each also passed concurrent multipart upload ID checks. |
| [Control plane recovery](../../internal/machines/recovery_integration_test.go) | Two PostgreSQL clusters and a loopback MinIO store passed the disaster recovery integration test under the race detector. |
| [Scheduled disk recovery](scheduled-fenced-2026-12-16.md) | After source removal, the scratch check verified 127 tables and 181 rows and rehashed both 128 MiB disks. The refusal, target setup and check took 1.956 seconds in this run. |
| [Drill seed](../../scripts/lab/control_plane_dr_drill.sh) | Passed inside the managed restore below. |
| [Joint inventory](joint-inventory-2026-12-16.md) | Ordinary, paired, warm and four-owner reviews passed with host race detection and isolated Linux ARM64 fixtures. Cold fixtures used byte copies. |
| [Upgrade reconciliation](../../internal/machines/upgrade_restore_history_integration_test.go) | Fenced backups passed with separate PostgreSQL 16.16 source and restore clusters under the race detector. |

## Disposable managed restore

The [local managed drill](../runbooks/control-plane-dr-drill.md#disposable-local-comparison)
used PostgreSQL 16.16 and SeaweedFS 4.53 in an internal Docker network.
After removing the source, the runner verified the non-superuser owner
and one pre-backup project. The restored database retained one restorable
publication and zero post-backup markers, active node identities or
unrevoked sessions. All six startup refusal checks passed.

| Stage | Seconds |
| --- | ---: |
| Create target database | 0.068 |
| Restore CLI | 0.940 |
| Control plane start to serving | 0.061 |
| Disaster declaration to serving | 1.070 |

Cleanup reported zero owned containers and removal of the network and
volumes. The volume inventory and running container IDs matched before
and after the drill. These local timings do not establish installed
recovery objectives, a guest boot or independent host recovery.

## Repeat with loopback PostgreSQL

At `3bad69cde3b3f88a44261bdd98ee8c6b021d269d` both outage cases
passed inside the full machines command using password-authenticated
loopback PostgreSQL 16.16. The proxy had a TCP endpoint for the outage.
The command passed in 2,085.438 seconds with 830 top-level passes,
nine skips and zero failures. No test schemas remained. Each skipped
test name matched a separate pass on this revision using the fixtures
below. These runs used macOS ARM64 and isolated local services.

Separate runs on the same revision passed publication collection,
scheduled disk recovery and control plane recovery. Each passed the
concurrent multipart check on its own MinIO store. All four joint
inventory cases and the fenced upgrade reconciliation passed too.

The managed restore repeated the drill seed and all six refusal cases.
It verified the restore role, one pre-backup project and one restorable
publication. No post-backup markers, active node identities or unrevoked
sessions remained. Target creation took 0.072 seconds, the restore CLI
1.940 seconds and startup 0.059 seconds. The measured total was 2.070
seconds. Cleanup removed the drill network and volumes and left no owned
containers. Running container IDs and volume names matched the original
inventory. This was a local exercise on one host.
