# Release security floor after fenced restore, 16 December 2026

**A restored control plane recovers the floor recorded in its backup.**
It has no record of subsequent increases on the source. When selecting
a release for recovery, check the intended minimum independently of the
restored row. [Release verification](../signed-release-archives.md) accepts
an explicit `--min-security-epoch`. The control plane's
[report-only check](../../migrations/security_floor.go) cannot substitute
for that choice.

## Observations

The [role-split test](../../internal/cprecovery/role_split_restore_integration_test.go)
used distinct source and target databases, each with its own migration
owner and runtime login. The fixture supplied synthetic epoch integers
to the production migration code. It ran the real backup, fenced restore,
grant reconciliation and scratch restore check.

| Operation | Observed result |
| --- | --- |
| Migrate at 7, back up as the runtime role, then migrate the source at 9 | Source advanced to 9 after the backup. |
| Restore as the target owner | Target recovered 7 and the archived raise timestamp at the reader's one-second resolution. |
| Reinstall target grants with epoch 6 | Migration succeeded and reported that an enforcing start would refuse. The runtime role read 7 with the same timestamp. |
| Try an increase to 8 from the runtime role | PostgreSQL denied the update with SQLSTATE `42501`. |
| Try a decrease to 6 from the owner role | The restored `release_security_floor_monotonic` trigger refused with SQLSTATE `23514`. An owner with DDL privileges can still remove a trigger. |
| Migrate the target at 8 | Target runtime read 8. Source runtime still read 9. |

The migration owner raises the floor in this configuration. The
[role-split startup path](../../cmd/control-plane/database_role.go) reads
it without writing. The exercise used no older binaries, live nodes,
production keys or installed services. It leaves the
[anti-rollback policy](../design/release-anti-rollback.md), production
release signing and installed recovery qualification unchanged.

## Reproduction

Use an isolated disposable PostgreSQL cluster with a superuser test URL
in `SHAPEBOX_TEST_DATABASE_URL` and the absolute directory containing
matching `pg_dump` and `pg_restore` in `SHAPEBOX_TEST_POSTGRES_BIN`.
The fixture creates and drops databases and roles. Run from the repository root.

```sh
go test -race -shuffle=on -v -count=3 -tags integration ./internal/cprecovery \
  -run '^TestRoleSplitBackupRestoreRoundTrip$'
go test -race -shuffle=on -v -count=1 -tags integration ./migrations \
  -run '^Test(ReleaseSecurityFloor|SecurityFloor)'
go vet -tags integration ./internal/cprecovery
```

On macOS ARM64, Go 1.27.3 and PostgreSQL 16.16 over a private Unix socket,
the round trip passed three times. All four migration tests and vet passed.
No tests skipped. No extra databases or fixture roles remained before
the disposable cluster shut down.
