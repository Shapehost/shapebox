# S10 local installation preflight, 14 December 2026

The [CLI order test](../../cmd/shapebox/install_order_integration_test.go)
exercised the [control-plane installation order](../operator/install.md#2-control-plane)
with [separate database roles](../operator/audit.md#database-role-split).
It used a disposable PostgreSQL 16.16 cluster on a private Unix socket on
macOS ARM64. Before migration, bootstrap refused to create the token file.
Two successive owner migrations succeeded. Runtime diagnostics reported a
reachable, current database with a security floor after each migration.

On separate disposable databases the test changed one checksum or added a
future migration. Offline diagnostics still returned skipped and unknown.
Online diagnostics reported drift for the checksum and unknown for the
future version. Bootstrap produced no output, token file or bootstrap row.
The migration command refused each incompatible history and preserved the
original verification error.

The [startup checks](../../cmd/control-plane/database_role_integration_test.go)
accepted repeated starts against current history with the runtime role.
Both single-role and split-role startup refused each incompatible history
with a generic initialization error. An attempted start at epoch 2 left the
database floor at 1. The [standalone administrator test](s11-local-administrator-2026-12-14.md)
covers the successful setup path.

## Reproduction

Set `SHAPEBOX_TEST_DATABASE_URL` to a disposable server with database and
role creation privileges as described by the
[fixture](../../internal/rolesplittest/rolesplittest.go). Check the verbose
output for skipped cases. Six top-level integration and CLI tests and all
eight local Compose helper tests passed with race detection.

```sh
go test -p 1 -race -count=1 -tags=integration -run '^Test(PrepareDatabaseRoleSplit|DatabaseStartupRefusesIncompatibleHistory|InstallPreflightRefusesIncompatibleBootstrap|DBMigrateCommand|StandaloneAdministratorSetup|StandaloneOfflineDiagnostics)$' -v ./cmd/control-plane ./cmd/shapebox
go test -p 1 -race -count=1 ./internal/devcompose
```

The [initialization](../../internal/devcompose/init_test.go) and
[renewal](../../internal/devcompose/renew_test.go) tests use temporary
directories. These checks exercised startup functions locally. No installed
process restart, mounted volume recreation, deployed TLS rotation or live
Compose run took place. [INS-12](../security/findings-register.md#ins-12)
still needs native amd64. Later [ARM64 renewal checks](s10-dashboard-renewal-2026-12-14.md)
and the [manual workflow](../control-plane-compose.md#renew-the-localhost-development-certificate)
addressed the development documentation scope of [INS-14](../security/findings-register.md#ins-14).
