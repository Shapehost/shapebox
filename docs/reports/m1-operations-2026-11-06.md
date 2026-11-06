# M1 durable operation admission and outbox — 6 November 2026

This increment prepares durable operation admission and leased outbox delivery in `internal/operations` with schema `migrations/0001_operations.sql`. It is separate from the M0 checkpoint/network/Android-candidate PR and does not close M0 or M1. Root reported four integration tests passing against a real isolated PostgreSQL16.15 instance; the real-database race test subsequently passed in3.534seconds and vet passed. The final combined checks below passed after module tidy and gofmt; exact revision `e572318a155ea50e07d702ae8c21eb6e1378a3b8` was reviewed with no blocking findings and [PR7](https://github.com/ccycv/agents-cloud/pull/7) squash-merged as `ab9b2ea`.

## Implemented behavior

An admission transaction creates the pending operation and its outbox event together. Idempotency is scoped by project/action/key; exact request bytes determine identity. Same-key/same-request replay returns the original operation; differing request bytes conflict. Desired state remains separate from observed state. The caller still owns authenticated project scope and request canonicalization.

Workers claim bounded batches through `FOR UPDATE SKIP LOCKED`, with database-clock leases and incrementing fencing tokens. Acknowledgement requires the current owner/token and a still-valid lease, including when waiting for a row lock consumes the remaining lease lifetime. This fences outbox acknowledgement; it does not fence remote runtime effects. Delivery remains at least once and consumers must deduplicate.

## Isolated verification

Root installed SHA-256-verified Go1.27.3 in a private lab prefix, preserving the existing toolchain. The [official Go download metadata](https://go.dev/dl/?mode=json) supplied Linux/amd64 archive SHA-256 `65efbc80fdc1fa2cd2631cad5b481777a68e8725f34e89f50fc6ac714e379b40` (70,588,678bytes). [Go release policy](https://go.dev/doc/devel/release) currently supports1.27 and1.26; the former Go1.22 lab compiler is not the ongoing product target. The integration driver is pgxv5.11.0, whose minimum is Go1.25; final module/toolchain pinning belongs to this new increment, not the previous M0 evidence.

PostgreSQL16.15 is bound locally at127.0.0.1:5432 inside `agents-cloud-m0-01`, using a dedicated disposable database/role. No credentials are included here. Tests create random owned schemas and drop only those schemas. Relevant command:

```sh
go test -tags integration ./internal/operations -count=1
```

Root reports all four tests passed, then the real-PostgreSQL integration suite passed under the race detector in3.534seconds and `go vet` passed. Root also applied gofmt to the new files. The dedicated test DSN is kept outside the repository in an owner-only0600 file; no credential value is included in artifacts. Parent applications remain untouched.

The four tests are:

- `TestConcurrentIdempotencyAndScope`: twelve concurrent duplicate requests, project/action scope separation and conflicting request detection.
- `TestAtomicRollbackOnOutboxFailure`: forced event insertion failure rolls back the admitted operation.
- `TestSkipLockedAndLeaseFencing`: row-lock exclusion, lease expiry/reclaim and stale acknowledgement rejection.
- `TestAckRejectsLeaseExpiredWhileWaitingOnRowLock`: expiry is checked after obtaining the row lock, closing the delayed-ack race.

M0 PR6 merged separately at `f16f4b437f4394e11e895a782c2e63662211d2b9`. This foundation was integrated on `feat/m1-durable-operations` with Go1.27.3 and pgxv5.11.0 pins, then merged in PR7. Dependency tidy and gofmt completed, pgxv5.11.0 is a direct dependency and go.sum is fixed. The combined checks below passed in the isolated lab; final-source review passed on `e572318a155ea50e07d702ae8c21eb6e1378a3b8`; PR7 merged as `ab9b2ea`.

## Remaining gates

There is no API/auth boundary, scheduler, host enrollment, durable operation transition/reconciliation loop or remote-effect fencing in this increment. Migration-runner preparation and its separate tests are recorded below. Lease renewal, retry/backoff/dead-letter policy, pruning and authorization for dispatch remain future work. This focused increment passed final-source checks/review and merged in PR7. Next work is durable operation-state transitions and their coordinated migration, followed by the remaining control-plane boundaries. The existing M0 Android and dedicated-host qualification gates remain independently open.

## Migration runner preparation

Root additionally reports six real-PostgreSQL migration tests passed under the race detector in1.667seconds, with vet passing. The new `migrations/migrate.go` increment covers serialized apply/replay, checksum drift/unknown future rejection, transactional rollback on SQL failure, cancellation while waiting for the migration lock, rejection of temporary selected schemas and protection against a temporary ledger shadowing the selected schema. Test names are `TestConcurrentApplyAndReplay`, `TestChecksumDriftAndUnknownFuture`, `TestAllOrNothingOnSQLFailure`, `TestCancellationWhileWaitingForMigrationLock`, `TestTemporaryLedgerCannotShadowSelectedSchema` and `TestTemporarySelectedSchemaRejected`.

This supersedes the initial absence of a migration runner within the prepared next-branch scope; reviewed source identity and PR7 merge are recorded above; dependency tidy and combined checks passed. It does not create the remaining control-plane/auth/enrollment/runtime-reconciliation product. All M1 files and this report remain separate from the M0 PR6 scope.

## Combined final-source validation

After `go mod tidy` and gofmt, root ran the integrated Go1.27.3 module with the private disposable PostgreSQL environment and reports all commands passed:

```sh
go test -p 2 ./...
go test -p 2 -race -tags integration -count=1 ./...
go vet -tags integration ./...
```

The combined race run included every package plus real-database operation tests (3.340seconds) and migration tests (1.737seconds), along with guest protocol, VMM and CLI tests. The DSN stayed in its protected lab file/environment and was not exported into repository evidence. This replaces the earlier pending-final-check status; review of exact commit `e572318a155ea50e07d702ae8c21eb6e1378a3b8` found no blocking issues and PR7 merged as `ab9b2ea`. These checks do not establish production readiness, host-agent enrollment or the complete M1 exit gate.
