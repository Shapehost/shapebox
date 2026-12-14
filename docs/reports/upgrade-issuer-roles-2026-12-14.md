# Upgrade publication with separate database roles, 2026-12-14

Revision `54cc78864` repeats the [two-cluster interruption drill](upgrade-issuer-postgres-2026-12-14.md)
with all 102 embedded migrations on the history cluster. The checkpoint
cluster has a dedicated reservation table. Both use private Unix sockets on
one machine. All application connections authenticate directly by SCRAM.
The local PostgreSQL bootstrap account provisions the disposable databases,
controls the test servers and injects fixture faults.

## Observations

The [role fixture](../../internal/serviceinstall/upgrade_issuer_pg_roles_integration_test.go)
uses a migration owner on each cluster. The history owner runs
`ApplyForRuntime`. The issuer runtime creates the node, administrator,
artifact policy and genesis records under the project's actual constraints.
The test verifies the migration ledger and runtime privileges, checks
session identities and excludes superuser and owner membership for the
three application logins.

| Login | Successful operation | PostgreSQL denied with SQLSTATE 42501 |
|---|---|---|
| Issuer runtime | Insert the canonical grant and outcome, advance the head and record the audit event | Update an immutable issuance |
| Checkpoint runtime | Read the reservation and conditionally update its head column | Delete the reservation |
| Audit reader | Verify the chain with writer access forbidden and match the event to the actor, node and envelope digest | Update the audit head |

The [history transaction](../../internal/serviceinstall/upgrade_issuer_pg_integration_test.go)
takes the shared migration lock and uses `audit.RecordAndCommit`. Omitting
the outcome triggers the deferred completeness check. An expired commit
window returns `audit.ErrCommitWindow`. Both failures preserve genesis
and leave the audit chain empty. The [recovery test](../../internal/serviceinstall/upgrade_issuer_pg_recovery_integration_test.go)
interrupts PostgreSQL immediately after reservation, before the history
commit and after the history commit. The first two cuts leave no committed
history or audit entry. The final restart and exact replay retain one
issuance and one matching `node.upgrade.authorize` event.

## Restore finding

The first run failed the runtime privilege check on a copy created with
`CREATE DATABASE ... TEMPLATE`. PostgreSQL copied the table grants but
granted `TEMPORARY` to `PUBLIC` on the new database. The revised fixture
requires this refusal before any replay. It checks that no checkpoint
answer or write is available, reconciles the copied database with
`ApplyForRuntime` as owner and verifies the ledger, privileges and empty
audit before retrying. Replaying the original candidate against the
retained reservation then produces one matching audit event on that copy.

## Verification and limits

PostgreSQL 16.16 and Go 1.27.3 ran on Darwin ARM64. With
`SHAPEBOX_TEST_POSTGRES_BIN` pointing to the local server tools, the
following command passed 51 top-level upgrade tests and one teardown
cluster test three times each. No tests skipped. Nine immediate shutdowns
ran across the three upgrade repetitions. Cleanup removed the test clusters.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m -run '^(TestUpgrade|TestRetainedPublisherAcrossClusters$)' ./internal/serviceinstall ./internal/nodeteardown
```

The native serviceinstall package passed separately. Integration-tagged
`go vet` passed on Darwin ARM64 and for Linux AMD64 across serviceinstall,
nodeteardown and pgtestcluster.

The fixture uses disposable signing keys and test SQL for one candidate.
It does not run the live issuer decision, enforce live maintenance and
release policy, retain the original candidate across a common storage
loss or deliver a grant to an installed host. The audit reader verifies a
hash chain without an independent external anchor. No product defaults
or installed authority changed.
