# Signed upgrade histories across fenced restores, 14 December 2026

**Both restored databases matched their own backup and journal evidence.
Both refused a newer issuer head retained outside the backups.** A completion
changed the reported outcome without changing the signed issuer history.
A matching head alone cannot establish completion.

## Procedure

At `fb31bf437`, the [fenced backup test](../../internal/machines/upgrade_restore_history_integration_test.go)
used two disposable PostgreSQL 16.16 clusters with distinct system
identifiers on one Mac. Each used a private Unix socket with TCP disabled.
The source had a fresh migrated schema, synthetic administrator, qualified
node fixture, maintenance setting and target policy. The fixture generated
a disposable CA and execution signing key.

1. Sign a grant, append it using the maintenance and policy locks, and
   compute the expected issuer head from the returned envelope. Keep that
   head and a synthetic node journal attempt in test memory outside the
   database and backup directories.
2. Run `cprecovery.Backup` and `VerifyBackup`. Record a synthetic completion
   directly in the outcome table and repeat the backup and verification.
   Keep the two distinct manifest digests.
3. Append a second signed grant to the source and retain its newer head.
4. Restore each backup into a separate empty target database using
   `cprecovery.Restore` in fenced mode. Require a fresh target signer,
   retain the source public key for verification and check that the
   restored node owning the history was revoked. Reconcile against the
   actual protected receipt and keys written by the restore.

| Restored snapshot | Reported | Unreported | Of those, consumed |
| --- | ---: | ---: | ---: |
| Before the completion | 0 | 1 | 1 |
| After the completion | 1 | 0 | 0 |

Neither snapshot had a recorded void or expiry. Each comparison rejected
the other manifest digest, the second grant's head and an unresolved
journal, returning a conflict and zero counts. The completed case also
rejected a substituted terminal digest in an otherwise consistent journal.
Repeating the matching comparison returned the original counts with
no additional audit events.

## Verification

Use disposable PostgreSQL 16 servers only. Set `SHAPEBOX_TEST_DATABASE_URL`
for the source, `SHAPEBOX_TEST_RESTORE_DATABASE_URL` for the separate
target server with database creation rights, and `SHAPEBOX_TEST_POSTGRES_BIN`
to the absolute physical directory of matching PostgreSQL tools. Resolve
symlinks first. Use single-host PostgreSQL URLs. Both test roles need
permission to read `pg_catalog.pg_control_system()`. Check for skips.

```sh
go test -p 1 -race -v -count=3 -run '^TestUpgradeReconcile' -tags integration -timeout=5m ./internal/machines
go vet -tags integration ./internal/machines
```

Go 1.27.3 on Darwin ARM64 passed all nine top-level tests three times
with zero skips in 27.514 seconds. The new case performed six fenced
restores in those runs. Vet passed. Both clusters stopped and their
temporary directories were removed.

## Cluster identity check

At `ab7fe203f`, the test compares PostgreSQL system identifiers after
creating the source fixture and before signing a grant, taking a backup or
creating a target database. A missing identifier or a matching pair fails
the test. Different database names or URLs alone do not prove isolation.

For the negative check, use a second empty database on the disposable
source cluster as the restore URL and run only
`TestUpgradeReconcileFencedBackups` once. The test must fail with
`source and restore must use independent PostgreSQL clusters`. This
check took 0.41 seconds. The source server's DDL log contained no
`CREATE DATABASE ac_dr_` statement.

With a separate restore cluster, the first attempt refused a symlinked
PostgreSQL tool directory at backup preflight. After resolving the path,
the full race command above passed all 27 top-level executions and six
fenced restores in 25.807 seconds without skips. Vet passed. The two
PostgreSQL 16.16 clusters ran on private Unix sockets on one Mac and
were stopped and removed. This checks distinct cluster identities only.

## Limits

The [issuer comparison](../design/upgrade-issuer-storage.md#restore-inventory-verification)
remains a read-only diagnostic. This test used real PostgreSQL dumps,
restores and issued signatures. The retained values shared the test
process and hardware. No independent witness service, authenticated
completion, locked installed node journal, production key custody,
takeover, service upgrade or rollback was exercised. The source continued
issuing after the backups. Neither restored database can use this result
as permission to resume issuance. S08 and L10 remain open.
