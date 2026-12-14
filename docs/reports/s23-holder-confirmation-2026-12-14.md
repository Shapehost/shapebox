# Publication holder accounting and restore retries, 14 December 2026

At `69d7b9121`, [two regressions](../../internal/machines/publication_holder_commit_integration_test.go)
reproduced provisional results in the holder inventory and publication
restore paths. A rolled-back grant, withdrawal or rotation mark returned
the changed holder. Restore begin, write and seal returned grants with
commit errors after both rollback and lost acknowledgement.

## Holder inventory

At `e27e46c85` the [holder store](../../internal/machines/publication_credential_holders.go)
withholds changes and replay flags until commit succeeds. The test
compares each operation with a fresh inventory read and audit count.

- Rollback leaves the inventory and audit count unchanged.
- Losing the original acknowledgement and the replay acknowledgement
  leaves one holder row and one new audit event for the change. A
  confirmed replay returns the same recorded holder and timestamps.
- For a revoked node, a rolled-back rotation mark leaves the holder due
  for rotation. Committing the mark removes it from the due set.
- A failed inventory read returns no page. The publication's remote
  reservation remains held throughout.

## Restore

The [restore store](../../internal/machines/publication_restore_authority.go)
withholds the grant on commit errors. For each of begin, write and seal,
the confirmed retry verifies against the expected command, node,
generation, operation and scope. The staging reference and remote
reservation remain held.

## Verification

All 34 tests matching `^TestPublication(Credential|CollectorHolders|Holder|Restore)`
passed without skips under the Go 1.27.3 race detector on macOS ARM64.
Both focused tests passed three additional times each. The two runs used
separate disposable PostgreSQL 16.16 clusters, private Unix sockets and
fresh migrated schemas.

Run the focused tests with `SHAPEBOX_TEST_DATABASE_URL` set to a disposable database.

```sh
go test -p 1 -race -count=3 -tags integration \
  -run '^TestPublication(Holder|RestoreGrant)CommitConfirmation$' ./internal/machines
```

The tests use synthetic inventory rows and a local signing fixture. They
neither rotate provider credentials nor exercise live object storage or
an installed restore.
