# Sealed metadata recovery after source removal, 14 December 2026

At `ce72d92d2`, three [two-cluster tests](../../internal/cprecovery/cluster_copy_integration_test.go)
restored a sealed backup of **127 tables and 40,609 rows**. Each archive
was 5,410,123 bytes and spanned multiple authenticated frames. The test
combined the [sealed copy](scheduled-copy-2026-12-14.md) format with a
[separate restore server](s32-two-cluster-recovery-2026-12-14.md).

## Evidence

1. Seed 20,000 synthetic projects, 500 member accounts and 20,000
   memberships in addition to the baseline fixture. Hash the ordered
   project IDs, names, member IDs, emails and roles before backup.
2. Run the backup, verify the manifest and change one membership from
   viewer to operator. Confirm that this changes the digest. Seal the
   original snapshot with a dedicated backup key.
3. Keep the sealed file and its separate key, the snapshot manifest
   digest and the expected content digest. End the source subtest, which
   removes its plaintext files, authority keys and database. Confirm
   database removal in the source catalog before opening the archive.
4. Check the manifest digest during unsealing. Restore in fenced mode on
   the second cluster as a database owner without superuser or database
   creation privileges. Check the saved receipt against the manifest,
   configuration and database. Recompute the digest and counts. All
   runs matched the original content, excluding the later role change.

| Run | Snapshot age when opening began | Opening through receipt and content checks |
| --- | ---: | ---: |
| 1 | 1.125 s | 1.893 s |
| 2 | 0.846 s | 1.452 s |
| 3 | 0.722 s | 1.164 s |

Both servers were already running on the same macOS ARM64 host. The
second interval includes target role and database creation. Neither
interval establishes an operator objective. The workload excludes
artifact storage, host provisioning, service startup and guest recovery.
[L12](../plans/completion/delegation.md#l12) still requires a separate
installation and a usable restored workload.

## Reproduction

Use two disposable PostgreSQL clusters with separate system identifiers.
Set `SHAPEBOX_TEST_DATABASE_URL` and `SHAPEBOX_TEST_RESTORE_DATABASE_URL`
to their respective test administrator URLs. The fixture requires
superuser setup on both. Set `SHAPEBOX_TEST_POSTGRES_BIN` to the absolute
client tool directory. Check for three explicit parent and source subtest
passes, since missing settings can skip the test.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=10m \
  -run '^TestSealedMetadataAcrossClusters$' ./internal/cprecovery
go vet -tags integration ./internal/cprecovery
```

A clean archive passed both commands with Go 1.27.3 and PostgreSQL
16.16. Both clusters used private Unix sockets with TCP disabled. Final
catalog checks found zero fixture databases or roles on either cluster.
Both servers stopped and the temporary files were removed.
