# Sealed recovery with operation history, 14 December 2026

The [opt-in history test](../../internal/cprecovery/cluster_copy_integration_test.go)
restored **340,609 rows across 127 tables** on a second PostgreSQL cluster
after dropping the source database. This extends the
[40,609-row metadata fixture](s32-sealed-metadata-2026-12-14.md) with
50,000 completed synthetic operations, 100,000 transition receipts and
150,000 delivered outbox events spread over 20,000 projects. The original
test still runs at its previous size and passed separately.

Before backup and after restore, the test joined operations to projects,
transition revisions and outbox payloads. It checked the counts, delivery
markers, status sequence and final observed state. All 150,000 delivered
events matched. The recovery path also checked the backup manifest, sealed
copy, database inventory, fenced installation receipt and project membership
digest. The restored membership state excluded a post-backup role change.

| Run | Sealed bytes | Snapshot age at open | Open through receipt and content verification |
| --- | ---: | ---: | ---: |
| 1 | 24,439,990 | 4.448 s | 7.694 s |
| 2 | 24,439,989 | 4.885 s | 7.200 s |
| 3 | 24,444,086 | 5.177 s | 6.070 s |

Both PostgreSQL 16.16 clusters ran inside one disposable Linux ARM64
container with networking disabled. They used separate system identifiers
and private Unix sockets. The setup role created a fresh target database
owned by a non-superuser without database creation rights. Final catalog
checks found zero fixture roles and databases on each cluster. The servers
stopped and the container was removed.

These timings cover a local, generated history with uniform terminal states.
They exclude live traffic, artifact retrieval, provisioning, service startup
and guest recovery. They provide no production recovery objective or
independent failure-domain evidence. The [installed drill](../plans/completion/delegation.md#l12)
remains open.

## Reproduction

Use two disposable PostgreSQL clusters and the connection settings from
the [baseline procedure](s32-sealed-metadata-2026-12-14.md#reproduction).
With Go 1.27.3 and matching PostgreSQL tools, run the following command.

```sh
SHAPEBOX_TEST_RECOVERY_HISTORY=1 go test -p 1 -v -count=3 -tags integration \
  -timeout=10m -run '^TestSealedOperationHistoryAcrossClusters$' ./internal/cprecovery
```

Check for three explicit parent and source subtest passes. Without the
opt-in flag the history test skips. Missing database or tool settings can
also cause a skip.
