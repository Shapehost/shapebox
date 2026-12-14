# Collector reporting during reassignment, 14 December 2026

A publication retention read could name the old collector and show the
new collector's credential role. In a [PostgreSQL regression test](../../internal/machines/publication_holder_snapshot_integration_test.go),
node A held and reported the publisher role. Node B held and reported
the collector role. Both were in the same project pool. The default
reporting-only mode allowed the initial assignment to A.

The test paused an in-flight read at the collector reports table. After
PostgreSQL confirmed the lock wait, the normal administrator operation
moved collection to B. The original read then returned A's ID with
`collector` for both roles. Neither role belonged to A.

The [retention query](../../internal/machines/publication_retention.go)
now uses repeatable read. The collector assignment, stranded reason and
holder evidence share a transaction snapshot.

| Request | Collector | Recorded role | Reported role | Pool collector count |
| --- | --- | --- | --- | --- |
| Before the move | A | publisher | publisher | 1 |
| Overlapping the move | A | publisher | publisher | 1 |
| After the move committed | B | collector | collector | 1 |

The [operator procedure](../operator/publications.md#enforcement)
covers refresh after reassignment. The change leaves collector selection,
authorization, lease checks and enforcement defaults intact.

## Local verification

Go 1.27.3 on macOS ARM64 used PostgreSQL 16.16 on a private Unix socket.
The integration selection ran three times. No provider credentials or
installed nodes were involved. This test covers reporting during a move.
The [interrupted sweep test](s24-canceled-sweep-reassignment-2026-12-14.md)
covers deletion progress and quota retention.

```sh
# Select a disposable database with SHAPEBOX_TEST_DATABASE_URL.
go test -p 1 -race -count=3 -tags integration \
  -run '^TestPublication(HolderReportDuringReassignment|CollectorHolders|CredentialHolder|CredentialRotation|CollectionReassignmentAfterSourceLoss)' ./internal/machines
go vet -p 1 -tags integration ./internal/machines
go test -p 1 -race -count=1 -run 'Collection|PublicationRetention|Holder' ./internal/machines ./internal/snapshotpublication
```
