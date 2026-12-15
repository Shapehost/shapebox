# Compressed publication admission, 15 December 2026

**SNP-15 remains open.** The independent storage label does not enable
compressed work or prove off-host durability. The [PostgreSQL test](../../internal/machines/publication_independent_format_integration_test.go)
at `5dc9bf7ca2d64131b638dad9df7cdabb75a193ea` uses simulated nodes and
backend metadata. No provider receives a request.

## What the control plane checked

- A fresh v2 publish with scope `independent_unqualified` returned
  `ErrNoCapacity`. The same idempotency key then admitted a v1 publication.
- The [historical fixture](../../internal/machines/publication_format_integration_test.go)
  replaced that dispatched command and its database selector with v2.
  Fresh begin and read grants were refused. Completion, completion replay
  and release still succeeded. The fixture supplies the completion digest.
- The recovery view showed the released v2 publication as unqualified,
  with the remote charge retained and staging and source holds cleared.
  Delete remained eligible. The view and admission both refused restore.
- A v1 restore under the wrong scope failed despite matching backend ID
  and configuration digest. Reusing the refused restore key with the
  correct local scope issued a v1 command for the original publication.
- The three refusals left row counts unchanged for operations, outbox,
  publications, dispatch, reservations, transfer and restore references
  and machine incarnations.

## Reproduction

Use an isolated PostgreSQL 16 database through
`SHAPEBOX_TEST_DATABASE_URL` and Go 1.27.3. Confirm explicit passes.

```sh
go test -p 1 -race -v -count=3 -shuffle=1797309484571618000 -tags integration \
  -timeout=5m -run '^Test(PublicationFormat|SnapshotRecovery|PublicationRestore)' ./internal/machines
go vet -tags integration ./internal/machines
go test -p 1 -race -v -count=1 \
  -run '^Test(Compressed(Pinned|Decode|Manifest|Cancellation)|ReconstructV2|CollectV2|Versioned|PublishV2)' \
  ./internal/snapshotexport ./internal/snapshotpublication
```

On macOS ARM64, all 40 top-level machine tests passed three times with
the race detector and no skips. Integration vet and the 12 selected codec
and engine tests passed. The disposable loopback PostgreSQL 16.16 cluster
had zero remaining machine fixture schemas before shutdown and removal.

## Remaining gates

This advances item 5 of the [compression plan](../compressed-publications-design.md#acceptance-before-enabling-compressed-admission).
[Worker recovery](s23-compressed-worker-recovery-2026-12-14.md) used a simulated
store. [Memory measurements](s23-engine-memory-2026-12-14.md) used local S3
services. Neither qualifies a compatible installed worker/helper generation
or enforces the [node memory budget](../node-memory-policy.md) during import
and recovery. Keep fresh v2 admission disabled. Item 6 still needs a managed
mixed-chunk publication, source removal, restore, guest boot and verified
cleanup. [Provider qualification](../runbooks/object-store-provider-acceptance.md)
and independent-host recovery require separate evidence.
