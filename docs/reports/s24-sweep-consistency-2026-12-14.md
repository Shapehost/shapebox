# Snapshot sweep consistency, 14 December 2026

**A plan protector omitted from a listing could lose both its shared root
and its unique data chunk.** The collector treated an unpinned manifest
as absent based only on the listing. A direct read of that key would
have found the manifest.

## Contradictory observations

The [memory backend tests](../../internal/snapshotpublication/sweep_consistency_test.go)
injected inconsistent responses for a canceled upload A and protector B.
Each publication held one data chunk and shared its root with the other.

| Observation | Before the fix | At `b84e96493` |
| --- | --- | --- |
| A listed but direct reads returned absent | Deleted A's data and reported absence while A's manifest remained | Retained before any deletion |
| B unpinned and omitted from the listing, still readable | Deleted all three chunks and A's manifest | Retained before any deletion |
| B replaced after all chunks were judged | Deleted A's manifest and reported success | Retained until B was restored |

A read failure for an unlisted protector also retained the sweep. The tests
checked zero progress and zero deletions on inconsistent initial observations.
A genuinely absent unpinned protector still allowed collection.

## Final window on versioned MinIO

The [S3 integration test](../../internal/snapshotstore/contract_interrupted_collection_integration_test.go)
extends the [interrupted collection contract](s24-minio-interrupted-collection-2026-12-14.md)
to cancellation after the final window checkpoint. At this point only
A's manifest remains to be deleted. A new client encounters a canonical
replacement for B under the original name, with a different digest.

On a clean archive of `7f30137e7` with the extended test alone, the collector
deleted A's manifest and returned success. The two existing cases passed.
At `b84e96493`, all three cases passed. The new case returned
`ErrRetained` with `ErrConflict`, issued no additional deletion and submitted
no new progress. Removing only the replacement version allowed the original
plan to finish. Replaying a lost completion left five object versions and
two current delete markers. B restored byte for byte against its original pin.

The tests used disposable loopback MinIO with generated credentials,
private temporary data and separate versioned buckets. Both processes exited
and their temporary storage was removed. The listing faults above were
injected in memory. MinIO supplied the real version changes.

## Verification and limits

Go 1.27.3 on macOS ARM64 passed the following checks on a clean archive
of `b84e96493` with the loopback integration environment configured.

```sh
go vet ./internal/snapshotpublication ./internal/snapshotstore
go test -race -count=1 ./internal/snapshotpublication ./internal/snapshotstore
go test -race -count=1 -run 'Collection|PublicationRetention' ./internal/machines
go test -race -tags integration -count=1 -run '^TestContractBucketInterruptedCollection$' ./internal/snapshotstore
```

[The write fence](../operator/publications.md#resuming-a-sweep-after-an-interruption)
and complete listing of manifests unknown to the plan remain necessary.
A provider that hides a key from both listing and direct reads can still
misrepresent absence. The tests used in-memory progress. SNP-28, SNP-30
and SNP-31 still need installed collection, quota and provider evidence.
