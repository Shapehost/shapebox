# Interrupted collection on local MinIO, 14 December 2026

**A resumed sweep previously trusted saved marks after a pinned manifest
changed under the same object name.** The new
[versioned collection contract](../../internal/snapshotstore/contract_interrupted_collection_integration_test.go)
reproduced this on a clean archive of `f86c09e3a` with only the test added.
Ordinary collection refused the changed digest. A sweep resumed from a
completed marking checkpoint deleted the target data chunk and manifest
and returned success. The wrong version was a canonical manifest with a
changed data extent and the original source binding.

## Corrected behavior

At `8f7ea6c9dad860b98f873a0ac063deddeaf96e7d` the test used a new client
after each interruption. Ordinary collection stopped after the durable
checkpoint for its unique data chunk. The canceled-upload sweep stopped
after marking, before any deletion. Both cases used a target and a live
publication sharing one root chunk.

1. The fixture recorded the current version ID of the live manifest, wrote
   a different version under its name and checked that the new ID was current.
2. Both resumes returned `ErrRetained` with `ErrConflict`, issued no
   additional successful deletion and recorded no further progress.
3. The test administrator removed only the replacement version. The original
   ID became current again. Each collection finished from its saved progress,
   then replayed after a simulated lost completion.
4. Each bucket held exactly five object versions and two current delete
   markers, one for the target data chunk and one for the target manifest.
   The live publication restored against its SHA-256 pin, with both disks
   byte-identical to their sources. Physical retention of the old versions
   persisted after logical deletion.

The [fixture tests](../../internal/snapshotpublication/sweep_resume_test.go)
also exercised partial marks, missing bits and a premature completion flag.
The collector now compares the applied count with the listing at completion
and checks that saved marks cover every previously applied plan protector
before deleting in the resumed window. The [operator notes](../operator/publications.md#resuming-a-sweep-after-an-interruption)
describe the extra reads and the remaining assumptions for foreign manifests.

## Scope

Testing used the [same MinIO executable and isolation](s23-minio-bucket-protection-2026-12-14.md#environment-and-isolation)
with fresh private storage and credentials per process. All eleven selected
[S3 contracts](../testing/s3-contract-suite.md) passed with the race detector
on macOS ARM64, including the large resumable sweep. The shared retention
bucket was versioned. The new contract created its own versioned test buckets.
An initial results counter included subtests and rejected the run after all
eleven top-level passes. The repeat counted only top-level tests.

The snapshot publication and storage packages and focused machine collection
tests passed under the race detector. Node journal tests require Linux
`openat2` and failed on macOS. The ten node collection tests passed three
times without skips in a private Linux ARM64 container with networking
disabled and no Linux capabilities.

This exercise simulated control-plane progress in memory. It did not test
installed node reassignment, database quota release, provider lifecycle
expiry or a separate failure domain. SNP-28, SNP-30 and SNP-31 still require
[installed acceptance](../runbooks/object-store-provider-acceptance.md).
