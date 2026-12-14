# Local MinIO bucket protection checks, 14 December 2026

**MinIO returned `Status=Enabled` while excluding the tested prefix from
versioning.** Shapebox classified the bucket as `unknown`, which fails
the [required versioning check](../operator/bucket-protection.md#bucket-protection-check).
Removing the exclusion restored the `enabled` result.

## Environment and isolation

Three separate disposable MinIO processes used the Intel macOS binary from
the [previous local storage run](local-storage-recovery-2026-12-13.md#minio-and-versioned-rollback),
release `RELEASE.2025-10-15T17-29-55Z`, executable SHA-256
`003d8da2a01849cd5b590270d9c0c35799d01ed7dec56df223639f867ac3e540`.
Each used a fresh private data directory, newly generated credentials, an
HTTP listener on an ephemeral loopback port and disabled browser and update
features. All three listeners observed for each process were loopback. Each
anonymous root GET returned 403. All processes exited with status zero and
their temporary storage was removed.

The race-enabled client and tests used Go 1.27.3 on macOS ARM64, with two
logical processors and local dependencies. Each build started with a clean
Git archive. An ephemeral client called the production
[Store.BucketProtection](../../internal/snapshotstore/protection.go).
Separate signed requests set and read the configurations.

## Versioning

The first run used `86d2754b0dad83649f6199064c003eeb3b5bc4e4`. The third
run repeated the configuration checks on an empty bucket with the combined
versioning and object-lock parser at
`f86c09e3ad2c1e920b3b3f5099a0809ae941c7ce`. Both returned these results.

| Configuration read back from MinIO | Shapebox versioning |
| --- | --- |
| New bucket with no status | `not_enabled` |
| Enabled | `enabled` |
| Enabled with `ExcludedPrefixes` containing `sec04/` | `unknown` |
| Enabled again with the exclusion removed | `enabled` |

The decisive response was

```xml
<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status><ExcludedPrefixes><Prefix>sec04/</Prefix></ExcludedPrefixes></VersioningConfiguration>
```

With the exclusion in place on the first run, two successive PUTs of
different bytes to `sec04/synthetic` returned no non-null version IDs.
Two PUTs of the same pair of payloads to `other/synthetic` returned two
distinct non-null version IDs. The check compared response IDs only.

The first run also passed all ten [S3 contracts](../testing/s3-contract-suite.md)
without skips, using a separate retention bucket with versioning enabled
and read back. The tests included the versioned compressed rollback case.
The storage-full drill was excluded.

## Object lock

The second run used `f86c09e3ad2c1e920b3b3f5099a0809ae941c7ce`.
A fresh bucket with object lock enabled returned versioning `enabled` and
object lock `not_enabled` before a default retention rule existed. After
setting a one-day `GOVERNANCE` default, the client returned `enabled` for
both controls and mode `GOVERNANCE`. The versions listing contained no
versions or delete markers. The empty bucket was deleted. The separate
`TestContractBucketProtectionReportsProvider` also passed on this build.

The one-day rule applied only to the empty test bucket. No payload object
was placed under retention. These local checks leave SEC-04 and SNP-02
open for [installed provider acceptance](../runbooks/object-store-provider-acceptance.md).
They do not measure enforcement on retained payloads, TLS, operational
credentials or independent recovery.
