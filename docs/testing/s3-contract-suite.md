# S3 contract suite

The `-tags integration` tests in `internal/snapshotstore` exercise disk
restore, retention and bucket protection against an S3-compatible provider.

| Test | File |
| --- | --- |
| `TestContractCollectionRetainsSharedChunksOnRealS3`, `TestContractMultipartCleanupOwnedOnlyOnRealS3`, `TestContractMultipartConcurrentIDsOnRealS3`, `TestContractSweepCollectsCanceledUploadDebtOnRealS3` | `contract_integration_test.go` |
| `TestContractPairedReplicaRecovery` (two loopback stores) | [paired_replica_integration_test.go](../../internal/snapshotstore/paired_replica_integration_test.go) |
| `TestContractPairedProcessLoss` (loopback only) | [paired_process_integration_test.go](../../internal/snapshotstore/paired_process_integration_test.go) |
| `TestContractPairedDiskRestoreWithoutSourceOnRealS3` | `contract_restore_integration_test.go` |
| `TestContractCrossProjectObjectsIsolatedOnRealS3` | `contract_crossproject_integration_test.go` |
| `TestContractResumableCollectionOfLargeTargetOnRealS3`, `TestContractResumableSweepBeyondFormerBoundsOnRealS3` | `contract_scale_integration_test.go` |
| `TestContractBucketInterruptedCollection` | `contract_interrupted_collection_integration_test.go` |
| `TestContractBucketVersionedCompressedRollback` | `compressed_rollback_integration_test.go` |
| `TestContractBucketProtectionReportsProvider`, `TestContractBucketWriterOnVersionedBucket` | `protection_integration_test.go` |
| `TestLocalGovernanceCollection` (loopback only) | [governance_integration_test.go](../../internal/snapshotstore/governance_integration_test.go) |

Without `SHAPEBOX_TEST_S3_ENDPOINT` the default suite skips.
Explicitly enabling local governance without the endpoint fails. A skipped run is not
storage acceptance. The variables are parsed by
`internal/snapshotstore/contract_env_test.go`. Errors name variables only and
never print the endpoint's credentials or file contents.

The separate [Linux node worker contract](../reports/m4-recovery-2026-12-16.md#reproduction)
requires a never-versioned disposable loopback bucket, integration tags
and `SHAPEBOX_TEST_S3_MIXED_WORKER=1`. Its publication and restore
exercise uses a synthetic dispatch. Do not combine it with a storage-full run.

## Loopback mode (default)

A disposable local provider on plaintext loopback, as before.

| Variable | Value |
| --- | --- |
| `SHAPEBOX_TEST_S3_ENDPOINT` | `http://127.0.0.1:<port>`; anything else is refused unless TLS mode is on |
| `SHAPEBOX_TEST_S3_BUCKET` | retention bucket; created if missing |
| `SHAPEBOX_TEST_S3_ACCESS_KEY_ID`, `SHAPEBOX_TEST_S3_SECRET_ACCESS_KEY` | provider credentials |

The region is `us-east-1`. Setting any TLS-mode variable below without
`SHAPEBOX_TEST_S3_TLS=1` is refused.

### Retained payloads on disposable MinIO

The separate [governance test](../../internal/snapshotstore/governance_integration_test.go)
requires the loopback endpoint and disposable MinIO administrator
credentials above. It ignores `SHAPEBOX_TEST_S3_BUCKET`.
It creates its own random bucket. Only test cleanup requests a governance
bypass to remove versions from that bucket. Leave all TLS variables unset.

```sh
SHAPEBOX_TEST_S3_LOCAL_GOVERNANCE=1 go test -race -tags=integration -count=3 \
  -run '^TestLocalGovernanceCollection$' -v ./internal/snapshotstore
```

On 16 December 2026 all three repetitions passed with Go 1.27.3 on macOS
ARM64 and the [same MinIO executable as the empty bucket check](../reports/s23-minio-bucket-protection-2026-12-14.md#environment-and-isolation).
MinIO initially refused the control write with HTTP 507 on a nearly full
volume. The successful run used a fresh 2 GiB APFS sparse image, temporary
credentials and a loopback listener. No buckets remained after cleanup.
MinIO exited successfully and the image was detached and removed.

In each repetition the administrator could delete an unlocked control
version. After enabling one-day governance retention, MinIO refused
ordinary version deletion for both manifests and all three synthetic
chunks. Collection hid the target manifest and its exclusive chunk.
Replay preserved the same two delete markers. The surviving publication
restored both disks, including the shared root. Reading each original
version by ID returned the original bytes for all five objects.

This checks immediate enforcement and replay. Retention expiry, TLS,
operator credentials and [installed provider acceptance](../runbooks/object-store-provider-acceptance.md)
remain unverified by this test.

## TLS mode (`SHAPEBOX_TEST_S3_TLS=1`)

For a real provider's HTTPS listener, such as the provider VM in the
object-store provider acceptance runbook
(`docs/runbooks/object-store-provider-acceptance.md`, proposed in
[#763](https://github.com/Shapehost/shapebox/pull/763)).

| Variable | Value |
| --- | --- |
| `SHAPEBOX_TEST_S3_TLS` | `1` (any other non-empty value is refused) |
| `SHAPEBOX_TEST_S3_ENDPOINT` | a bare `https://host[:port]` origin: no user info, path, query or fragment |
| `SHAPEBOX_TEST_S3_BUCKET` | retention bucket. It must start with `shapebox-test-` and already exist (TLS mode never creates it) |
| `SHAPEBOX_TEST_S3_REGION` | provider region (required) |
| `SHAPEBOX_TEST_S3_CREDENTIALS_FILE` | path to a regular file, not a symlink (opened with `O_NOFOLLOW` and checked by `fstat`), mode `0600` or stricter, at most 4 KiB |
| `SHAPEBOX_TEST_S3_CA_FILE` | optional PEM bundle (at most 16 certificates and 64 KiB, not a symlink). When it is set, it replaces the system roots, as `ca_file` does for a node destination |

The credentials file holds `key=value` lines. Blank lines and lines that start
with `#` are ignored:

```text
access_key_id=…
secret_access_key=…
# optional:
session_token=…
```

Unknown keys, duplicate keys and missing values are refused. In TLS mode
credentials never come from the environment: setting
`SHAPEBOX_TEST_S3_ACCESS_KEY_ID` or `_SECRET_ACCESS_KEY` together with
`SHAPEBOX_TEST_S3_TLS=1` is refused, so the credentials file is the only
source.

Certificates are always verified (TLS 1.2 or later, against the CA file or the
system roots). There is no option to skip verification. Both the
production `Store` and the tests' own administrative client use the same
trust.

### Guards before destructive cases

- **Test marker.** The retention bucket must start with
  `shapebox-test-`. The protection tests create and delete their own
  buckets, named `shapebox-test-sec04-<random>` in both modes, so a
  bucket-policy guard that excludes `shapebox-test-*` leaves them working.
- **Dedicated bucket.** Before any test writes, the retention contract lists
  every object version and delete marker in the bucket (so noncurrent
  history counts too) and its multipart uploads. It refuses the run if any key
  lies outside `m4-retention-contract/` (the namespace every run's random
  prefix lives in), if a listing fails or is truncated without a token, or if
  the inventory exceeds 20 pages. Leftovers from an earlier interrupted
  contract run are allowed. Each run still deletes only its own random prefix.
- The protection tests need the test-administrator credential (they create
  object-lock buckets and delete versions with `BypassGovernanceRetention`),
  never a node credential.

### Example

```bash
install -m 600 /dev/null /root/s3-contract.creds   # then write the two lines
SHAPEBOX_TEST_S3_TLS=1 \
SHAPEBOX_TEST_S3_ENDPOINT=https://provider.lab.test:9443 \
SHAPEBOX_TEST_S3_BUCKET=shapebox-test-plain \
SHAPEBOX_TEST_S3_REGION=us-east-1 \
SHAPEBOX_TEST_S3_CREDENTIALS_FILE=/root/s3-contract.creds \
SHAPEBOX_TEST_S3_CA_FILE=/etc/shapebox/provider-ca.pem \
  ./snapshotstore.test -test.run '^TestContract' -test.v -test.count=1
```

The unit tests for parsing, refusals and redaction
(`TestContractSettings*`, `TestContractCredentials*`,
`TestRequireDedicatedBucket`) run without any provider.

## Paired disk recovery from a second store

Use two disposable loopback S3 processes with separate empty data directories,
the same test bucket name and the same temporary test credentials. Configure
the first as in loopback mode above. Set `SHAPEBOX_TEST_S3_REPLICA_ENDPOINT`
to the second process's `http://127.0.0.1:<port>` address. Leave TLS mode unset.

```sh
go test -race -tags integration -count=3 -v \
  -run '^TestContractPairedReplicaRecovery$' ./internal/snapshotstore
```

Check for three passes each of v1 and v2. Both endpoints must have separate
bucket namespaces. The fixture copies chunks and retains the manifest for
the final write. It removes the original disks and objects, checks that
the destination publication is absent, then writes the manifest and
restores both disks through a fresh client. This exercises the recovery
reader with manually copied objects. It does not configure replication.
Stop both disposable processes and remove their temporary data after the run.

## Paired disk restore after source removal

Use a disposable contract bucket and the settings above. Run with Go
1.27.3 for the pinned v2 encoder. The test deliberately overwrites and
deletes a synthetic data chunk under each run's random prefix.

```sh
go test -race -tags integration -count=1 -v \
  -run '^TestContractPairedDiskRestoreWithoutSourceOnRealS3$' ./internal/snapshotstore
```

Check that both `v1` and `v2` pass. Each case cancels publication after
each successive acknowledged write, reusing the same publication ID.
The manifest must remain absent after the first and second chunks. After
the manifest write the caller still receives no pin. Both disks must already
verify in storage and a retry must recover the same pin. The offline test
`TestSDKPublicationInterruptedAfterEachObject` also checks the conditional
write count against an HTTP fixture.

The source disks are closed and removed before any restore. A new client and a fresh pair of scratch files receive the pinned
restore. Both lengths and SHA-256 digests must match, including an 8 MiB
zero extent. The v2 data chunk must use gzip.

With the manifest still pinned and readable, a same-length overwrite must
produce an integrity error and deletion must produce a missing-object error.
Each attempt uses a new client and destination. The test discards both
scratch files on failure, even if the root disk has already been written.

This exercises the publication engine on one machine. Installed recovery
with an unavailable source host and an independent destination still requires
the [two-host drill](../runbooks/lw18-two-host-lab.md).

## Compressed rollback on a versioned bucket

`TestContractBucketVersionedCompressedRollback` creates its own disposable
versioned bucket with the protection suite's administrator credentials.
It removes the local sources and overwrites one gzip chunk with same-size
invalid bytes. A new read must fail integrity verification. A delete marker
then hides the object and the read must report missing data. Removing the
marker alone must expose the same integrity failure. Only after removing
the bad version can a fresh client recover both original disk digests under
the original manifest pin. The fixture removes every version and the bucket.

## Storage-full contract (SNP-14, opt-in)

`TestContractStorageFullFailsClosedAndRecoversOnRealS3`
(`internal/snapshotstore/storage_full_integration_test.go`) and
`TestPublicationWorkerStorageFullOnRealS3`
(`internal/nodeclient/publication_storage_full_integration_test.go`) fill the
provider until it refuses writes. They run only with
`SHAPEBOX_TEST_S3_STORAGE_FULL=1`, in loopback mode, against a disposable
server whose data directory is a small dedicated filesystem (the 2026-12-05
runs used a 128 MiB tmpfs). TLS mode is refused: never point them at a shared or
real provider. The `^TestContract` pattern above matches the store test, but
without the opt-in variable it skips. The two tests fill the same provider, so
run the two packages one after the other (`go test` runs package binaries in
parallel; `-p 1` also works). Each test first creates the object
`snp14-storage-full.lock` at the bucket root with `If-None-Match: *` and
deletes it when done, so a concurrent second test fails at once instead of
corrupting the first one's results. Start a fresh server for each run: a
provider can stay full after a test frees its objects (see the reclaim delays in
the report below), and the lock write then fails with the provider's error.

| Variable | Value |
| --- | --- |
| `SHAPEBOX_TEST_S3_STORAGE_FULL` | `1` to run; anything else skips |
| `SHAPEBOX_TEST_S3_STORAGE_FULL_VACUUM_URL` | optional loopback `http://127.0.0.1:<port>/…` URL fetched after the space is freed and before each retry. SeaweedFS returns deleted space only on a volume vacuum, for example `http://127.0.0.1:9333/vol/vacuum?garbageThreshold=0.0001` |

The tests assert that a publication refused for space leaves no manifest and no
partial chunk object, that earlier publications still restore while the store is
full, that the node keeps the journaled intent and the helper hold and never
reports completion (so the control plane keeps the reservations), and that the
same publication identity completes after space is freed. Provider responses and
recovery delays are logged on lines starting `SNP14`. Results:
`docs/reports/snp14-object-store-full-2026-12-05.md`.

## Interrupted collection on a versioned bucket

`TestContractBucketInterruptedCollection` uses fresh disposable protection
buckets and requires the test administrator. It interrupts ordinary
collection after a chunk deletion and a canceled-upload sweep after marking.
A new client resumes with the same plan while a replacement version of a
pinned protector is current. Both cases must refuse without further deletion.
After the fixture removes that version, the original must become current.
Retry and replay must leave exactly two delete markers and five retained
object versions, and the live publication must restore against its pin.

## Multipart cleanup with conflicting ages

The [HTTP fixtures](../../internal/snapshotstore/multipart_retry_test.go)
at `898f7e6e2` with the new regression tests overlaid reproduced eight
failures. A provider could list the same key and upload ID as both recent
and stale. Cleanup still sent an abort, regardless of which observation
appeared first in the prefixed response. An all-zero initiation time also
counted as stale, and duplicate stale rows caused duplicate requests.

At `1a4134f36` the sweeper checks the bounded listing before sending the
first abort. A repeated owned identity or a zero timestamp refuses the
window. An absent timestamp still skips that upload. Different upload IDs
on the same object are independent. The existing limit of ten pages and
10,000 inspected entries applies to one pass. A truncated pass cannot
establish consistency with unseen entries or a later listing. An abort
that loses its response still requires a fresh listing.

Fourteen focused tests passed three times with the race detector,
including conflicts across pages in both prefix and fallback mode.
Run the following from the repository root.

```sh
go test -count=3 -race -run 'Multipart|IncompleteMaintenancePages' ./internal/snapshotstore
```

At `717b33249`, twelve selected contract tests passed under the race
detector with disposable loopback MinIO. The concurrent-ID test wrote a
committed chunk, opened two uploads at its key and checked both IDs.
Neither was aborted at the real clock. After advancing only the store
clock, cleanup aborted both, a repeat aborted none, and reading the chunk
returned its original bytes. Use the loopback settings above to repeat.

```sh
go test -race -tags integration -count=1 -run '^TestContractMultipart' ./internal/snapshotstore
```

Only the fixtures supplied contradictory listings. The provider test
does not qualify an independent store, installed collector or real-time
retention interval.
