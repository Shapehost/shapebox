# S3 contract suite

The `-tags integration` tests in `internal/snapshotstore` run the retention
and bucket-protection contracts against a real S3-compatible provider:

| Test | File |
| --- | --- |
| `TestContractCollectionRetainsSharedChunksOnRealS3`, `TestContractMultipartCleanupOwnedOnlyOnRealS3`, `TestContractSweepCollectsCanceledUploadDebtOnRealS3` | `contract_integration_test.go` |
| `TestContractCrossProjectObjectsIsolatedOnRealS3` | `contract_crossproject_integration_test.go` |
| `TestContractResumableCollectionOfLargeTargetOnRealS3`, `TestContractResumableSweepBeyondFormerBoundsOnRealS3` | `contract_scale_integration_test.go` |
| `TestContractBucketProtectionReportsProvider`, `TestContractBucketWriterOnVersionedBucket` | `protection_integration_test.go` |

Without `AGENTS_CLOUD_TEST_S3_ENDPOINT` every test skips. A skipped run is not
storage acceptance. The variables are parsed by
`internal/snapshotstore/contract_env_test.go`. Errors name variables only and
never print the endpoint's credentials or file contents.

## Loopback mode (default)

A disposable local provider on plaintext loopback, as before.

| Variable | Value |
| --- | --- |
| `AGENTS_CLOUD_TEST_S3_ENDPOINT` | `http://127.0.0.1:<port>`; anything else is refused unless TLS mode is on |
| `AGENTS_CLOUD_TEST_S3_BUCKET` | retention bucket; created if missing |
| `AGENTS_CLOUD_TEST_S3_ACCESS_KEY_ID`, `AGENTS_CLOUD_TEST_S3_SECRET_ACCESS_KEY` | provider credentials |

The region is `us-east-1`. Setting any TLS-mode variable below without
`AGENTS_CLOUD_TEST_S3_TLS=1` is refused.

## TLS mode (`AGENTS_CLOUD_TEST_S3_TLS=1`)

For a real provider's HTTPS listener, such as the provider VM in the
object-store provider acceptance runbook
(`docs/runbooks/object-store-provider-acceptance.md`, proposed in
[#763](https://github.com/ccycv/agents-cloud/pull/763)).

| Variable | Value |
| --- | --- |
| `AGENTS_CLOUD_TEST_S3_TLS` | `1` (any other non-empty value is refused) |
| `AGENTS_CLOUD_TEST_S3_ENDPOINT` | a bare `https://host[:port]` origin: no user info, path, query or fragment |
| `AGENTS_CLOUD_TEST_S3_BUCKET` | retention bucket. It must start with `agents-cloud-test-` and already exist (TLS mode never creates it) |
| `AGENTS_CLOUD_TEST_S3_REGION` | provider region (required) |
| `AGENTS_CLOUD_TEST_S3_CREDENTIALS_FILE` | path to a regular file, not a symlink (opened with `O_NOFOLLOW` and checked by `fstat`), mode `0600` or stricter, at most 4 KiB |
| `AGENTS_CLOUD_TEST_S3_CA_FILE` | optional PEM bundle (at most 16 certificates and 64 KiB, not a symlink). When it is set, it replaces the system roots, as `ca_file` does for a node destination |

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
`AGENTS_CLOUD_TEST_S3_ACCESS_KEY_ID` or `_SECRET_ACCESS_KEY` together with
`AGENTS_CLOUD_TEST_S3_TLS=1` is refused, so the credentials file is the only
source.

Certificates are always verified (TLS 1.2 or later, against the CA file or the
system roots). There is no option to skip verification. Both the
production `Store` and the tests' own administrative client use the same
trust.

### Guards before destructive cases

- **Test marker.** The retention bucket must start with
  `agents-cloud-test-`. The protection tests create and delete their own
  buckets, named `agents-cloud-test-sec04-<random>` in both modes, so a
  bucket-policy guard that excludes `agents-cloud-test-*` leaves them working.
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
AGENTS_CLOUD_TEST_S3_TLS=1 \
AGENTS_CLOUD_TEST_S3_ENDPOINT=https://provider.lab.test:9443 \
AGENTS_CLOUD_TEST_S3_BUCKET=agents-cloud-test-plain \
AGENTS_CLOUD_TEST_S3_REGION=us-east-1 \
AGENTS_CLOUD_TEST_S3_CREDENTIALS_FILE=/root/s3-contract.creds \
AGENTS_CLOUD_TEST_S3_CA_FILE=/etc/agents-cloud/provider-ca.pem \
  ./snapshotstore.test -test.run '^TestContract' -test.v -test.count=1
```

The unit tests for parsing, refusals and redaction
(`TestContractSettings*`, `TestContractCredentials*`,
`TestRequireDedicatedBucket`) run without any provider.

## Storage-full contract (SNP-14, opt-in)

`TestContractStorageFullFailsClosedAndRecoversOnRealS3`
(`internal/snapshotstore/storage_full_integration_test.go`) and
`TestPublicationWorkerStorageFullOnRealS3`
(`internal/nodeclient/publication_storage_full_integration_test.go`) fill the
provider until it refuses writes. They run only with
`AGENTS_CLOUD_TEST_S3_STORAGE_FULL=1`, in loopback mode, against a disposable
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
| `AGENTS_CLOUD_TEST_S3_STORAGE_FULL` | `1` to run; anything else skips |
| `AGENTS_CLOUD_TEST_S3_STORAGE_FULL_VACUUM_URL` | optional loopback `http://127.0.0.1:<port>/…` URL fetched after the space is freed and before each retry. SeaweedFS returns deleted space only on a volume vacuum, for example `http://127.0.0.1:9333/vol/vacuum?garbageThreshold=0.0001` |

The tests assert that a publication refused for space leaves no manifest and no
partial chunk object, that earlier publications still restore while the store is
full, that the node keeps the journaled intent and the helper hold and never
reports completion (so the control plane keeps the reservations), and that the
same publication identity completes after space is freed. Provider responses and
recovery delays are logged on lines starting `SNP14`. Results:
`docs/reports/snp14-object-store-full-2026-12-05.md`.
