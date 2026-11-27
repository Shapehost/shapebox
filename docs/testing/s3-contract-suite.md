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
