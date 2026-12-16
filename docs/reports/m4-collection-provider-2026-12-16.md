# Interrupted publication collection and quota release, 16 December 2026

**M4-04 remains in progress.** Three runs of the
[collection integration test](../../internal/machines/publication_collection_provider_integration_test.go)
at `dac8fb7c1bbae88390256691a18e7cb09d490c88` passed under the race
detector with no skips. The collector used the plan and saved progress from
PostgreSQL and returned its MinIO deletion report to the same control plane.

## Observations

Two publications each contained a 128 MiB root disk and a 128 MiB data
disk. They shared the root chunk and had distinct data chunks. The test
set the project quota to the sum of both reservations. The control plane
withheld the plan during the one-hour grace period. The fixture then
advanced expiry in PostgreSQL.

| Observation | Chunks | Manifests | Original reservations held |
| --- | ---: | ---: | ---: |
| Both publications ready | 3 | 2 | 2 |
| Canceled after saving the unique chunk deletion | 2 | 2 | 2 |
| Resumed and checked target manifest absence, before database commit | 2 | 1 | 2 |
| Confirmed replay | 2 | 1 | 1 |

The next attempt received the same plan digest and the saved chunk key
and count. Across both attempts the collector called delete twice, first
for the unique chunk and then for the target manifest. It read the
surviving publication's manifest and retained the shared chunk.

The completion transaction rolled back once. Both charges remained held.
The fixture then suppressed commit acknowledgements for the write and
its replay. Only the target reservation was released. A confirmed retry
returned the original tombstone operation and collection receipt.
Restoring the surviving publication to scratch files and hashing both
files matched the original disk digests. The project admitted one
equal-sized replacement and refused another with a quota error.

## Reproduction and limits

The run used macOS ARM64, Go 1.27.3, PostgreSQL 16.16 on a private Unix
socket and MinIO `RELEASE.2025-10-15T17-29-55Z` on loopback. Use a fresh
disposable database in `SHAPEBOX_TEST_DATABASE_URL` and an empty disposable
MinIO instance. Set `SHAPEBOX_TEST_S3_ENDPOINT` to an HTTP endpoint on
127.0.0.1 with an explicit port and `SHAPEBOX_TEST_S3_BUCKET` to a bucket
whose name starts with `shapebox-test-`. Supply generated fixture credentials
in both pairs of variables, `SHAPEBOX_TEST_S3_ACCESS_KEY_ID` and
`SHAPEBOX_TEST_S3_SECRET_ACCESS_KEY`, and `SHAPEBOX_TEST_S3_ACCESS_KEY`
and `SHAPEBOX_TEST_S3_SECRET_KEY`. The first test creates the bucket.
Each collection run uses a random prefix and a separate migrated schema.

```sh
go test -tags integration -race -count=1 -v \
  -run '^TestContractMultipartConcurrentIDsOnRealS3$' ./internal/snapshotstore
SHAPEBOX_TEST_COLLECTION_PROVIDER=1 go test -tags integration -race -count=3 \
  -timeout=8m -v -run '^TestPublicationCollectionProvider$' ./internal/machines
```

Remove the disposable instances and their data after testing. The surviving
publication remains in the fixture until teardown. Both local services
were stopped and the MinIO port was clear after the run.

Snapshot completion and helper release used fixture receipts. Cancellation
and acknowledgement loss were injected in process. Installed worker
recovery, independent provider behavior, credential rotation and recovery
on a second physical host remain outside this evidence.
