# Local storage and recovery verification on 13 December 2026

**All ten selected object storage tests and the database recovery drills
passed.** These were private macOS arm64 processes on one computer. They
provide source evidence for S23 and S32. L09 and L12 still need an installed
candidate, independent storage and recovery targets, and a working guest.

## Environment

Go 1.27.3 ran race-enabled integration tests from a clean Git archive at
`be181da5b`. Both source and restore used fresh PostgreSQL 16.16 clusters
on separate private Unix socket directories. Each run stopped its clusters
and removed the temporary data. The first run used in-memory artifact storage.
The second used SeaweedFS 4.53 in mini mode with fresh disposable credentials,
a private directory and a dedicated bucket. All ten observed listeners bound
only to IPv4 loopback. An unsigned S3 request returned 403. The fixture
exited and its data directory was removed after testing.

The [upstream release](https://github.com/seaweedfs/seaweedfs/releases/tag/4.53)
listed SHA-256 `152a89d83e66372cc50c25d67e67a51ab295efbf85b88c139ca9965adc369b6f`
for `darwin_arm64.tar.gz`. The downloaded archive matched. The executable
hashed to `eee36c712847ed0f1ac9a0df1065f30b7bb11082541553dd3efc2b35cb074c5d`.
These observations use the same publisher for the archive and its digest.

## Results

The [recovery suite](../../internal/machines/recovery_integration_test.go)
passed the following checks on each backend.

- A refused restore left the destination untouched.
- A fenced restore verified the database and installed keys. In the S3 run
  it revoked one node and one session, retired one certificate and expired
  one bootstrap credential.
- A post-restore mismatch fenced the installation and blocked startup.
- A restore after key compromise enforced fencing.
- A takeover preserved node identities.

The S3 run recorded 178 database rows and one referenced artifact. The
instrumented fenced restore took 1,054 ms. PostgreSQL restore accounted for
432 ms and verification and fencing for 361 ms. These timings describe
a small synthetic dataset. They cannot establish D-06 recovery objectives.

The [storage contract](../../internal/snapshotstore/contract_integration_test.go)
and [protection tests](../../internal/snapshotstore/protection_integration_test.go)
covered cross-project isolation, retaining shared chunks, owned multipart
cleanup, canceled uploads, resuming a large collection and sweep, reporting
bucket protection, and writing to a versioned bucket. The stale multipart
sweep aborted one owned upload and left three foreign uploads alone.
The storage-full drill requires a bounded dedicated filesystem and was
excluded. See the [earlier storage-full report](snp14-object-store-full-2026-12-05.md)
for its separate environment and results.

## Outage simulation

At `d239339e2` the [outage test](../../internal/machines/database_outage_integration_test.go)
failed before its first operation because the TCP proxy was given a Unix
socket directory. A separate disposable PostgreSQL instance listening
only on IPv4 loopback with SCRAM authentication passed three consecutive
race-enabled runs at that revision. The instance was stopped and removed.
No product change was required for this result.

## Tenant and artifact recheck

Revision `1ea5eadae` added tenant isolation, disk hash, backend identity
and retained publication checks to the three successful restore modes.
Fresh race-enabled runs passed on in-memory storage at `a93a4c6e9` and
SeaweedFS at `db84f9220`. All eight selected storage contracts passed again
at `a93a4c6e9`. The two-database suites took 7.77 and 7.58 seconds respectively.
The second S3 fenced restore took 962 ms including 425 ms for PostgreSQL and
313 ms for verification and fencing. Both runs stopped the temporary clusters.
The new checks still use a synthetic dataset on a single computer.

## Interrupted paired publication and restore

At `02a942fce` all nine race-enabled contracts passed on the same local
SeaweedFS setup in 18.582 seconds. The [paired restore test](../../internal/snapshotstore/contract_restore_integration_test.go)
then gained two more interruption points. The full selection at `11c0e8ca8`
passed in 22.540 seconds without skips. Both v1 and v2 exercised cancellation
after the first chunk, second chunk and manifest acknowledgment. The retry
recovered the existing manifest digest. With both sources removed, a fresh
client restored the pair into prefilled destinations. Same-size corruption
and missing object checks refused restore. The fixture exited after each run.

L09 still needs independent machines, the selected deployed provider and a
working restored guest. Client cancellation cannot simulate physical loss
of a storage host.

## CLI recovery after losing the source

At `f6a9d1db8` the first local CLI backup refused an unsupported port query
on a Unix socket URL. Using the default port inside the private directory
fixed the runner. The [seed](../../internal/machines/recovery_integration_test.go)
then passed with a test-only path substitution. The
[restore script](../../scripts/lab/control_plane_dr_drill_inner.sh) reached
serving in 1.403 seconds. This was the first dedicated pass for the seed
excluded from the wider machine suite.

At `1ccc5f096` both halves used the same absolute `SHAPEBOX_DR_BIN` path.
A clean Git archive with no test substitution produced the
[second result](evidence/local-cli-dr-2026-12-13.json). The temporary source
cluster used a private Unix socket. The target used loopback SCRAM and a
non-superuser role with permission to create databases. SeaweedFS used
the private fixture described above. The drill exported wrapped keys,
backed up and verified 176 rows across 124 tables, wrote a marker, then
stopped and removed the source cluster before creating the destination.

The snapshot was 2.635 seconds old at disaster declaration. Database
creation took 0.124 seconds, the restore CLI 0.746 seconds and startup
0.312 seconds. Recovery reached serving in 1.182 seconds. Fencing
revoked one node and session, retired one certificate and expired one
bootstrap token. The marker was absent and one publication was restorable.
The restored process refused source keys, the wrong execution key, an
impersonating origin and missing or tampered receipts. The temporary
clusters and store were removed. The drill used an on-demand backup.
Installed recovery from scheduled backups and agreed D-06 targets remain open.

## Managed roles and migrations

The first recovery package run at `f6a9d1db8` passed 90 tests and failed
one fixture. The runner's private umask changed the intended world-readable
attestation to owner-only. At `0e3ef3e1a` the fixture sets the exact mode.
It passed three times each under umasks 077 and 022. All 91 race-enabled
tests passed in 147.020 seconds without skips, including role separation,
managed restore, scheduled backup and refusal before writing.

At `7ef4b789f` all 96 migration tests passed with race detection in
65.369 seconds. In a separate fresh PostgreSQL 16.16 cluster the real
`control-plane-recovery upgrade-check` reported 0 of 98 applied and only
migration 80 in the slow list. Both tables had zero estimated rows and
all three indexes were absent. Invoking `migrations.Apply` directly and
checking again produced 98 of 98 applied, no pending or slow migrations
and no prebuild recommendation. The [list verifier](../../scripts/lab/release_n_migrations.py)
and independent SQL ledger read agreed on SHA-256
`bc0f6d5f423a50d388f6fff3703c344ec098ad22a497320ab1c1a3badf89df60`.
This local rehearsal does not satisfy the installed LW1 start sequence.

## Checked database role and repeated measurements

At `1cf24704b` the [managed drill](../runbooks/disaster-recovery.md#measuring-rpo-and-rto)
checked the target login before creating the database and verified ownership.
Each [local run](evidence/local-managed-dr-2026-12-13.json) used fresh PostgreSQL
16.16 clusters, a new loopback SeaweedFS 4.53 instance and the same binaries.
The first two controls reached serving in 0.989 and 0.983 seconds. A third
fixture refused to start because a local port was still busy. It produced
no backup or recovery measurement. The next three runs allowed time between
fixtures and retained the individual stage durations. Times below are seconds.

| Run | Dump bytes | Snapshot age | Create database | Restore CLI | Startup | Declaration to serving |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 882,094 | 2.556 | 0.094 | 0.527 | 0.069 | 0.690 |
| 2 | 882,098 | 2.897 | 0.121 | 0.707 | 0.079 | 0.907 |
| 3 | 882,115 | 2.780 | 0.136 | 0.768 | 0.070 | 0.974 |

All five completed runs retained the original project and one restorable
publication, excluded the later marker, passed all five startup refusals
and left no active node identity or unrevoked session. Each measured run
verified one 256 MiB logical artifact pair, 176 rows and 124 tables. The
database role could create a database but had no superuser privilege.
These runs used the checked-in seed and inner script, with a native
runner replacing the outer Docker orchestration. The source server was
removed before recovery. Detection, human decisions, provisioning another
host, re-enrollment and starting a recovered guest are outside these times.
The short interval between backup and loss was deliberate. D-06 still
requires representative lab measurements and owner confirmation.

## MinIO and versioned rollback

The native arm64 Homebrew binary failed in CPU initialization before
serving. The [Homebrew MinIO formula](https://formulae.brew.sh/formula/minio)
provided an Intel build for the same release. The Sonoma bottle matched
SHA-256 `4fee9c7ff052812ef350126d9c1d7861072119ac4f3443025260c42ef53234fc`.
The extracted executable reported `RELEASE.2025-10-15T17-29-55Z` at
`9e49d5e7a648f00e26f2246f4dc28e6b07f8c84a` under translation. The
control plane and tests were native macOS arm64. Each run used a fresh
private store, disposable credentials and HTTP over loopback. Three
listeners were observed, all loopback. Anonymous requests returned 403.
Preflight stopped on an occupied local port and a mismatched fixture
address in separate setup attempts. Neither reached the contract suite.

At `683785a6f` nine tests passed on MinIO. The tenth
[compressed rollback contract](../../internal/snapshotstore/compressed_rollback_integration_test.go)
at `19f0aeb30` passed on both providers. At `66b4d7943` it also checked
the original version, corrupt replacement, delete marker and recovery of
the original version with the manifest still pinned. All ten race-enabled
contracts passed without skips on each fresh store.

| Provider | Shared retention bucket | Suite seconds |
| --- | --- | ---: |
| MinIO | New unversioned bucket | 29.725 |
| MinIO | Versioning enabled and read back before testing | 30.697 |
| SeaweedFS 4.53 | New default bucket | 20.075 |

The rollback case used a separate versioned bucket every time.
The tests removed the temporary stores, including noncurrent versions.
The storage-full drill was excluded. Neither a deployed MinIO VM nor
Hetzner Object Storage was tested here.

### Local verification cost

The [sanitized measurements](evidence/local-minio-2026-12-13.json) at
`66b4d7943` cover five synthetic workloads totaling 896 logical MiB on
a separate temporary MinIO store. Each passed both in process and through
a fresh recovery CLI. Go 1.27.3 ran with two logical processors. No
artificial network delay was added.

| Content | Version | Logical MiB | Workers | In-process GETs | In-process seconds | CLI seconds |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Random | 1 | 96 | 1 | 13 | 0.121 | 0.400 |
| Random | 2 | 96 | 1 | 13 | 0.121 | 0.143 |
| Mixed, 50% shared | 2 | 320 | 1 | 30 | 0.664 | 0.657 |
| Mixed, 50% shared | 2 | 320 | 2 | 20 | 0.273 | 0.283 |
| Zero | 2 | 64 | 1 | 1 | 0.035 | 0.048 |

Each row is a single warm-cache measurement. Object sharing, compression,
concurrency and local caches affect the result. These samples do not set a
worker default or bound installed verification time.

## Managed restore from versioned MinIO

At `e88461476` three more [native drills](evidence/local-minio-dr-2026-12-13.json)
used the same private cluster arrangement with a fresh MinIO instance per
run. The runner created the bucket and read back its enabled versioning
before the seed. Each source was removed before starting recovery. The
updated inner script checked the target URL, login, owner and restored
state before publishing results. The outer Docker runner was excluded.

| Run | Dump bytes | Snapshot age, s | Database, s | CLI, s | Startup, s | Declaration to serving, s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 882,119 | 2.706 | 0.103 | 0.556 | 0.846 | 1.504 |
| 2 | 882,114 | 2.524 | 0.100 | 0.549 | 0.075 | 0.724 |
| 3 | 882,117 | 2.571 | 0.138 | 0.571 | 0.071 | 0.780 |

Each run verified 256 logical MiB, recovered the original project and one
publication, excluded the marker and passed the five startup refusals.
Durations are independently rounded. Each target used PostgreSQL 16.16
and a non-superuser database owner. The single-computer and on-demand
backup limitations still apply.

## Paired disks after process death on 14 December

The [process loss contract](../../internal/snapshotstore/paired_process_integration_test.go)
at `7fc89536d` ran three times each on macOS ARM64 MinIO with the Go race
detector and on Linux ARM64 SeaweedFS 4.53 in an isolated container. Each
run exercised v1 and v2. All 12 format cases passed, including 36 expected
abrupt exits. Both providers used disposable loopback storage on one
computer. The Linux container reported no OOM events.

For each format, the parent made a synthetic sparse-content root and a
compressible data file. Three successive children exited with code 73 after
the provider accepted an object and before the engine received the reply.
Listing found one, two and three objects respectively. After each of the
first two exits, manifest lookup returned absence. After the third, the
parent verified both disks and retained the manifest digest. A fourth
process retried the same publication, matched that digest and left three
objects. The parent then closed the client and removed the source directory.
A fifth process in a fresh directory reconstructed both files from the
pinned metadata and provider into prefilled destinations and checked
lengths and hashes. Contract cleanup checked the run prefix.

With the [disposable loopback contract](../testing/s3-contract-suite.md)
configured, run

```sh
go test -tags integration -race -v -count=3 \
  -run '^TestContractPairedProcessLoss$' ./internal/snapshotstore
```

The test skips when the endpoint is unset or configured for remote TLS.
These are client exits. Provider power loss, second-host restore and guest
boot remain outside this result. The [earlier fault checks](#interrupted-paired-publication-and-restore)
cover corruption and missing objects separately.

## Collection during restore completion

At `da3581246` and `f9896c734` the [PostgreSQL test](../../internal/machines/publication_retention_integration_test.go)
admitted two restores on simulated nodes. One reached running and one
completed a drained abort. Both orderings held the final reference
under a row lock and used PostgreSQL to confirm the receipt was
blocked. Collection had to record a fresh deferral with that receipt
outstanding. After release it could claim the publication, complete
once and replay completion without disturbing the live machine's charges.
The aborted reservation released both compute and storage.

The two collection tests passed three race-enabled repetitions on
PostgreSQL 16.16 and both vet modes. Temporary changes allowing premature
collection failed the checks. No test schemas remained. The completion
report was simulated. Installed quotas, actual object deletion during
restore and the independent storage campaign remain separate.

At `45e9b0142` the [quota test](../../internal/machines/snapshot_release_commit_integration_test.go)
limited remote space to one publication. Rollback kept the original
charge. After committed collection with a lost acknowledgement,
one replacement could be admitted and replayed without duplication.
Four targeted tests passed three times under the race detector. Both
vet modes passed and the database retained zero test schemas.

## Multipart cleanup after an ambiguous abort on 14 December

For [M4-04](../implementation-tracker.md), the
[offline SDK test](../../internal/snapshotstore/multipart_retry_test.go)
used one completed chunk and four multipart upload IDs sharing its key.
Two uploads were stale, one was exactly an hour old and one was a second
younger. The clock stayed fixed across all three sweeps.

The loopback fixture returned HTTP 503 on the first abort. In both cases
the client reported storage unavailable and counted zero confirmed aborts.
A new client listed the uploads again on each subsequent sweep.

| Provider state at the first 503 | Aborts on retry | Aborts on third sweep |
| --- | ---: | ---: |
| First abort had no effect | 2 | 0 |
| First abort had already removed its upload | 1 | 0 |

Both the normal prefix listing and the simulated MinIO fallback preserved
the two uploads at or inside the age boundary. No completed object was
deleted. The original chunk bytes remained intact.

All four cases passed 20 times under the race detector on macOS ARM64
with Go 1.27.3. The full snapshotstore package also passed.

```sh
go test -count=20 -race -run '^TestAbortStaleMultipartRetryAfterAmbiguousResponse$' ./internal/snapshotstore
go test -count=1 -race ./internal/snapshotstore
```

This fixture simulates the provider responses. The installed collection,
quota and concurrent restore checks in L09 remain open.
