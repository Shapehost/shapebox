# SNP-14: object store full — 5 December 2026

Status: **container-lab evidence on two disposable S3-compatible servers.** It is
not qualified-provider evidence (decision D-05). It does not cover TLS, a
provider's quota or retention semantics, or a real node, helper or control
plane. Register row: [SNP-14](../security/findings-register.md#snp-14). Triage
item: `docs/reports/register-triage-2026-12-04.md` #5.

## Result

The publication, restore and collection paths **fail closed** when the object
store is full, on both servers:

- A publication that cannot be stored returns an error. It writes no manifest,
  and it leaves no partial object: every refused write left its key absent.
- Earlier publications (v1 and v2) still restore byte-exact while the store is
  full.
- Retrying the same publication identity while the store is full is refused
  again and writes no manifest.
- On the node, the publication worker keeps the journaled intent without a
  result. The helper export stays `prepared` (its hold is not released), and the
  control plane is never told the publication completed, so its remote and
  staging reservations stay charged.
- After space is freed, the same identity completes exactly once (helper
  begin 1, complete 1, release 1) and restores byte-exact.

No inconsistent or unrecoverable state was found, so no fail-closed defect is
filed. The row stays **open**. Four defects were found, listed below: none of
them weakens fail-closed behaviour, but each one hurts an operator facing a
full store. One (2, the retry traffic) is now fixed in source
([SNP-57](../security/findings-register.md#snp-57)). The qualified provider is
also still untested.

## Setup

- Lab host `root@192.168.50.141`, through the guarded `labci-run.sh` runner
  (`golang:1.27.3`, 4 CPU, 4 GiB). Each run had a sidecar S3 server in the test
  container's network namespace, so the endpoint was loopback as the `Store` and
  the contract require. The server's data directory was
  `--tmpfs /data:size=128m`.
- Providers:
  - SeaweedFS 4.53 (`chrislusf/seaweedfs@sha256:ccad23e1…`, the server the
    repository's contract tests and DR drill use), `weed server -s3
    -master.volumeSizeLimitMB=16 -volume.max=0 -volume.minFreeSpace=16MiB`.
  - MinIO `RELEASE.2025-09-07T16-13-09Z` (`quay.io/minio/minio@sha256:14cea493…`),
    single drive.
- Tests (new, `integration` tag, opt-in with `AGENTS_CLOUD_TEST_S3_STORAGE_FULL=1`;
  see `docs/testing/s3-contract-suite.md`):
  - `TestContractStorageFullFailsClosedAndRecoversOnRealS3`
    (`internal/snapshotstore/storage_full_integration_test.go`): the
    `snapshotpublication` engine on the production `snapshotstore.Store`.
  - `TestPublicationWorkerStorageFullOnRealS3`
    (`internal/nodeclient/publication_storage_full_integration_test.go`): the
    node publication worker (`ReconcilePublications`) with the production
    `Store` as its backend, a fake control plane and a fake helper runtime, as in
    the existing outage drill `publication_outage_test.go`.
- Store test sequence:
  1. Publish A (v1: two random 8 MiB chunks plus 64 KiB) and B (v2, gzip
     profile).
  2. Fill the store with filler objects in 4 MiB, 256 KiB, 16 KiB and 1 KiB
     tiers, each until its first refusal.
  3. Publish C (new random content). Publish D (identical bytes to A, so only
     its manifest is new).
  4. Restore A and B. Retry C.
  5. Collect A (protected by B, and by D if it exists). Retry C.
  6. Delete the filler, then retry C and D until they succeed (bounded at
     10 minutes).
- Runs:
  - Final, on head `ddb224e8`: `snp14-sw4` (SeaweedFS) and `snp14-minio3`
    (MinIO).
  - Diagnostic runs whose findings are used below: `snp14-minio2` (MinIO, head
    `8001d3d9`), and `snp14-sw2` and `snp14-sw3` (SeaweedFS, heads `8001d3d9`
    and `7df0636e`). The test changes between those heads only touch the
    recovery wait and the vacuum hook.
  - A host-side `statfs` sampler recorded tmpfs use every 5 s.
- Exit codes were captured per `go test` (`STORE_RC`, `NODE_RC`), not through a
  pipe.
- The review rerun `rv945-sw` also checked the guard in the same container:
  without `AGENTS_CLOUD_TEST_S3_STORAGE_FULL=1` both tests skip; with it and
  `AGENTS_CLOUD_TEST_S3_TLS=1` both refuse before touching a provider.
- The review added an exclusive lock object (`snp14-storage-full.lock`, created
  with `If-None-Match: *`) so the two tests cannot fill one provider at once. In
  `rv945-sw2` a single `go test -p 2` over both packages failed the second test
  at the lock (`412 PreconditionFailed`) while the node test passed alone.

| Run | Head | Store test | Node test |
|---|---|---|---|
| `snp14-sw4` (SeaweedFS) | `ddb224e8` | PASS (42 s) | PASS (1.8 s) |
| `snp14-minio3` (MinIO) | `ddb224e8` | PASS (287 s) | PASS (2.5 s) |
| `rv945-sw` (SeaweedFS, review rerun) | `2b9bc203` | PASS (47 s) | PASS (5.7 s) |
| `rv945-sw3` (SeaweedFS, review rerun with the lock) | `e1e2493a` | PASS (42 s) | PASS (5.8 s) |
| `snp14-minio2` (MinIO) | `8001d3d9` | PASS (287 s) | PASS (296 s) |
| `snp14-sw3` (SeaweedFS) | `7df0636e` | FAIL: D got one post-free attempt (fixed in `ddb224e8`) | PASS |
| `snp14-sw2` (SeaweedFS) | `8001d3d9` | FAIL: no recovery in 10 min, vacuum too early (see below) | PASS |
| `snp14-minio` (MinIO) | `4fb3392e` | FAIL: 3-minute recovery bound too short (see below) | PASS |

## What each provider returned

| | SeaweedFS 4.53 | MinIO 2025-09-07 |
|---|---|---|
| Refused at | 18 × 4 MiB filler (75.5 MB) after the baseline; tmpfs 98.6 MiB used, **32 MiB still free**. SeaweedFS stops at its own volume and min-free limits | 25 × 4 MiB, then 14 × 256 KiB (108.5 MB filler); tmpfs **100% used** |
| Error on the refused PUT | `500 InternalError` at every tier | `500 InternalError` (4 MiB), `400 IncompleteBody` (256 KiB), `507 XMinioStorageFull` (16 KiB, 1 KiB) |
| Refused key afterwards | absent (all tiers) | absent (all tiers) |
| `Store.PutIfAbsent` result | `ErrUnavailable` | `ErrUnavailable` |
| `Engine.Publish` result | `ErrUnavailable` joined with `ErrNotFound` from the readback | same |
| Chunk objects left by refused C | 0 of 3 | 0 of 3 |
| Manifest-only publication D | refused, no manifest | refused, no manifest |
| Restore A (v1) and B (v2) while full | byte-exact | byte-exact |
| Collection of A while full | succeeded: 3 chunks and the manifest deleted, absence verified | same |
| Publish C right after that collection | still refused | still refused |
| Space back after deletes | only after a volume vacuum that runs once the filer has applied the deletes | 2 s to about 4 min 40 s later, all at once, depending on where the trash cycle is |

The MinIO 400 is worth noting. A client that treats a 4xx as its own,
non-retryable fault would misread a full disk. `cleanError`
(`internal/snapshotstore/s3.go:146-165`) maps every status except 404, 409 and
412 to `ErrUnavailable`, so the product is not misled.

## Holds, reservations and retries

- **Engine.** `Publish` writes chunks first and the manifest last; each object
  is read back exactly (`internal/snapshotpublication/engine.go:86-94`,
  `:107`). A refused chunk PUT fails its readback with `ErrNotFound`, so
  scanning stops at the first unstored chunk and the manifest is never
  attempted. There are no automatic retries: the store sets
  `RetryMaxAttempts: 1`, and every PUT carries `If-None-Match: *`
  (`internal/snapshotstore/s3.go:238`).
- **Node.** Each failed pass returns `publication bytes not verified; intent
  and charges retained` (`internal/nodeclient/publication.go:296`). In 3
  passes per provider the CP `complete` endpoint was never called, the journal
  kept `Intent` with no `Result`, and the helper's export stayed `prepared`
  with no release call. When the very first chunk is refused, a pass costs
  about 25–50 ms and one source read.
- **Control plane.** Nothing to commit: the CP marks a publication verified only
  when the node reports a result. Its `snapshot_publication_reservations` row
  (`internal/machines/publication_admission.go:184`) keeps `remote_mib` and
  `staging_mib` charged against the project quota until completion or
  cancellation (`internal/machines/publication.go:124`). That quota is project
  accounting, not provider capacity: admission
  (`internal/machines/publication_admission.go:128`) cannot see that the
  provider is full.
- **Recovery.** Once space came back, the same identity completed without
  operator action on the publication:
  - SeaweedFS: worker attempt 1. Store test: C on attempt 2 (5 s after the
    deletes), D on attempt 8 (41 s).
  - MinIO: worker attempt 2, 2 s after the deletes (`snp14-minio3`), or
    attempt 147, 4 min 56 s after them (`snp14-minio2`). Store test: C
    4 min 46 s after the deletes in both runs, D right after C.

## Provider space reclaim

- **MinIO.** Deleted objects move into `.minio.sys/tmp` (trash) and are
  removed later in one batch. The sampler showed the tmpfs at 100% with 120–128
  MiB in that directory for about 4 min 40 s after the deletes had returned
  (00:15:13 → 00:19:54, then 00:20:00 → 00:24:57). For those minutes the server
  logged `Storage reached its minimum free drive threshold` and `drive path
  full`. Collecting a 16 MiB publication therefore freed nothing usable at once.
  The delay depends on where the trash cycle is: in `snp14-minio3` the node
  test's freed space came back within 2 s.
- **SeaweedFS.** The filer applies chunk deletes asynchronously, and volumes
  give back space only when vacuumed. In `snp14-sw2` the test requested a vacuum
  right after the deletes. It returned 200 but reclaimed nothing: usage stayed
  at 98.6 MiB and C stayed refused for the whole 10-minute bound (120 attempts).
  The server's automatic sweep runs every 840 s by default. Once the vacuum was
  repeated on each retry (`snp14-sw3`, `snp14-sw4`), 82 MiB came back on the
  next one.

In short, the product's own collection works on a full store but does not quickly
relieve it on either provider. Getting space back depends on the provider:
waiting out MinIO's trash cycle, or running a SeaweedFS vacuum.

## Defects found (SNP-14)

1. **Storage-full is not a typed failure.** The store maps 500, 400 and 507 to
   `ErrUnavailable`. The node collapses every publish error to one message. The
   CP gets no failure state. The only signal is the generic
   `AgentsCloudNodeWorkerErrors` alert
   (`packaging/prometheus/node-agent-alerts.yml:127`) and the stderr line at
   `cmd/node-agent/main.go:465`. An operator cannot tell a full store from an
   outage or a credential fault.
2. **Fixed in source by [#949](https://github.com/ccycv/agents-cloud/pull/949)
   ([SNP-57](../security/findings-register.md#snp-57)): no backoff, and a
   mid-upload refusal was retried in full.** The worker polled every 2 s. Each
   pass re-read the source and called `PutIfAbsent` on every chunk with its full
   body, even for chunks already stored, then read each one back in full. The
   store never waited for `100 Continue`, so the body went out before the
   provider answered. A publication refused after N stored chunks therefore
   uploaded and downloaded N × 8 MiB every 2 s until space returned. The same
   applied to any persistent failure after the first chunk. Now a chunk that
   already reads back exactly is not uploaded again; the node backs off byte
   retries per publication (15 s doubling to 10 min; cancellations are never
   deferred); and large PUTs wait for `100 Continue`. The storage-full contract
   now measures one retry pass of a publication (E) refused at its third chunk
   after two stored ones, on SeaweedFS:

   | Run | Head | Bytes written | Bytes read | Result |
   |---|---|---:|---:|---|
   | `snp57-base-sw2` (before) | `e6e65d96` (base + test) | 25,171,506 | 16,780,975 | FAIL: stored chunks sent again |
   | `snp57-fix-sw2` (after) | `73fd9d83` | 8,392,983 | 16,780,101 | PASS |
   | `snp57-minio` (after, MinIO) | `4d4a8335` | 4,375 | 16,781,692 | PASS |
   | `rv949-sw` (review, merge with base) | `72efcc83` | 8,392,983 | 16,780,101 | PASS |
   | `rv949-minio` (review, MinIO, merge with base) | `72efcc83` | 8,392,983 | 16,781,696 | PASS |

   On SeaweedFS the 8 MiB still written is the refused new chunk: SeaweedFS
   reads a body before it refuses it for space, so `100 Continue` does not save
   it. MinIO refused before the body in `snp57-minio`, so that pass sent only
   request headers. In the review re-run on the same MinIO release
   (`rv949-minio`) MinIO read the new chunk's body before refusing it. Whether
   the refused body is sent therefore depends on the provider and its state.
   The client change only makes the saving possible; it does not guarantee it.
   The stored chunks were not sent again in any run after the fix. Each
   retry still reads the stored chunks back in full, now at most once per
   backoff interval. In the node test the two passes after the first failure
   were deferred with no source read, and the publication completed 12 s after
   the filler deletes returned. Related:
   [SNP-08](../security/findings-register.md#snp-08).
3. **No operator guidance.** `docs/operator/publications.md` does not cover:
   - a full store;
   - the provider reclaim delays above;
   - what to do with a publication stuck behind a full store. The existing path
     is to cancel it (`canceled_dispatched`): its remote charge is then held as
     debt until a delete and a sweep collect it. That path is not linked to this
     case.
4. **Qualified provider untested.** These results cover the two disposable
   servers only (decision D-05).

## Cleanup

All `snp14-*` containers (`-go`, `-s3`) and `labci-snp14-*` networks were
removed from the lab host, and the temporary credential files with them. The
tmpfs mounts went away with the containers. The disposable S3 credentials were
generated per run and never printed.
