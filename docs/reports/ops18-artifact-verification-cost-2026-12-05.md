# OPS-18: artifact verification cost at scale (2026-12-05)

Register row: [OPS-18](../security/findings-register.md#ops-18). The non-superuser
half was fixed by [#726](https://github.com/ccycv/agents-cloud/pull/726). This report
measures the other half, that "artifact verification still re-reads every referenced
logical byte; its cost at scale is unmeasured".

**Result.** Verification time is linear in the *logical* bytes the backup references.
That includes chunks shared between publications, which are re-read once per
publication, and all-zero extents, which are hashed but not fetched. Memory does not
grow with the data: peak RSS stayed between 47 and 81 MiB from 256 MiB to 8 GiB. On
the lab host the limit is **one CPU core** in the verifier, at about 360 MiB/s logical
for the mixed profile. The store is not the limit: MinIO used 0.12–0.32 cores. On a
remote store, each object GET adds its full latency on top, because nothing overlaps.

The measurement also found a **defect at the reference bound**. Backup collects up to
100,000 artifact references, but `artifacts.json` takes about 1,038 bytes per
reference, and `VerifyBackup` reads at most 64 MiB of it. Above about 64,700
restorable publications, every `verify-backup`, every scheduled run (stage
`verify_files`) and every `restore` refuses the backup with "artifacts.json is
malformed". That includes its PostgreSQL metadata. Depending on identifier length the
crossing lies between about 47,500 and 68,100 references, never at 100,000. See
[the bound](#the-reference-bound-defect). It has its own register row,
[OPS-40](../security/findings-register.md#ops-40).

The OPS-18 row stays `open`. The cost is now measured, but closing it needs owner
decisions (below). Its proposed severity rises from low to medium: on a remote store
the restore's artifacts stage fills the 2 h default deadline at about 0.6 TiB of
referenced data (model), and no scheduled check covers artifacts.

## What verification reads

Code at `origin/codex/network-retention-integration` `d5f993d2`.

| Question | Answer |
| --- | --- |
| Entry points | `control-plane-recovery verify-backup --publication-backend FILE` (`cmd/control-plane-recovery/main.go:153-169`), and the `artifacts` stage of `restore` (`internal/cprecovery/restore.go:414-422`). Both call `VerifyArtifacts` (`internal/cprecovery/artifacts.go:178`) |
| Scheduled restore check | **Does not verify artifacts.** `scheduled-backup` runs `VerifyBackup` (file digests) and `VerifyRestore`, which "checks the metadata dump only" (`internal/cprecovery/restorecheck.go:48`, `internal/cprecovery/schedule.go:431`). Remote publications are verified only when an operator runs `verify-backup` with a backend, or by `restore` |
| Deadlines | `restore`: one overall deadline, 2 h by default (`internal/cprecovery/restore.go:350`), shared with `pg_restore`; `--timeout` has no upper bound. `verify-backup`: no deadline (only SIGINT/SIGTERM). The scheduled run's 1 h default (bounded 1 min–24 h, `internal/cprecovery/schedule.go:179`) does not cover artifacts. Each object GET has a 30 s whole-request timeout (`internal/publicationconfig/config.go:80`), so one 8 MiB chunk needs at least about 280 KiB/s or verification fails |
| Database rows | **None.** The reference list comes from `artifacts.json` in the backup directory (`internal/cprecovery/restore.go:107-114`). Backup wrote it from `CollectArtifacts` in its repeatable-read snapshot (`internal/cprecovery/artifacts.go:62-117`) |
| Objects | Per reference: one manifest GET, then one GET for each non-zero extent (`internal/snapshotpublication/versioned.go:195`, `internal/snapshotexport/stream.go:148`). Zero extents are not fetched (`internal/snapshotexport/stream.go:169`). Content-addressed chunks shared by several publications are fetched once per publication |
| Hashing | v1: SHA-256 of each chunk, plus the full-disk SHA-256 (`stream.go:191`, `:205`), so 2 passes per logical byte. v2 adds the stored-object digest and the decoded digest (`internal/snapshotexport/compressed.go:250`, `:271`). For a `raw` v2 extent the same bytes are hashed 4 times, and a `gzip` extent is also decompressed. Zero extents are still hashed twice |
| Concurrency | None. References are verified one after another (`artifacts.go:192`), and chunks one after another, with no overlap between the fetch and the hashing. The S3 client allows 2 connections (`internal/snapshotstore/s3.go:128`) but uses one |
| Memory | One 8 MiB reconstruction buffer (`stream.go:158`). Each v2 chunk allocates its encoded and decoded copies (`compressed.go:246`, `:261`), so allocation is about the logical size (GC churn, not retained). One manifest at a time, up to 32 MiB of JSON. The whole reference list (`artifacts.json`, up to 64 MiB) is held throughout |

## Method

The harness is `internal/cprecovery/artifact_scale_test.go`. It needs the build tag
`artifactscale` and `AGENTS_CLOUD_ARTIFACT_SCALE_PLAN`, so it never runs in normal
suites.

- **Store.** MinIO (`quay.io/minio/minio:latest`, single drive on the lab host's
  disk) as a sidecar in the test container's network namespace. The address is
  `http://127.0.0.1:9000`, the loopback contract mode of
  [the S3 contract suite](../testing/s3-contract-suite.md). Disposable credentials;
  the data directory was deleted after the run.
- **Fixture.** For each tier, the harness builds N publications from deterministic
  synthetic disks and publishes them with the production engine (`PublishV2`, or
  `Publish` for v1) through `publicationconfig.Load`, the loader the CLI uses.
  Content profiles: `random` (incompressible), `text` (log-like, about 3.3× smaller
  under gzip), `zero`, and `mixed`, which in every 10 chunks has 4 random, 3 text and
  3 zero chunks. `shared_pct` makes the leading chunks identical across a tier's
  publications.
- **In-process measurement.** `VerifyArtifacts` through a counting backend: GETs,
  payload bytes, and time spent inside the store's Open/Read ("store wait"). Also
  `getrusage` CPU, peak RSS (`VmHWM`, reset before the run), the peak live heap,
  bytes allocated and GC cycles.
- **Fresh-process measurement.** The real binary (`go build ./cmd/control-plane-recovery`)
  runs `verify-backup --backup DIR --publication-backend FILE` on a backup directory
  that references the tier. Peak RSS and CPU come from the child's rusage, and bytes
  from the loopback receive counter.
- **Store CPU.** The host sampled the MinIO and test containers' cgroup `cpu.stat`
  every 2 s.
- **Reference bound.** `TestArtifactManifestBound` (PostgreSQL 16.16, `LABCI_PG=1`)
  seeds N restorable publication rows with `session_replication_role=replica`, so
  foreign keys and fence triggers are skipped but CHECKs still apply. It runs
  `CollectArtifacts` as backup does, writes the backup files with the same
  `createPrivateJSON`, and calls `VerifyBackup`.
- **Largest manifest.** `TestArtifactLargestManifest` builds a v2 manifest at the
  format bound (131,072 gzip extents, 1 TiB logical) and measures the lookup and
  validation that come before the first chunk fetch.

Lab host: AMD Ryzen 9 7950X with SHA extensions, go1.27.3. The container was limited
to 4 CPUs (`GOMAXPROCS=4`) and 4 GiB. Runs: `ops18-scale` (exit 0, `GO-TEST-RC=0`,
263 s) and `ops18-bound` (exit 0, `GO-TEST-RC=0`), on WIP commits whose test file
matches this PR. Peak store data was 13.3 GiB, because MinIO reclaims deleted objects
lazily. Host free space stayed at 223 GiB or more. All containers, the network and
the data were removed afterwards.

**Caveats.** The store was on the same host, and its reads were largely served from
page cache. These numbers are therefore the verifier's own ceiling: CPU-bound,
latency close to zero. A real remote store adds per-GET latency and bandwidth limits;
see [extrapolation](#extrapolation). The synthetic profiles are not a measured tenant
workload.

## Results

Every tier verified completely, with no failures. The GETs and bytes read matched
exactly what the manifests imply. The fresh process agreed with the in-process run to
within 4 %.

| Tier | Logical | Stored | GETs | Bytes read | Wall (in / CLI) | Logical rate | CPU (CLI) | Store wait | Peak RSS (in / CLI) | Allocated |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| L0 mixed, 1 pub | 256 MiB | 152 MiB | 27 | 152 MiB | 0.79 / 0.80 s | 324 MiB/s | 0.79 s | 0.10 s | 72 / 72 MiB | 242 MiB |
| L1 mixed, 4 pubs | 2 GiB | 1,069 MiB | 188 | 1,069 MiB | 5.57 / 5.62 s | 368 MiB/s | 5.67 s | 0.53 s | 79 / 79 MiB | 1.7 GiB |
| L2 mixed, 16 pubs | 8 GiB | 4,276 MiB | 752 | 4,276 MiB | 22.65 / 21.76 s | 362 MiB/s | 21.85 s | 2.38 s | 70 / 70 MiB | 6.6 GiB |
| random v2 | 2 GiB | 2,048 MiB | 260 | 2,048 MiB | 4.56 / 4.57 s | 449 MiB/s | 4.43 s | 0.79 s | 65 / 64 MiB | 2.0 GiB |
| random **v1** | 2 GiB | 2,048 MiB | 260 | 2,048 MiB | 2.57 / 2.56 s | 797 MiB/s | 2.20 s | 0.84 s | 47 / 47 MiB | 42 MiB |
| text v2 (gzip) | 2 GiB | 615 MiB | 260 | 615 MiB | 10.49 / 10.64 s | 195 MiB/s | 10.65 s | 0.50 s | 67 / 65 MiB | 2.7 GiB |
| zero v2 | 2 GiB | 0 | 4 | 0 | 1.79 / 1.81 s | 1,146 MiB/s | 1.82 s | 0 | 52 / 49 MiB | 33 MiB |
| mixed, 90 % shared | 2 GiB | **363 MiB** | 188 | **1,069 MiB** | 5.52 / 5.55 s | 371 MiB/s | 5.56 s | 0.53 s | 75 / 75 MiB | 1.7 GiB |
| one 4 GiB publication | 4 GiB | 2,032 MiB | 362 | 2,032 MiB | 10.66 / 10.66 s | 384 MiB/s | 10.67 s | 0.83 s | 81 / 80 MiB | 3.2 GiB |
| random, +50 ms per GET | 1 GiB | 1,024 MiB | 130 | 1,024 MiB | 8.85 s (in only) | 116 MiB/s | 2.30 s (in) | 6.90 s | 74 MiB | 1.0 GiB |

Readings:

- **Linear in logical size, flat memory.** Going from 256 MiB to 8 GiB (32×) multiplied
  wall time by 28 at a steady ~360 MiB/s, while peak RSS stayed between 70 and 79 MiB.
  Neither the number of publications (1 to 16) nor the size of one publication (up
  to 4 GiB) changed the memory.
- **Limiting resource: one core.** CPU time equals wall time in every unthrottled
  tier. Only 10 % of the wall time was spent waiting for the store. Host cgroup
  samples: the verifier used 0.98–1.06 cores, MinIO 0.12–0.32 cores (L2: 0.15
  in-process, 0.12 CLI).
- **Cost depends on content.** gzip decoding makes text the slowest profile
  (195 MiB/s). Zero extents still cost about 1.8 s per 2 GiB for hashing. For the
  same incompressible bytes, v2 is 1.8× slower than v1 (449 against 797 MiB/s) and
  allocates 50× more. That comes from the redundant digests and per-chunk buffers
  [described above](#what-verification-reads), not from I/O. The node publishes v2.
- **Shared chunks are re-read.** At 90 % sharing the tier stores 363 MiB but
  verification reads 1,069 MiB, the same as the unshared mixed tier.
- **Latency adds up serially.** Adding 50 ms to every GET added 130 × 50 ms = 6.5 s,
  and the measured store wait was 6.90 s. Wall time ≈ CPU + GETs × latency + stored
  bytes ÷ bandwidth, with no overlap between the terms.

### Largest manifest (format bound)

| Extents | Logical | Manifest JSON | Lookup + canonical check | Re-validation | Allocated | Heap retained |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 131,072 | 1 TiB | 33.4 MB (cap 33.6 MB) | 0.68 s | 0.14 s | 731 MiB | 172 MiB |

The memory per publication is bounded by the format, not by the data: at most about
172 MiB retained while one maximum-size publication is verified. Verifying such a
publication would also take about 48 min of CPU at the mixed rate, before any network
time.

### The reference-bound defect

| References | Collect (PG) | `artifacts.json` | Bytes/ref | `VerifyBackup` | VerifyBackup allocated |
| ---: | ---: | ---: | ---: | --- | ---: |
| 1,000 | 0.02 s | 1.04 MB | 1,037.7 | ok, 0.01 s | 5.6 MiB |
| 50,000 | 1.23 s | 51.9 MB | 1,037.6 | ok, 0.45 s | 328 MiB |
| 100,000 | 2.45 s | **103.8 MB** | 1,037.6 | **refused**: "verify_backup: artifacts.json is malformed" | — |

`CollectArtifacts` accepts up to `maxArtifactReferences = 100000`
(`internal/cprecovery/artifacts.go:54`), and backup writes the set with
`json.MarshalIndent` (`internal/cprecovery/protect.go:118`). `VerifyBackup` reads it
with a 64 MiB cap (`internal/cprecovery/protect.go:31`,
`internal/cprecovery/restore.go:108`), and opening a sealed entry applies the same cap
(`internal/cprecovery/seal.go:305`). With these short identifiers (`project-N`, an
11-character backend ID) the crossing point is about 64,700 references. Identifier
length moves it: 1-character IDs take 985 bytes per reference (about 68,100), and
128-character project and backend IDs take 1,411 bytes (about 47,500). Even the
shortest identifiers make 100,000 references 98.5 MB.
`TestArtifactManifestBoundIdentifierLength` reproduces both ends without a database
or store (see [reproduce](#reproduce)). Above the crossing,
`backup` still succeeds, but nothing can verify or restore that backup, PostgreSQL
metadata included. A scheduled run reports a failure at `verify_files`. A manual
`backup` gives no sign of the problem until someone runs `verify-backup` or `restore`.
Memory also grows with the reference count rather than the data: decoding 50,000
references allocates 328 MiB.

## Extrapolation

`docs/operator/supported-capacity.md` is still a skeleton: "No value on this page has
been measured or confirmed" (LW7/D-06 pending). It states no storage or publication
capacity to extrapolate to. The comparison below therefore uses the product's own
bounds and the restore deadline.

Per TiB of logical data, the mixed profile is 52 % stored and needs about 96,000 GETs
(752 per 8 GiB). Time per TiB ≈ 2,900 s CPU + 96,000 × latency + 0.52 TiB ÷
bandwidth:

| Store path | Per GET | Bandwidth | Time per TiB logical | Logical verified in the 2 h restore default |
| --- | ---: | ---: | ---: | ---: |
| Local, page cache (measured) | ~0 | — | 0.8 h | ~2.5 TiB |
| LAN / same-region store, 10 Gbit/s | 20 ms | ~1.1 GiB/s | 1.5 h | ~1.4 TiB |
| Remote S3, 1 Gbit/s | 50 ms | ~115 MiB/s | 3.4 h | ~0.6 TiB |
| Remote S3, 200 Mbit/s | 80 ms | ~23 MiB/s | 9.5 h | ~0.2 TiB |

The remote rows are a model built on the measured CPU term and the measured latency
check; no WAN provider was measured.

- **Restore window: does not fit at moderate scale.** The `artifacts` stage runs
  before `pg_restore`, under the same 2 h default deadline. With a remote store, about
  0.6 TiB of referenced logical data (for example 60 machines with 10 GiB disks, each
  with one retained publication) uses the whole default deadline. A restore that runs
  past it is refused at `artifacts`. The operator can raise `--timeout` (there is no
  upper bound), but the recovery time grows linearly with retained data, and nothing
  documents that today.
- **Scheduled restore-check window: not applicable.** Artifact verification is not in
  the scheduled run (above). The DR runbook's "verify integrity and full artifact
  readability at any time" (`docs/runbooks/disaster-recovery.md:90-92`) is manual and
  has no deadline. The time a full verification takes is the same as in the table.
- **Limiting resource:** one verifier core on fast stores, and serial per-GET latency
  on remote ones. It is never memory. Memory is bounded by about 80 MiB, plus at most
  about 172 MiB for one maximum-size manifest, plus the reference list, which is the
  only part that grows (328 MiB allocated at 50,000 references).

## Options (proposed, not implemented)

*Follow-up 2026-12-06:* options 2, 3 and 7, and the part of option 4 that keeps
the full-disk check, are implemented and measured in
[ops18-artifact-verification-speedup-2026-12-06.md](ops18-artifact-verification-speedup-2026-12-06.md).

Verification is an integrity control: it is the only check that a backup's remote
artifacts are still present and byte-exact before a restore depends on them. Every
option below states what it gives up.

1. **Fix the reference bound (recommended first).** Either let backup refuse, at
   `seal`, a set whose `artifacts.json` exceeds the read cap, so failure shows at
   backup time rather than at restore time; or raise the `artifacts.json` cap to fit
   `maxArtifactReferences` at maximum identifier length (about 140 MiB) and measure
   decoding memory there (likely about 1 GiB allocated); or switch to compact JSON
   (`Marshal` instead of `MarshalIndent`), which shrinks the file but does not by
   itself fit 100,000 references. No integrity trade-off. Owner choice: refuse earlier, or raise the
   bound and accept the memory.
2. **Bounded parallelism (no integrity trade-off).** Verify K publications at once,
   each with its own engine, and overlap the next GET with hashing. The work is
   CPU-bound and serial per GET, so wall time should drop about K× on multi-core hosts
   and remote stores. Peak memory becomes about K × (80 MiB + manifest). Needs a
   bounded worker count and the same fail-closed accounting.
3. **Remove redundant hashing (no integrity trade-off).** In v2 a `raw` extent's bytes
   are hashed 4 times, and every zero extent is hashed twice even though its digest
   is fixed by the format. Hashing each byte once per required digest should close
   most of the measured v2/v1 gap (449 against 797 MiB/s). It needs care: this is
   integrity code, and each removed check must be shown to be implied by another.
4. **Verify each distinct object once per run (small trade-off).** Inside one run,
   verify each content-addressed object once and reuse the result for every
   publication that references it. Shared chunks then cost once: 363 MiB instead of
   1,069 MiB at 90 % sharing. The full-disk SHA-256 still has to stream every logical
   byte, unless that check, which publication already proved, is dropped: then
   verification trusts publish-time disk hashing plus immutable, digest-checked
   chunks.
5. **Incremental verification (trade-off: detection delay).** Record each publication
   (by manifest digest) as verified, and re-read only new publications plus a rolling
   slice of old ones, for example all of them every N days. This could then run in
   the scheduled job. Corruption or loss of an old object is found up to N days late.
   `restore` would still verify fully.
6. **Sampled verification (trade-off: probabilistic).** Each scheduled run checks the
   manifests of all publications plus a random k % of objects. That cheaply catches
   wholesale loss (a deleted bucket or prefix) but finds a single corrupted object
   only with probability about k % per run. It suits only an early warning in the
   scheduled job, never `restore`.
7. **Document the sizing (no code).** Add the rate table above to the DR runbook and
   the backup-schedule runbook: restore `--timeout` sizing per TiB of referenced data,
   and the fact that the scheduled check does not cover artifacts.

**Owner decisions** (D-05/D-06): whether remote artifact integrity must be checked on
a schedule, and at what detection delay (options 5/6); the restore time budget per TiB
for recovery objectives; and how to fix the reference bound (option 1).
Options 2, 3 and 7 need no policy decision and could proceed as ordinary fixes.

## Reproduce

```sh
# inside the golang:1.27.3 lab container, with an S3 server on 127.0.0.1:9000
go build -o /root/cpr ./cmd/control-plane-recovery
export AGENTS_CLOUD_TEST_S3_ENDPOINT=http://127.0.0.1:9000 AGENTS_CLOUD_TEST_S3_BUCKET=<bucket> \
  AGENTS_CLOUD_TEST_S3_ACCESS_KEY_ID=<id> AGENTS_CLOUD_TEST_S3_SECRET_ACCESS_KEY=<secret> \
  AGENTS_CLOUD_ARTIFACT_SCALE_CLI=/root/cpr \
  AGENTS_CLOUD_ARTIFACT_SCALE_PLAN='[{"name":"L2-8G","profile":"mixed","pubs":16,"root_mib":256,"data_mib":256}]'
go test -tags artifactscale -run 'TestArtifactVerificationScale|TestArtifactLargestManifest' -count=1 -v -timeout 100m ./internal/cprecovery/
# reference bound (PostgreSQL only):
AGENTS_CLOUD_TEST_DATABASE_URL=... go test -tags artifactscale -run 'TestArtifactManifestBound$' -count=1 -v ./internal/cprecovery/
# reference bound by identifier length (no database or store):
go test -tags artifactscale -run TestArtifactManifestBoundIdentifierLength -count=1 -v ./internal/cprecovery/
```

The full tier plan used here:

```json
[
 {"name":"L0-256M","profile":"mixed","pubs":1,"root_mib":128,"data_mib":128},
 {"name":"L1-2G","profile":"mixed","pubs":4,"root_mib":256,"data_mib":256},
 {"name":"L2-8G","profile":"mixed","pubs":16,"root_mib":256,"data_mib":256},
 {"name":"C-random-2G","profile":"random","pubs":4,"root_mib":256,"data_mib":256},
 {"name":"C-text-2G","profile":"text","pubs":4,"root_mib":256,"data_mib":256},
 {"name":"C-zero-2G","profile":"zero","pubs":4,"root_mib":256,"data_mib":256},
 {"name":"C-dedup90-2G","profile":"mixed","pubs":4,"root_mib":256,"data_mib":256,"shared_pct":90},
 {"name":"C-v1random-2G","profile":"random","pubs":4,"root_mib":256,"data_mib":256,"version":1},
 {"name":"C-delay50-1G","profile":"random","pubs":2,"root_mib":256,"data_mib":256,"get_delay_ms":50,"skip_cli":true},
 {"name":"S-one-4G","profile":"mixed","pubs":1,"root_mib":1024,"data_mib":3072}
]
```

Each tier writes one `ARTIFACT-SCALE {json}` line, with all the fields summarized
above. Keep the store's free space at least 2.5× the largest tier's stored bytes,
because the provider frees deleted objects lazily.
