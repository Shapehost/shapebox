# OPS-18: faster artifact verification, same checks (2026-12-06)

Register row: [OPS-18](../security/findings-register.md#ops-18). PR
[#978](https://github.com/ccycv/agents-cloud/pull/978). Follows the
[cost measurement](ops18-artifact-verification-cost-2026-12-05.md) (#953), whose
options 2 (bounded parallelism), 3 (hash each byte once) and 7 (document the
`--timeout` sizing) needed no policy decision. This change implements those
three. It also implements the part of option 4 (read each shared chunk once)
that keeps the full-disk check.
The owner decisions stay open: whether remote artifacts are verified on a
schedule (options 5/6), and the restore time budget per TiB.

**Result.** On the lab host (4 CPUs per container), `verify-backup` of 8 GiB of
mixed v2 data went from 20.3 s to 4.4 s (4.6×), and 2 GiB from 5.1 s to 1.0 s.
Serial verification (`--artifact-concurrency 1`) is 1.25× faster than before
from single-pass hashing alone. A backup whose publications share 90 % of their
chunks now reads 363 MiB instead of 1,069 MiB. With 50 ms per GET, 1 GiB took
1.4 s instead of 8.7 s. Peak RSS at the default concurrency is 200–374 MiB
(was 47–81 MiB). The live chunk memory has a stated bound, below. Nothing is
verified less.

## What changed

| Part | Before | After |
| --- | --- | --- |
| Publications | One at a time (`internal/cprecovery/artifacts.go`, `VerifyArtifactsWith`) | `--artifact-concurrency N` at once (default 4, 1–16) on `verify-backup` and `restore`. Results are collected per reference and reported in reference order |
| Chunks in one publication | Fetch, then hash, then the next fetch | Up to 2 chunks ahead are fetched, decoded and checked by other goroutines while the current one is written and added to the full-disk digest; output and full-disk hashing stay in manifest order (`internal/snapshotexport/pipeline.go`, `reconstruction.run`) |
| v2 `raw` extent | 4 SHA-256 passes over the same bytes (stored, decoded, chunk, full disk) | 2: the chunk digest, which `ManifestV2.Validate` makes equal to the stored digest, and the full-disk digest (`internal/snapshotexport/compressed.go`, `loadV2`) |
| v2 `gzip` extent | 4 passes (encoded, decoded, chunk again, full disk) | 3: encoded against the stored digest before decoding, decoded against the chunk digest, full disk |
| Zero extents | Hashed twice | Only into the full-disk digest; `Manifest.Validate` already requires a zero extent's digest to be exactly `zeroDigest(length)` |
| Shared chunks | Fetched and checked once per referencing publication | A verified chunk is shared through a bounded per-run cache (16 chunks) and an in-flight table, keyed by backend identity, project, encoding, stored digest, stored size, length and logical digest. Its bytes still enter every referencing publication's full-disk digest. A failed fetch is never shared |
| Buffers | 2 allocations of up to 8 MiB per v2 chunk | Pooled 8 MiB buffers. A verified chunk's buffer becomes the cache entry without a copy and is reused only after its last reader lets go |
| S3 client | 2 connections | Sized to the GETs in flight (`3 × N`, at most 64; `internal/snapshotstore/s3.go`, `Config.MaxConns`). Other users keep 2 |

`Reconstruct`, `ReconstructV2` and `RestoreVersionedPinnedToScratch` keep
their signatures and stay sequential; the node's publication restore uses them
and gets only the single-pass hashing. The `…With` variants take the new
options.

### Why the guarantees are unchanged

- Every non-zero chunk is still fetched (or taken from the cache entry made by
  fetching it in this run from the same backend and project) and compared with
  its logical digest. For `gzip`, the encoded bytes are still compared with
  the stored digest before decoding. They must still be exactly one gzip
  member with no trailing bytes.
- Every logical byte of both disks still passes through each publication's
  full-disk SHA-256, in order, before that publication counts as verified.
- The error classes are the same: a missing object is `ErrNotFound` ("manifest
  or chunk missing"). Any digest, size or decode mismatch is refused as before
  ("manifest, chunk or disk digest mismatch or unavailable"). A truncated gzip
  member still fails with `io.ErrUnexpectedEOF`, as `DecodeChunkV2` does.
- Errors are deterministic under concurrency. Inside a publication the first
  failing chunk in manifest order decides the error, whatever finishes first.
  Across publications, `Failures` lists failing references in reference order.
  A cancellation is returned at the first reference it interrupted, with the
  counts of the references before it.

## Memory bound

Live chunk payload is at most `PayloadBoundBytes`: per publication in flight,
`ReadAhead + 1` slots, each with one logical buffer, one encoded buffer and
at most one evicted cache entry still being read, plus the cache:

- `--artifact-concurrency 1`: 2 × 8 MiB = **16 MiB** (no read-ahead, no cache).
- N ≥ 2: (9 × N + 16) × 8 MiB: **416 MiB** at the default 4, 1.25 GiB at 16.

On top of this, each publication in flight holds its manifest (at most about
172 MiB decoded for a 1 TiB publication at the format bound, measured in #953).
The run also holds the reference list (about 620 MiB of heap at 100,000
references, OPS-40). Pooled buffers keep the heap close to the live size. Before
pooling, the first build of this change allocated 6.7 GiB for 8 GiB of data and
reached 721 MiB RSS. With pooling it allocated 368 MiB and reached 374 MiB.

## Measurements

Same harness as #953 (`internal/cprecovery/artifact_scale_test.go`, build tag
`artifactscale`, with a new per-tier `concurrency` field). MinIO
(`RELEASE.2025-09-07T16-13-09Z`) ran as a disk-backed sidecar in the test
container's network namespace. The lab host is an AMD Ryzen 9 7950X with SHA
extensions. The container had 4 CPUs (`GOMAXPROCS=4`) and 4 GiB, with
go1.27.3. Before: base `4b79667b`, run `o18b-scale-base`. After: `dce13967`,
run `o18b-scale5`. Both had `GO-TEST-RC=0`, and every tier verified every
publication with no failures. Other tenants' and other labci containers shared
the host during both runs (load average 10–20 of 32 CPUs). Wall time is the
fresh `control-plane-recovery verify-backup` process unless marked (in), which
means in process. The process's CPU time and peak RSS come from its rusage.

| Tier | Logical | Wall before | Wall after (N=4) | Speed-up | CPU before / after | Peak RSS before / after | Object bytes read before / after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| L1 mixed, 4 pubs | 2 GiB | 5.14 s | 1.04 s | 4.9× | 5.1 / 4.0 s | 71 / 287 MiB | 1,069 / 1,069 MiB |
| L2 mixed, 16 pubs | 8 GiB | 20.32 s | 4.40 s | 4.6× | 20.3 / 17.4 s | 81 / 374 MiB | 4,276 / 4,276 MiB |
| mixed, 90 % shared | 2 GiB | 5.08 s | 0.55 s | 9.2× | 5.1 / 1.9 s | 75 / 290 MiB | 1,069 / **363** MiB (188 / 62 GETs) |
| text (gzip) | 2 GiB | 9.65 s | 2.38 s | 4.1× | 9.6 / 9.4 s | 70 / 298 MiB | 615 / 615 MiB |
| random v2 | 2 GiB | 4.25 s | 0.67 s | 6.3× | 4.1 / 2.6 s | 63 / 256 MiB | 2,048 / 2,048 MiB |
| one 4 GiB publication | 4 GiB | 10.26 s | 3.15 s | 3.3× | 10.3 / 7.7 s | 74 / 203 MiB | 2,031 / 2,031 MiB |
| random, +50 ms per GET (in) | 1 GiB | 8.68 s | 1.43 s | 6.1× | 2.1 / 1.2 s | 65 / 207 MiB | 1,024 / 1,024 MiB |

Serial and higher concurrency, after:

| Tier | N | Wall | CPU | Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| L1 mixed 2 GiB | 1 | 3.91 s (was 5.14) | 3.7 s | 47 MiB |
| L2 mixed 8 GiB | 1 | 16.26 s (was 20.32) | 15.3 s | 80 MiB |
| L2 mixed 8 GiB | 8 | 3.92 s | 15.5 s | 557 MiB |
| random +50 ms 1 GiB (in) | 1 | 7.94 s (was 8.68) | 1.2 s | 46 MiB |

Readings:

- **CPU-bound tiers scale with cores.** At N=4 the verifier used 3.4–3.95 cores
  on the 4-CPU container (was 0.94–1.00). N=8 gives nothing more there; on a
  host with more cores it would.
- **Single-pass hashing** cuts CPU per logical byte by about 25 % on mixed v2
  data (L2 serial: 15.3 s against 20.3 s). At N=4, total CPU fell 37 % for
  random data, which is all raw extents (4.1 → 2.6 s). It fell about 2 % for
  gzip text, where decoding dominates (9.6 → 9.4 s).
- **Shared chunks.** At 90 % sharing, verification read exactly the stored
  objects (62 GETs, 363 MiB). Every shared chunk was read once, because the
  four publications ran together and met in flight or in the cache.
  Publications far apart in reference order, or more distinct shared chunks
  than the cache holds, read a shared chunk again. That costs time, not
  integrity.
- **Latency is overlapped.** With 50 ms per GET and two publications (6 GETs in
  flight), 130 GETs took 1.43 s instead of 8.68 s. "Store wait" in the harness
  is now summed across goroutines, so it exceeds wall time.
- **A single large publication** gains from read-ahead alone: 3.3× for 4 GiB.

## Restore `--timeout` sizing

The `artifacts` stage of `restore` runs before `pg_restore`, under the same
deadline (default 2 h). The DR runbook now says how to size it
([Artifact verification time and `--timeout`](../runbooks/disaster-recovery.md#artifact-verification-time-and---timeout)).
Measure a full `verify-backup` of the latest backup against the restore's
backend, and set `--timeout` to at least twice that time plus the `pg_restore`
time. Repeat as the referenced data grows. The scheduled backup does not verify
artifacts, which the schedule runbook now states.

Per TiB of mixed logical data (52 % stored, about 96,000 GETs), at N=4 on 4
cores. The local row is measured. The remote rows are a model, wall ≈ the
largest of CPU ÷ cores, GETs × latency ÷ 12 GETs in flight, and stored bytes ÷
bandwidth. Two terms of similar size overlap imperfectly, so treat the model as
a lower bound and measure.

| Store path | Before (#953) | After, N=4 | Logical TiB in the 2 h default, after |
| --- | ---: | ---: | ---: |
| Local, page cache (measured) | 0.8 h | 0.16 h | ~12 |
| LAN, 10 Gbit/s, 20 ms (model) | 1.5 h | ~0.16 h (CPU-bound) | ~12 |
| Remote S3, 1 Gbit/s, 50 ms (model) | 3.4 h | ~1.3 h (bandwidth-bound) | ~1.5 |
| Remote S3, 200 Mbit/s, 80 ms (model) | 9.5 h | ~6.6 h (bandwidth-bound) | ~0.3 |

On a bandwidth-bound link, concurrency removes the latency term but not the
transfer time. Shared chunks reduce the bytes when their publications are
verified close together. Each GET still has a 30 s whole-request limit, and
3 × N GETs share the link. A link slower than about 3 × N × 280 KiB/s
(3.3 MiB/s at N=4) makes GETs time out, so use a lower N there. N=1 is the
previous one-GET-at-a-time behaviour.

## Tests

- `internal/snapshotexport/pipeline_test.go`: exact bytes, and the fetch count
  for each option set (serial, read-ahead 1 and 8, cache). Every damaged chunk
  is refused: flipped, missing, short and extra, v1 and v2, under every option
  set. The per-chunk digest is checked even when the full-disk digest is
  rewritten to match the damaged bytes. For gzip, the stored digest is checked
  for another valid encoding of the same bytes, at the same size. A trailing
  byte, a second gzip member or a truncated member is refused, and
  `DecodeChunkV2` refuses the same objects. The first failure in manifest
  order is reported when a later chunk fails first. No goroutine is left behind
  after success, failure or cancellation. Bounds hold. Cache tests: sharing
  across 6 concurrent reconstructions (each distinct chunk read once), scope
  isolation, failures not shared (including waiters on a failing owner), the
  key covering every extent field, eviction, and an evicted entry that stays
  intact while still being read.
- `internal/cprecovery/artifacts_verify_test.go`: failures in reference order
  at N = 1, 2, 4, 9 and 16, with early failures made slow, covering a missing
  manifest, no backend, a manifest pin mismatch, a corrupt chunk and a missing
  chunk. A damaged shared chunk (v1 raw, v2 gzip, or the raw chunk both formats
  share; corrupt or missing) fails exactly the referencing publications at N =
  1, 2, 4 and 8. Shared objects are read once at N=4, and every publication's
  objects are read at N=1. The cache never crosses backends. Cancellation and
  option bounds are covered.
- `internal/snapshotstore/maxconns_test.go`: the connection bound.
- Runs (lab host, `golang:1.27.3`, 4 CPUs): `snapshotexport`,
  `snapshotpublication`, `snapshotstore`, `publicationconfig`,
  `cmd/control-plane-recovery` and `cprecovery` with PostgreSQL 16.16 and its
  client tools (`LABCI_PG=1`, no skips). Plain run and `-race`, both
  `GO-TEST-RC=0`, no data race. `gofmt` and `go vet` (also with
  `-tags artifactscale`) are clean.
- Mutation pass at the PR head: 16 mutants, **16 killed**, none invalid. They
  were: a chunk skipped under concurrency (stale slot bytes), the per-chunk
  check skipped under read-ahead, zero chunk not cleared, gzip stored digest
  unchecked, gzip trailing bytes unchecked, multistream gzip, cache key without
  scope, cache key without logical digest, a failed chunk cached as verified,
  an evicted cache buffer reused while still read, failures in completion
  order, the first error by completion, cancellation reported as an artifact
  failure, unbounded read-ahead, a cache without scope accepted, and a fixed
  store pool. "First error by completion" was killed by a test deadlock
  (5 min timeout), not an assertion. "Cancellation reported as failure"
  survived the first pass. It is killed by
  `TestVerifyArtifactsCancellationWithEveryReferenceInFlight`, added for it.
