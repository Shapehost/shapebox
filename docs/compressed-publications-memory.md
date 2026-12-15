# Codec memory observations (local, not process-capacity qualification)

The opt-in `TestCompressedMemoryMeasurement` runs one named case in a fresh test
process. It reports baseline heap, sampled peak HeapAlloc/HeapInuse, cumulative
TotalAlloc delta, toolchain/architecture, encoded size and elapsed time as JSON.
Sampling every millisecond and at completion yields **lower bounds** on peak live
heap, not a proof of an allocation ceiling. TotalAlloc is cumulative traffic, not
live memory. Outputs are kept alive through the final sample. GC may retain dead
allocations; sampled heap and process RSS are distinct observations.

Build the test binary with the pinned Go 1.27.3 toolchain:

```sh
go test -c -o /tmp/agents-cloud-codec-memory.test ./internal/snapshotexport
SHAPEBOX_CODEC_MEMORY_CASE=encode/compressible \
SHAPEBOX_CODEC_MEMORY_SOURCE="$(git rev-parse HEAD)" \
/usr/bin/time -l /tmp/agents-cloud-codec-memory.test \
  -test.run '^TestCompressedMemoryMeasurement$' -test.v
```

Run each combination of modes `encode`, `reconstruct`, `store-simulation` and
patterns `zero`, `compressible`, `incompressible` as a separate process. On macOS,
`time -l` reports process-lifetime maximum resident set size in bytes; retain its
stderr together with test stdout and exit status. Linux uses a platform-appropriate
external RSS collector instead of macOS flags. Do not compare unnormalized units.
Without the opt-in environment, the test skips. No universal timing/RSS threshold
is asserted, and no production behavior or quota changes.

## Observed local run

All nine fresh-process cases exited 0 under Go 1.27.3, darwin/arm64. The measured
binary includes the committed codec and an uncommitted measurement test; source
revision `26ec14c0fd38a1a083a7c54bf706660bea6bd782` plus the measurement test is embedded
in each record. [Retained JSON observations](reports/evidence/compressed-codec-memory-local.json)
include baseline values and external RSS. Raw logs are in
`/tmp/agents-cloud-codec-memory-observations`. No failed measurement attempts occurred.
Each source root chunk is 8,388,608 logical bytes; reconstruction also includes a
one-byte zero data disk. Values below are bytes.

| Case | Sampled peak HeapAlloc | Sampled peak HeapInuse | TotalAlloc delta | Process max RSS | Stored bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| encode/zero | 8830216 | 9527296 | 8395152 | 16826368 | 0 |
| encode/compressible | 18043104 | 18735104 | 17608056 | 17924096 | 12428 |
| encode/incompressible | 18032824 | 18718720 | 17603040 | 26099712 | 8388608 |
| reconstruct/zero | 17225600 | 17793024 | 25180352 | 33751040 | 0 |
| reconstruct/compressible | 43283120 | 43966464 | 42842944 | 43089920 | 12428 |
| reconstruct/incompressible | 51597176 | 52264960 | 51168936 | 59670528 | 8388608 |
| store-simulation/zero | 8824992 | 9527296 | 8389944 | 16744448 | 0 |
| store-simulation/compressible | 26498128 | 27230208 | 26063080 | 26509312 | 12428 |
| store-simulation/incompressible | 34813392 | 35512320 | 34383832 | 43270144 | 8388608 |

Reconstruct cases deliberately include ScanV2 preparation, retained source bytes
and in-memory stored-object copies; output writes are discarded. Their RSS is a
whole-scenario high-water mark, not isolated reconstruction or a production disk
backend. The store simulation retains caller input, the codec candidate, a copied
stored object and synchronous decoded readback. It does not execute the actual
engine or AWS SDK and cannot qualify those paths.

## Local repeat on 16 December 2026

At `2024bfc618159d3218dcee3340e1a26ab6733b90`, the [committed measurement test](../internal/snapshotexport/compressed_memory_test.go)
passed all nine cases without skips on macOS ARM64 with Go 1.27.3.
This repeat covers the [ordered reconstruction pipeline](../internal/snapshotexport/pipeline.go)
introduced after the earlier measurement. The Linux [storage suite](reports/s39-storage-memory-2026-12-15.md)
skipped this opt-in test.

Each case ran once in a fresh process, one at a time, using the same
binary. The table gives bytes from the test JSON and the maximum resident
set size reported by `/usr/bin/time -l`. TotalAlloc measures cumulative
allocation during the case. The 1 ms heap samples give lower bounds on peaks.

| Case | Sampled peak HeapAlloc | Sampled peak HeapInuse | TotalAlloc delta | Process max RSS | Stored bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| encode/zero | 8838088 | 9486336 | 8400584 | 17547264 | 0 |
| encode/compressible | 18034920 | 18595840 | 17602736 | 26804224 | 12428 |
| encode/incompressible | 18035280 | 18702336 | 17603152 | 26689536 | 8388608 |
| reconstruct/zero | 17231648 | 17784832 | 25191592 | 34537472 | 0 |
| reconstruct/compressible | 43275168 | 43982848 | 42843048 | 35782656 | 12428 |
| reconstruct/incompressible | 43215408 | 43794432 | 42783456 | 51920896 | 8388608 |
| store-simulation/zero | 8827448 | 9461760 | 8395264 | 17432576 | 0 |
| store-simulation/compressible | 26500488 | 27156480 | 26068288 | 26787840 | 12428 |
| store-simulation/incompressible | 34816104 | 35340288 | 34389280 | 43532288 | 8388608 |

Incompressible reconstruction had the highest RSS at 51,920,896 bytes.
That process also scanned the source and retained the input and stored
objects. It used the default sequential `ReconstructV2` path without a
verified-chunk cache. These single runs cannot isolate the effect of the
pipeline change or establish a limit for parallel reads, the SDK or an
installed service.

## Reconstruction with read-ahead on 16 December 2026

At `7af4d8f7cf8ebddc57bc6cf796b553d9ea50406b`, the [reconstruction test](../internal/snapshotexport/reconstruction_memory_test.go)
passed all six cases on macOS ARM64 with Go 1.27.3. Each case ran once
in a fresh process using the same binary. With nine occupied slots,
sampled peak HeapAlloc exceeded baseline by 75,537,560 bytes for raw
and 151,407,192 bytes for gzip.

Each run used nine 8 MiB root chunks and one 8 MiB data chunk.
The raw fixture stored 83,886,080 bytes. For gzip, the test cleared
the last 128 KiB of each pseudorandom chunk and stored 82,583,968 bytes.
The first fetches waited until the requested number of distinct fetches
had entered. The reported slot count describes the configured window.
The barrier cannot measure excess concurrency or simultaneous decodes.
`ReconstructV2With` fetched ten distinct in-memory objects with caching
disabled and verified both disk digests. The test also compared every
write with the original bytes and checked the final length of each disk.

All memory values are bytes. The heap baseline includes the source and
copied objects after scanning and garbage collection. The 1 ms samples
give lower bounds on heap peaks during reconstruction. TotalAlloc delta
counts cumulative allocations after baseline. Process maximum RSS
includes fixture preparation. These single observations cannot establish
a memory ceiling or predict usage with a cache, concurrent reconstructions
or a remote store.

| Encoding | ReadAhead | Slots | Baseline HeapAlloc | Sampled peak HeapAlloc | Sampled peak HeapInuse | TotalAlloc delta | Process max RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| raw | 0 | 1 | 168225208 | 176629712 | 177348608 | 8404504 | 249479168 |
| raw | 2 | 3 | 168225096 | 193415560 | 194101248 | 25190464 | 249069568 |
| raw | 8 | 9 | 168230416 | 243767976 | 244572160 | 75537560 | 258228224 |
| gzip | 0 | 1 | 167006672 | 183841256 | 184541184 | 16834584 | 247873536 |
| gzip | 2 | 3 | 167001032 | 217482648 | 218234880 | 50481616 | 248233984 |
| gzip | 8 | 9 | 167006464 | 318413656 | 319660032 | 151407192 | 331743232 |

To repeat on macOS from that revision with cached dependencies, run
the following in a shell with Go 1.27.3 on the path.

```sh
set -eu
umask 077
export GOPROXY=off GOTOOLCHAIN=local
export SHAPEBOX_CODEC_MEMORY_SOURCE="$(git rev-parse HEAD)"
d=$(mktemp -d)
echo "$d"
go test -c -o "$d/codec.test" ./internal/snapshotexport
for kind in raw gzip; do
  for n in 0 2 8; do
    SHAPEBOX_RECONSTRUCTION_MEMORY_CASE="$kind/$n" \
      /usr/bin/time -l "$d/codec.test" \
      -test.run '^TestReconstructionMemoryMeasurement$' -test.v \
      >"$d/$kind-$n.log" 2>&1
  done
done
```

## Buffer accounting and remaining gate

The codec's gzip candidate has capacity `logical_length-1` even when its encoded
length is small. Actual engine publication can overlap the source chunk (8 MiB),
that candidate (nearly 8 MiB), encoded readback (up to nearly 8 MiB) and decoded
readback (8 MiB): approximately 32 MiB of payload storage, before codec state,
SDK/HTTP copies, metadata, goroutines and GC retention. Raw fallback aliases the
source, but its abandoned compression candidate may remain allocated until GC.
The current [reconstruction adapter](../internal/snapshotexport/compressed.go)
uses up to two 8 MiB payload buffers per slot. The default uses one slot.
Read-ahead can add slots, and codec state, metadata and any verified-chunk
cache need separate accounting. The 16 MiB per-slot bound covers only the
payload buffers.

The current `PublicationStagingMiB=40` is a **disk** reservation: publication
admission charges project/node DiskMiB, and helper export accounting also records
DiskMiB. It is not a heap/RSS budget or memory enforcement mechanism. Comparing
these memory observations with 40 MiB does not establish a disk-quota defect, and
increasing that constant would not enforce process memory. Preserve existing disk
reservation/release semantics while separately defining node-process memory and
concurrency accounting and enforcement.

Before any CP admission enablement, measure the actual engine plus S3 path with
maximum compressible/incompressible chunks, ambiguous PUT readback, cancellation
and permitted concurrency. Include existing process baseline and runtime overhead
in that separate memory/concurrency model. This report establishes no actual
process-memory enforcement. Preserve logical remote charges; do not reduce quotas
or claim production capacity from this synthetic experiment. Compression also
leaves fresh-generation full-artifact hashing unchanged.

## Engine follow-up

The [December S3 measurements](reports/s23-engine-memory-2026-12-14.md)
exercised the engine and SDK in 72 separate processes against local MinIO
and SeaweedFS. They cover normal PUT, ambiguous replies and cancellation
with one or two synthetic publishers. Installed baseline, supported
concurrency and enforcement remain open. Preserve the admission gate.
