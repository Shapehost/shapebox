# Compressed publication through S3, 14 December 2026

All 72 fresh test processes at `b81c0bde1` passed. The [fixture](../../internal/snapshotstore/compressed_memory_integration_test.go)
uses the publication engine, production store and AWS SDK against a local
provider. The [earlier measurements](../compressed-publications-memory.md)
covered the codec and a simulated store. Managed v2 admission remains off.

The table reports the largest process high-water mark in MiB across three
runs of each case. The [individual measurements](evidence/s23-engine-memory-2026-12-14.json)
are in bytes. Both systems ran Go 1.27.3 on ARM64 with GOMAXPROCS=2.
Provider and OS both changed, so these runs cannot isolate either effect.

| Root | PUT outcome | Workers | macOS with MinIO | Linux with SeaweedFS |
| --- | --- | ---: | ---: | ---: |
| compressible | ambiguous | 1 | 45.16 | 40.50 |
| compressible | ambiguous | 2 | 70.45 | 64.75 |
| compressible | cancel | 1 | 37.47 | 31.88 |
| compressible | cancel | 2 | 54.06 | 48.75 |
| compressible | publish | 1 | 45.94 | 40.38 |
| compressible | publish | 2 | 70.36 | 64.62 |
| incompressible | ambiguous | 1 | 53.81 | 48.38 |
| incompressible | ambiguous | 2 | 86.16 | 80.62 |
| incompressible | cancel | 1 | 45.39 | 40.62 |
| incompressible | cancel | 2 | 69.95 | 64.50 |
| incompressible | publish | 1 | 53.64 | 48.12 |
| incompressible | publish | 2 | 85.77 | 80.50 |

## What ran

Each worker supplied an 8 MiB root and one zero data byte to a distinct
project using one shared store. The compressible root used gzip and the
deterministic incompressible root fell back to raw. Workers started from
one barrier with no guarantee that their peaks overlapped.

- Publish used ordinary PUT and readback.
- Ambiguous discarded both successful PUT acknowledgments at the backend
  boundary. The engine verified the stored chunk and manifest and returned
  a nonempty manifest digest.
- Cancel stopped after the provider accepted the chunk. The engine returned
  cancellation without a digest. Listing showed one object per worker and
  no manifest. The contract cleanup removed the test objects in all modes.

Use the [loopback contract](../testing/s3-contract-suite.md) with a disposable
bucket. Compile once with `go test -c -tags integration -o ./measure ./internal/snapshotstore`.
Run one case per fresh process with `SHAPEBOX_ENGINE_MEMORY_CASE` set to
`compressible/publish/1` or the corresponding three values from a table row.
Use `./measure -test.v -test.run '^TestCompressedEngineMemory$'` and check for
an explicit pass. TLS contract mode is excluded from this measurement.

The macOS runner used `/usr/bin/time -l` (bytes). MinIO executable SHA-256
was `003d8da2a01849cd5b590270d9c0c35799d01ed7dec56df223639f867ac3e540`.
Linux used child process rusage Maxrss in KiB multiplied by 1,024.
SeaweedFS 4.53 ran on loopback in an isolated container with a 768 MiB
data tmpfs and a 1,152 MiB memory limit shared with the test. There were
no cgroup OOM events. An initial runner error on each platform stopped
provider startup before measurements. Both were corrected before all runs.

The high-water marks include fixture generation and cleanup. They exclude
provider RSS and the production node baseline. These tests establish no
safe worker count, hard process budget or installed capacity. The 40 MiB
staging reservation remains a disk charge. No guest content was transferred.
