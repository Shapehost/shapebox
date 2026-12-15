# Two disk verification benchmark, 15 December 2026

On Darwin ARM64 with an Apple M5 Max, two simultaneous full SHA-256
checks reduced median elapsed time by 32.2% on warm scratch files.
Production validation remains sequential. This experiment measures the
disk checks alone. It provides no installed Linux timing or readiness evidence.

The [benchmark](../../internal/hostruntime/profile_disk_benchmark_test.go)
uses the unchanged `verifyArtifact` and `artifactLimit` from `4715eff0a`.
It writes distinct deterministic 256 MiB root and 128 MiB data files,
computing expected digests while writing. Each iteration reads both files
and checks both digests. The two-worker case checks data in one additional
goroutine and waits for both results before advancing. Setup and cleanup
are excluded. The OS page cache is left warm.

Run with Go 1.27.3 and room for 384 MiB of temporary files.

```sh
GOMAXPROCS=2 go test ./internal/hostruntime -cpu=2 -run='^$' \
  -bench='^BenchmarkProfileDiskVerification$' -benchtime=5x -count=5
```

| Mode | Five samples in ms per pair, five iterations each | Median ms |
| --- | --- | ---: |
| Serial | 142.564, 150.136, 144.124, 145.718, 148.471 | 145.718 |
| Two workers | 96.630, 99.254, 98.580, 99.012, 98.802 | 98.802 |

Both cases also passed a separate single iteration with `-race`, and
`go vet ./internal/hostruntime` passed. The two-CPU setting limits Go
parallelism. It does not reserve CPU time or isolate storage.

## Production constraints

The [generation contract](../generation-measurement.md#coalesced-validation)
specifies sequential hashing. A change to the shared profile validator
would also affect fleet creation, journal operations and cold launches.
A narrower experiment in `ObserveGenerationWithPolicy` would still affect
runtime and reboot requests that share the helper's observation.

Before adopting concurrent disk checks, preserve trusted path and pin
checks, role accounting, size limits, deterministic error handling and
the single fresh validation per coalesced run. Each worker needs panic
containment because the coalescer recovers only in its own goroutine.
Join both workers even on cancellation or failure. Verify corruption
refusals for each disk and remeasure on Linux through qualification renewal
under workload. Overlapping artifact durations would no longer add up to
elapsed time, and shared storage or CPU contention could erase the gain.
