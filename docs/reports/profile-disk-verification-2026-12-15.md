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

## Linux ARM64 repeat

At `5b9043628`, a second run used Go 1.27.3 and Alpine 3.25.0 under
Colima on the same Mac. The median fell by 33.8% with two workers.
Both files were on tmpfs, so these results measure memory-backed reads
and hashing. They cannot establish performance on physical disks or AMD64.

| Mode | Five samples in ms per pair, five iterations each | Median ms |
| --- | --- | ---: |
| Serial | 155.294, 145.221, 151.183, 145.517, 149.873 | 149.873 |
| Two workers | 100.372, 99.207, 99.209, 106.610, 97.528 | 99.209 |

The container reported a CPU quota of 200000 per 100000 microseconds,
a 1280 MiB memory limit, a peak of 458534912 bytes and zero effective
capabilities. Scratch was empty after the benchmark. The package warned
about a missing machine ID, shared non-executable temporary directory and
unwritable home. This selected benchmark requires none of the privileged
fixtures and passed. No other Linux tests ran in this container.

Reproduce with a local ARM64 Alpine 3 image.

```sh
(
  set -eu
  scratch=$(mktemp -d)
  trap 'rm -f "$scratch/bench.test" && rmdir "$scratch"' EXIT
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 GOMAXPROCS=2 go test -c \
    -o "$scratch/bench.test" ./internal/hostruntime
  docker --context colima run --rm --pull=never -i --network none \
    --read-only --cap-drop ALL --security-opt no-new-privileges \
    --cpus=2 --memory=1280m --memory-swap=1280m --pids-limit=64 \
    --user=65534:65534 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=512m,mode=1777 \
    --tmpfs /run:rw,exec,nosuid,nodev,size=96m,mode=1777 -e GOMAXPROCS=2 \
    alpine:3 sh -ec '
      cat >/run/bench.test
      chmod 700 /run/bench.test
      cat /etc/alpine-release /sys/fs/cgroup/cpu.max /sys/fs/cgroup/memory.max
      grep CapEff /proc/self/status
      /run/bench.test -test.cpu=2 -test.run="^$" -test.bench="^BenchmarkProfileDiskVerification$" -test.benchtime=5x -test.count=5 -test.timeout=120s
      cat /sys/fs/cgroup/memory.peak
      ls -A /tmp
    ' <"$scratch/bench.test"
)
```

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
