# Two disk verification benchmark, 15 December 2026

On Darwin ARM64 with an Apple M5 Max, two simultaneous full SHA-256
checks reduced median elapsed time by 32.2% on warm scratch files.
Validation was sequential at the benchmark baseline. This experiment measures the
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

## Policy observation implementation

At `9f5997e9d` only the
[policy-backed generation observation](../generation-measurement.md#coalesced-validation)
pairs the two disk checks. Profile loading, fleet construction and smoke
still use serial checks. The public observation, runtime and reboot
consumers share one validation at a time. Both workers must finish
before a result is available. The worker stack reaches the helper log
after release on panic or abnormal exit. No digest is cached.

At `d7410d8cd` the same Linux ARM64 setup measured the actual
[paired disk function](../../internal/hostruntime/generation_disks.go)
alongside the two controls. The median for this function was 32.4%
lower than the serial control. Peak container memory was 458,891,264
bytes and the temporary directory was empty afterward.

| Mode | Five samples in ms per pair, five iterations each | Median ms |
| --- | --- | ---: |
| Serial | 141.627, 142.563, 141.045, 141.674, 149.520 | 141.674 |
| Two-worker control | 98.631, 97.094, 98.675, 97.031, 96.170 | 97.094 |
| Observation disk function | 95.731, 95.066, 96.337, 95.155, 95.717 | 95.717 |

At `9f5997e9d` the [protected fixture](../../internal/hostruntime/generation_policy_artifacts_linux_test.go)
and selected worker, measurement and recovery checks passed ten repeats
on Linux ARM64 and ten with an AMD64 test binary under emulation.
The fixture changes final bytes without changing inode, size or mtime,
tests cancellation during a read and verifies the combined size limit.
It deliberately stops at the synthetic executable pin refusal. No real
host generation was accepted. Both containers lacked a machine ID.
Five native race-enabled repetitions covered worker and coalescer
failures. The 24 native hostruntime source guards and the host path
inventory guard passed.

Physical I/O, CPU contention, smoke, reconciliation and scheduling can
change the result. Artifact durations overlap and cannot be summed as
wall time. Measure heartbeat spacing through an installed renewal under
load before judging the [observed freshness risk](heartbeat-spacing-2026-12-15.md).

## Qualification and final source checks

At `4f30d296e`, [policy-backed qualification](../../internal/hostruntime/policy.go)
also checks root and data concurrently before locking the journal.
After successful teardown of a smoke that cloned both images, the
[Linux runner](../../internal/hostruntime/runner_linux.go) checks the
source disks again. Neither phase reuses the other phase or a prior
generation observation. Each pair joins before proceeding. A concurrent
runtime observation can bring the total to four disk reads.

A [new test](../../internal/hostruntime/smoke_source_linux_test.go)
changed the data image during teardown and restored its timestamp.
The original serial loop rejected the changed image but did not report
both role counters in the test collector. The paired implementation
rejected the change and reported complete reads for both roles. Production
smoke checks do not publish those test counters.

The initial Linux ARM64 race build was killed during compilation in a
2304 MiB container. A retry used the pinned Go 1.27.3 image, two CPUs,
3 GiB memory, a 1450 MiB Go memory target and one compiler worker for the
package. All 13 selected tests passed three times with no skips, fixture
warnings or cgroup OOM events. This was an offline container with no
capabilities, a private tmpfs and an init process.

```sh
go test -race -p 1 -count=3 -timeout 8m \
  -run '^Test(SmokeSource.*|RunWithPolicyArtifactReads|ObserveGenerationPolicyArtifactReads|JoinDiskChecks|VerifyObservationDisksMetrics|QualificationCloseAfterTwoSmokes)$' \
  ./internal/hostruntime
```

These checks do not measure installed performance. The
[renewal experiment](heartbeat-spacing-2026-12-15.md#renewal-with-work-before-the-receipt)
used scripted delays. Measure a fresh qualification and renewal under
load before drawing conclusions about the two-minute freshness limit.
