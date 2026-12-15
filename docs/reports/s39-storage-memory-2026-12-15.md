# Linux storage race test memory, 15 December 2026

**For this 3 GiB Linux ARM64 container use one package at a time
and an 800 MiB Go memory target.** The target is per Go process.
It does not cap race detector memory, compiler subprocesses or
filesystem cache. No hosted CI limits changed.

The local integration checkout included the [interrupted read
fix](m4-02-offline-restore-2026-12-14.md). The three storage package
trees and module files matched `4574c17c2`. Each sample used a fresh
container with two CPUs, Go 1.27.3, a private build cache, the race
detector and shuffle seed `1797326526356680956`. The table shows
`memory.peak` in bytes for the whole container, including compilation.
The limit was 3,221,225,472 bytes.

| Package parallelism | GOMEMLIMIT | Peak bytes | Result |
| --- | --- | ---: | --- |
| Default | 1450MiB | Unrecorded | Snapshot export killed. The other packages passed. |
| Default | 1450MiB | 3,187,654,656 | All three passed |
| One | 1450MiB | 3,221,225,472 | Snapshot export killed. One cgroup OOM kill. |
| One | 800MiB | 2,859,896,832 | All three passed |
| One | 800MiB | 2,828,828,672 | All three passed |
| One | 800MiB | 2,728,701,952 | All three passed |

The first run lacked cgroup counters. Only the third run identifies
the cause of its kill. All four passing runs with counters had zero
OOM events. Serial execution by itself did not prevent exhaustion.
These samples do not establish a safe limit for other machines or
a runtime memory requirement.

## Reproduce the package check

Use a trusted checkout, a cached image and local module downloads as
in the [offline fixture guide](../testing/hostruntime-test-environment.md).
The measured integration fixture retained CHOWN, FOWNER and DAC_OVERRIDE.
This storage-only repeat drops all capabilities. No host paths are
mounted. Check the command status, individual test skips and memory
counters. This command excludes the integration build tag.

```bash
set -eu -o pipefail
rev=$(git rev-parse --verify '4574c17c2^{commit}')
cache=${GOMODCACHE:-$HOME/go/pkg/mod}/cache/download
image=golang:1.27.3@sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e
{
    git archive "$rev" go.mod go.sum internal migrations cmd scripts/ci/check-cpu-only.sh
    git show "$rev:go.mod" | awk '$2 ~ /^v[0-9]/ {
        for (i=1;i<=3;i++) print $1 "/@v/" $2 "." (i==1?"info":i==2?"mod":"zip")
    }' | COPYFILE_DISABLE=1 tar --no-xattrs -C "$cache" -cf - -T -
} | docker run --pull=never --rm --init -i --network none \
    --cpus=2 --memory=3g --pids-limit=256 --security-opt=no-new-privileges \
    --cap-drop ALL --tmpfs /root:rw,exec,nosuid,nodev,size=1g,mode=0700 \
    "$image" bash -euo pipefail -c '
    mkdir /src
    cd /src
    tar --no-same-owner --ignore-zeros -xf -
    bash scripts/ci/check-cpu-only.sh
    mkdir -m 700 /root/tmp
    export HOME=/root TMPDIR=/root/tmp GOCACHE=/build-cache
    export GOMAXPROCS=2 GOMEMLIMIT=800MiB
    export GOTOOLCHAIN=local GOPROXY=file:///src GOFLAGS=-mod=readonly
    go version
    uname -srmo
    trap "cat /sys/fs/cgroup/memory.events /sys/fs/cgroup/memory.peak" EXIT
    go test -p 1 -race -v -count=1 -shuffle=1797326526356680956 -timeout 15m \
      ./internal/snapshotexport ./internal/snapshotpublication ./internal/snapshotstore
    grep -qx "oom_kill 0" /sys/fs/cgroup/memory.events
'
```

This exact command on `4574c17c2` passed 136 top-level tests.
The opt-in `TestCompressedMemoryMeasurement` skipped. The peak was
2,836,328,448 bytes and all memory event counters were zero.
