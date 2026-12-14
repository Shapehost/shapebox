# S39 Linux Python fixtures, 14 December 2026

Separate runs covered **49 of 84** cases skipped by the macOS Python
suite at `47b436e89`. The [breakdown](#accounting-for-the-72-skips) keeps
the original 72 skips separate from 12 later image cases.

The first 12 tests passed without skips at `47b436e89` on Linux ARM64
with Python 3.12.3. The four test modules were unchanged since the
`1fd436986` macOS run. UID 1000 passed three cases covering a cross-mount
refusal, watchdog recovery after pipe closure and timeout, and simulated
browser process cleanup. UID 0 passed five disk launcher bundle cases
and four relocated guest journal cases. Both containers reported zero
effective capabilities and `NoNewPrivs: 1`. No installed VM or service was
involved. These results carry no installed acceptance credit.

## Initial fixture reproduction

Use the cached Playwright 1.62.1 Noble image from the repository root.
Each invocation receives an archive through stdin and uses private
temporary filesystems.

```bash
set -eo pipefail
image=sha256:dcc5531e97840b9b5e794f2814476b21571c5124a3fca2267d73041f56e7580e
run_linux_fixtures() {
  local uid_number=$1
  shift
  git archive 47b436e89 scripts/lab |
    docker --context colima run --rm --init -i --pull=never --network none \
      --read-only --cap-drop ALL --security-opt=no-new-privileges \
      --cpus=1 --memory=512m --pids-limit=100 --user "$uid_number:$uid_number" \
      --tmpfs /tmp:rw,nosuid,nodev,exec,size=128m,mode=1777 \
      --tmpfs /root:rw,nosuid,nodev,exec,size=128m,mode=0700 --shm-size=8m \
      "$image" sh -ec '
        cd /tmp
        tar --no-same-owner -xf -
        cd scripts/lab
        id -u
        grep -E "CapEff|NoNewPrivs" /proc/self/status
        python3 -V
        python3 -B -m unittest -v "$@"
      ' sh "$@"
}
run_linux_fixtures 1000 test_boot_timing.DeviceTests \
  test_file_stream_retention_fixture.WatchdogTests test_lw2_stream_faults.ContainerScripts
run_linux_fixtures 0 test_checkpoint_disk_cycle_launcher.BundleTests \
  test_lw2_stream_faults.GuestScripts
```

## Endpoint and teardown checks

At `4716e6f03` another 11 tests passed without skips. Their test modules
were unchanged from `1fd436986`. Four endpoint rotation and six transition
tests used fake hosts under a private `/run` and exercised ownership
changes to UID 61003. The container retained only CHOWN, DAC_OVERRIDE
and FOWNER from Docker's defaults (`CapEff=000000000000000b`).

```bash
set -eo pipefail
git archive 4716e6f03 scripts/lab |
  docker --context colima run --rm --init -i --pull=never --network none \
    --read-only --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER \
    --security-opt=no-new-privileges --cpus=1 --memory=512m --pids-limit=100 --user 0:0 \
    --tmpfs /tmp:rw,nosuid,nodev,noexec,size=128m,mode=1777 \
    --tmpfs /run:rw,nosuid,nodev,noexec,size=32m,mode=0755 \
    sha256:dcc5531e97840b9b5e794f2814476b21571c5124a3fca2267d73041f56e7580e sh -ec '
      cd /tmp
      tar --no-same-owner -xf -
      cd scripts/lab
      grep -E "CapEff|NoNewPrivs" /proc/self/status
      python3 -B -m unittest -v test_network_endpoint_rotation.RotationFilesystemTests \
        test_network_endpoint_transition.RootTransitionTests
    '
```

The M5 argument test exercised four plan combinations and one apply
invocation with the actual Linux ARM64 binary. In each case parsing
succeeded and the host adapter refused to proceed as UID 1000. The
container reported zero effective capabilities. There was no installed
stage. Both containers enforced `NoNewPrivs` and used no host mounts.

The cached Go 1.27.3 image includes Python 3.13.5. Supply the modules
from the macOS Go download cache through the same stream as the sources.
The first two build attempts stopped before tests because Go ignores a
module at the temporary directory root and the archive initially omitted
`migrations`. The working invocation uses a subdirectory and includes
the migration sources.

```bash
set -eo pipefail
rev=4716e6f03
{
  git archive "$rev" migrations internal scripts/lab cmd/lab-m5-teardown go.mod go.sum
  git show "$rev:go.mod" | awk '$2 ~ /^v[0-9]/ {
    for(i=1;i<=3;i++) print $1 "/@v/" $2 "." (i==1?"info":i==2?"mod":"zip")
  }' | COPYFILE_DISABLE=1 tar --no-xattrs -C "$HOME/go/pkg/mod/cache/download" -cf - -T -
} | docker --context colima run --rm --init -i --pull=never --network none \
  --read-only --cap-drop ALL --security-opt=no-new-privileges \
  --cpus=2 --memory=2g --pids-limit=128 --user 1000:1000 \
  --tmpfs /tmp:rw,nosuid,nodev,exec,size=1450m,mode=1777 \
  sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e sh -ec '
    mkdir /tmp/src
    cd /tmp/src
    tar --no-same-owner --ignore-zeros -xf -
    export HOME=/tmp GOPATH=/tmp/go GOPROXY=file:///tmp/src GOTOOLCHAIN=local GOMAXPROCS=2 CGO_ENABLED=0
    export LAB_M5_TEARDOWN_BIN=/tmp/lab-m5-teardown
    test "$(id -u)" = 1000 && test ! -e /opt/agents-cloud-lab || exit 1
    grep -E "CapEff|NoNewPrivs" /proc/self/status
    go build -mod=readonly -o "$LAB_M5_TEARDOWN_BIN" ./cmd/lab-m5-teardown
    cd scripts/lab
    python3 -B -m unittest -v test_m5_lab02_teardown.RelocatedTeardownR4.test_run_argv_parses_in_the_built_tool
  '
```

## Accounting for the 72 skips

The `1fd436986` run counted 2,970 tests across 220 of 228 tracked files.
Separate fixtures covered **37 of its 72 skips**. Each row counts only
cases skipped by that run, even when an entire module ran twice.

| Cases | Separate evidence |
| ---: | --- |
| 12 | [Initial Linux fixtures](#initial-fixture-reproduction) at `47b436e89` |
| 11 | [Endpoint and teardown checks](#endpoint-and-teardown-checks) at `4716e6f03` |
| 4 | [Network launcher replay](s29-joint-capacity-2026-12-14.md#network-writer-and-cleanup) under UID 0 |
| 8 | [Retained schema checks](../plans/completion/execution.md#regression-checks-on-14-december) at `4716e6f03`. All ten tests passed twice on disposable PostgreSQL 17.12, including eight requiring the Linux fixture. No retained lab data was used. |
| 2 | [Release N double build and bootstrap v4](format4-rebuild-2026-12-14.md#independent-real-build-and-bootstrap-checks) at `47b436e89`, one opt-in case per module |

## Later clone cases and outstanding coverage

At `47b436e89`, the macOS run counted 3,023 tests across 226 of 234
tracked files. Comparing skip counts by file shows only one increase.
All 12 [clone observer cases](s26-clone-observer-2026-12-14.md#evidence-and-limits)
skipped on macOS and passed on Linux ARM64. The six stream tests already
ran on macOS. The Linux fixture verified a native clone refusal on tmpfs
and used a substitute for successful clones. A later [kernel clone on lab02 XFS](s26-clone-observer-2026-12-14.md#lab02-xfs-proof)
passed on synthetic images. Installed workload evidence remains open.

That leaves **35 cases** outside these separate passes in both runs.
Both policy runs still list two pre-R8 installer assertion failures
separately from skips. The [standalone APT fixture](s39-local-apt-2026-12-14.md)
falls outside the unittest count. No CI selection or pins changed.

| Cases | Fixture | Condition for running |
| ---: | --- | --- |
| 24 | Checkpoint handoff (6), M5 delivery (9), ordinary recovery (9) | Isolated systemd environment with explicit opt-in |
| 7 | Device mapper fsync (5), M5 XFS faults (2) | Privileged kernel and loop device fixtures |
| 4 | G10 (1), M5 teardown (3) | Placeholder pin state absent from this checkout |
