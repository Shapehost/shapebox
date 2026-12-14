# Linux CI source guards, 14 December 2026

**The Linux build selected 39 additional hostruntime tests.** At
`6f46ae269184334695b3f2082dfc54157e58f368`, the [workflow](../../.github/workflows/ci.yml)
selected 63 top-level tests on Linux ARM64. On macOS ARM64 the same expression
selected 24. All 24 passed on both systems. Of the 39 additional tests, 38
passed and one [privileged kernel test](../../internal/hostruntime/checkpoint_transition_spawn_guard_kernel_linux_test.go)
skipped because its separate opt-in was unset. No privileged container ran.

The [selected results](evidence/s39-linux-guards-2026-12-14.txt) list top-level
outcomes. On Linux, the host path inventory guard and ten unit checks also
passed. The latter cover helper child environments, transition refusal messages,
guest PTY callers, two Android mount fixtures and the four outbox checks.
The private container had no network or Linux capabilities. The host path
analyzer [targets Linux AMD64](../../internal/hostpath/inventory_analyzer_test.go)
for its type analysis. This does not execute AMD64 tests.

The workflow's unit package filter excludes hostruntime, checkpoint and
nodeclient. Counting `go list ./...` entries after those exclusions gave 155
on Linux and 141 on macOS, including packages without tests. Comparing test
declarations in the build-selected `TestGoFiles` and `XTestGoFiles` gave the
same hostruntime guard names for Linux ARM64 and AMD64. At `6f46ae269` these counts
only describe the selection. The workflow also skips
`TestInventoryRefuses/nested_mount` in the unit job. The separate checkpoint
and nodeclient jobs, installed host behavior and the remaining
[TST-005](../security/findings-register.md#tst-005) baseline remain outside this run.

## Reproduction on a memory-limited runner

Use a locally cached Go 1.27.3 image and populated Go module cache. A clean
archive keeps unrelated generated sources outside the scanners. The first
native build at `d597f74d8` was killed while compiling hostruntime with a
2304 MiB container limit. A Linux ARM64 binary cross-built on macOS then
exposed a fixture dependency. Four network tests failed with read-only
`/run`. They passed once a private tmpfs held the
[network transaction lock](../../internal/hostruntime/network_linux.go).
The subsequent native run used the same container memory limit with
`GOMEMLIMIT=800MiB` and one build package at a time. The native run warned
that the private home directory defaulted to `noexec`. Repeating the selector
with a cross-built binary and `/root:rw,exec,nosuid,nodev,size=64m,mode=0700`
cleared that warning with identical test outcomes. Use this extra `exec` option
on the private home tmpfs when testing fixtures that launch programs there.

```sh
set -eu
d=$(mktemp -d "$HOME/.s39.XXXXXXXX")
trap 'rm -rf "$d"' EXIT
mkdir "$d/src"
git archive 6f46ae269184334695b3f2082dfc54157e58f368 | tar -xf - -C "$d/src"
head -c16 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$d/machine-id"
image=golang@sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e
docker --context colima run --pull=never --rm --network none --read-only \
  --cap-drop=ALL --security-opt=no-new-privileges --cpus=2 --memory=2304m --pids-limit=256 \
  --mount "type=bind,src=$d/src,dst=/src,readonly" \
  --mount "type=bind,src=$d/machine-id,dst=/etc/machine-id,readonly" \
  --mount "type=bind,src=$(go env GOMODCACHE),dst=/go/pkg/mod,readonly" \
  --tmpfs /tmp:rw,exec,nosuid,nodev,size=1600m,mode=0755 \
  --tmpfs /run:rw,noexec,nosuid,nodev,size=16m,mode=0755 \
  --tmpfs /root:rw,nosuid,nodev,size=64m,mode=0700 --workdir /src \
  -e HOME=/root -e GOMAXPROCS=2 -e GOMEMLIMIT=800MiB -e GOFLAGS=-p=1 \
  -e GOPROXY=off -e GOCACHE=/tmp/cache -e GOTOOLCHAIN=local "$image" bash -ec '
go version
uname -srmo
grep -E "^(CapEff|CapBnd|NoNewPrivs):" /proc/self/status
bash scripts/ci/check-cpu-only.sh
mkdir -m 700 /tmp/w
pat=$(sed -n "s/^ *GUARD_PATTERN: //p" .github/workflows/ci.yml)
test -n "$pat"
TMPDIR=/tmp/w go test -count=1 -timeout 40m -v -run "$pat" ./internal/hostruntime
go test -count=1 -run "^TestHostPathInventoryGuard$" -v ./internal/hostpath
go test -count=1 -run "^Test(UncontainedPTYManagerHasNoProductCaller|AndroidContainerMountCoverage|AndroidCapturedGuestMountCoverage|TransitionRefusalCauseArgumentsAreHostLiterals|HelperChildProcessesSetExplicitEnvironment|HelperExecPackagesCoverLinkedPackages|OutboxStatementsAreTheKnownSet|RuntimeObservedRowsHaveNoReader|OutboxClaimAndAckHaveNoProductionCaller|OutboxSchemaAndScriptsHaveNoOtherReader)$" -v ./internal/localhelper ./internal/operations ./internal/guestprotocol
'
```

A separate [M3 process fixture](../../internal/m3teardown/m5_abandon_special_linux_test.go)
passed for both installation profiles with only `CHOWN` and `DAC_OVERRIDE`
in another network-isolated container using disposable tmpfs. With zero
capabilities, the ownership setup failed. With only `CHOWN`, the fixture
could no longer traverse its newly reassigned private directory. This fixture
is outside the ten unit checks above.

## Linux unit job at `4e575142c`

**All 132 packages with tests passed.** The remaining 23 of the 155 selected
packages reported `[no test files]`. Go reported 3,056 passing top-level
invocations and 65 skipped, plus 10,605 passing subtests and 64 skipped.
M3 teardown runs twice for its two profiles. Counting each package and
top-level name once gives 2,857 passes and 58 skips.

The [unit results](evidence/s39-linux-unit-2026-12-14.txt) list every selected
package and every conditional skip. The workflow excludes `internal/checkpoint`,
`internal/hostruntime`, `internal/nodeclient` and the privileged
`TestInventoryRefuses/nested_mount` subtest. Explicitly excluded tests do
not emit skip events. Conditional skips include tests waiting for opt-in
fixtures and helper processes that run under another test. The additional
runs below leave those original outcomes intact.

Tests requiring systemd as PID 1, delegated cgroups, privileged network or
mount namespaces, loop devices or a mounted XFS volume remain outside
this disposable container run.

The separate inventory dump wrote 912 lines after the unit run. The same
container reported zero out-of-memory events. Three earlier attempts under
tighter resource limits failed. One ran out of temporary storage, a compiler
was killed in another, and a third lost the test process. The successful run
used a warmed build cache on a separate volume and a 2,560 MiB limit.

### Reproduce the unit selection

The unit fixtures use the
standard container capabilities for ownership changes and user switching.
The source archive and Go module cache stay read-only. Two anonymous
volumes hold a writable working copy and build cache. Both disappear with
the container. Relative to the hosted job this uses
ARM64, a 1,600 MiB temporary filesystem and one build package at a time.
The output includes each test event so skips remain visible.

```sh
set -eu
d=$(mktemp -d "$HOME/.s39.XXXXXXXX")
trap 'rm -rf "$d"' EXIT
umask 022
mkdir "$d/src"
git archive 4e575142c2b06f315d702c64c3f7bc6c4ce34c8d | tar -xf - -C "$d/src"
head -c16 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$d/machine-id"
image=golang@sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e
docker --context colima run --pull=never --rm --network none --read-only \
  --security-opt=no-new-privileges --cpus=2 --memory=2560m --pids-limit=384 \
  --mount "type=bind,src=$d/src,dst=/archive,readonly" \
  --mount "type=bind,src=$d/machine-id,dst=/etc/machine-id,readonly" \
  --mount "type=bind,src=$(go env GOMODCACHE),dst=/go/pkg/mod,readonly" \
  --volume /gocache --volume /src --tmpfs /tmp:rw,exec,nosuid,nodev,size=1600m,mode=1777 \
  --tmpfs /run:rw,noexec,nosuid,nodev,size=64m,mode=0755 \
  --tmpfs /root:rw,exec,nosuid,nodev,size=512m,mode=0700 --workdir /src \
  -e HOME=/root -e GOMAXPROCS=2 -e GOMEMLIMIT=800MiB -e GOFLAGS=-p=1 \
  -e GOPROXY=off -e GOCACHE=/gocache -e GOTOOLCHAIN=local "$image" bash -ec '
cp -R /archive/. /src/
go version
uname -srmo
grep -E "^(CapEff|CapBnd|NoNewPrivs):" /proc/self/status
bash scripts/ci/check-cpu-only.sh
all=$(go list ./...)
mapfile -t pkgs < <(grep -vE "/internal/(hostruntime|checkpoint|nodeclient)$" <<< "$all")
echo "unit packages=${#pkgs[@]}"
test "${#pkgs[@]}" -gt 0
status=0
go test -json -count=1 -timeout 45m -skip "^TestInventoryRefuses$/^nested_mount$" "${pkgs[@]}" || status=1
echo "End of unit selection, status $status"
HOSTPATH_INVENTORY=/tmp/inventory go test -count=1 -run "^TestHostPathInventoryDump$" -v ./internal/hostpath
test -s /tmp/inventory
wc -l /tmp/inventory
sha256sum /tmp/inventory
df -h /tmp /root /gocache
cat /sys/fs/cgroup/memory.events
exit "$status"
'
```

The first run used the bound read-only archive directly. Ten top-level
tests in `internal/soak`, `scripts/lab/faultclient`,
`scripts/lab/preview-hostile-client` and `scripts/lab/terminal-stress-client`
could not create fixture directories beside their source. A writable
working copy is required. The RAM canary also checks that the directory is
on a non-tmpfs filesystem. The rerun kept the full selection unchanged.

### Additional Linux fixtures

[Supplemental outcomes](evidence/s39-linux-unit-extras-2026-12-14.txt)
remain separate from the unit counts. Each rerun used a disposable container
with networking disabled and no privileged mode. Go 1.27.3 cross-compiled
the fixture binaries with `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c -trimpath`.

- **Database and recovery.** The configuration fault test and nine recovery
  tests passed against an isolated PostgreSQL 17.12 server with matching
  client tools, loopback SCRAM authentication and an ephemeral superuser.
  Eight recovery tests initially refused the 160 MiB temporary filesystem.
  An anonymous volume provided the required 1 GiB of free space. The server
  stopped and its volumes were removed with the container.
- **Installer.** Python 3.12.16 passed staging, service validation and
  independent plan review. The review refused the host-mounted verifier.
  Installing the identical binary as a single-link, owner-only executable
  (`0700`) in a private home directory satisfied the verifier checks.
- **Teardown and purge.** M3 teardown exported both synthetic installations.
  M5 exported all five scenarios during the first pass, then skipped the
  existing exports on the second. Both purge consumers passed against
  these fixture archives on the same tmpfs. The protected compressed record
  replay passed with private root-owned temporary storage. The D03 and M3
  account tests ran against disposable container account databases. Both
  M3 profiles also passed the device and process checks using the container
  overlay under `/var/tmp`.
- **Observer.** A private executable tmpfs at the expected observer path
  let the child process run its copied binary and verify UID and GID
  61002. The container had only `SETUID` and `SETGID` capabilities.
- **Compression.** The [nine Linux codec observations](evidence/s39-linux-codec-2026-12-14.json)
  follow the [measurement procedure](../compressed-publications-memory.md).
  Each scenario ran in its own process with one Go scheduler thread.
  Linux `wait4` recorded the process high-water mark in KiB. Sampled heap
  peaks are lower bounds. No capacity or quota decision follows from this run.

## Published checkpoint history after the service rename

The [historical lab procedure](../runbooks/m5-lab02-installed-transition.md)
continues to describe its pinned releases. The original fixture at
`5ea53017e` accepted the published store from the `209328d6` writer in
both installation profiles. Repeating the optional test at `4e575142c`
found two changes after the [rename](../design/rename-shapebox.md).

1. The stored transition evidence includes the old helper and node
   cgroup paths. The current [resource envelope](../../internal/hostruntime/resource_envelope.go)
   requires the new unit names. Both checkpoint history readers rejected
   the old evidence.
2. The historical test installed its profile under the old configuration
   root. The [workspace check](../../internal/serviceinstall/forwarding_runtime_linux.go)
   treats an absent profile at the current path as no installed workspace.
   Three adapters consequently returned success without inspecting the store.

The [paired test](../../internal/m3teardown/m5_published_store_linux_test.go)
at `9479f1a8b` supplies the profile at the active service path. It checks all
four recorded resource envelopes on decoded copies and leaves stored bytes
unchanged. All five readers and the plan must refuse the pre-rename store.
The current writer supplies a positive control for the same checks, plan and
apply. Tampering with the typed publication or removing the shutdown intent
still blocks the affected drains and plan. Both controls passed on both
installation profiles at `e84ecc836`. As a negative control, reverting only
the fixture path from `serviceinstall.TeardownConfigRoot` to `ConfigRoot`
in a disposable copy made the test fail on each profile. It caught the
three adapters and the plan accepting the old store. Product compatibility
rules remain unchanged.

The [sparse disk comparison](../../internal/hostruntime/reboot_inventory_restore_network_linux_test.go)
at `e84ecc836` streams SHA-256 input. The missing-publication subprocess
previously died while reading a whole guest disk under a 640 MiB limit.
It passed under the same limit after the change. A regression test compares
against the original byte-slice digest and checks missing and unreadable
inputs. The [focused outcomes](evidence/s39-linux-drain-2026-12-14.txt)
also cover four disposable installer tests, the reboot network inventory
and five lifecycle tests with the service installer test binary wired in.
All 11 top-level tests passed with zero cgroup out-of-memory events.

### Reproduce the paired test

Use the pinned Go image above and two independent source archives.
Build the historical writer using the [fixture source](../../internal/m3teardown/testdata/revs5-published-store/revs5_writer_linux_test.go.txt)
in the `209328d6` archive. Build the current writer and reader in the
`e84ecc836` archive. Use Go 1.27.3 with the offline module cache. The test
writes only in a fresh container, with no lab paths or host devices mounted.

```sh
set -eu
d=$(mktemp -d "$HOME/.s39-pair.XXXXXXXX")
trap 'rm -rf "$d"' EXIT
mkdir "$d/old" "$d/current" "$d/bin"
git archive 209328d6618d8d6483592f865946e9ef4307084a | tar -xf - -C "$d/old"
git archive e84ecc836307582b2cb9454ee3e902babe3358d7 | tar -xf - -C "$d/current"
cp "$d/current/internal/m3teardown/testdata/revs5-published-store/revs5_writer_linux_test.go.txt" \
   "$d/old/internal/hostruntime/revs5_writer_linux_test.go"
export GOPROXY=off GOMAXPROCS=2 GOOS=linux GOARCH=arm64 CGO_ENABLED=0
(cd "$d/old" && go test -c -trimpath -o "$d/bin/writer" ./internal/hostruntime)
(cd "$d/current" && go test -c -trimpath -o "$d/bin/current" ./internal/hostruntime)
(cd "$d/current" && go test -c -trimpath -o "$d/bin/reader" ./internal/m3teardown)
image=golang@sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e
docker --context colima run --pull=never --rm --network none \
  --security-opt=no-new-privileges --cpus=1 --memory=640m --pids-limit=64 \
  --mount "type=bind,src=$d/bin,dst=/fixtures,readonly" \
  --tmpfs /tmp:rw,exec,nosuid,nodev,size=440m,mode=0755 --workdir /tmp \
  -e TMPDIR=/tmp/w -e HOME=/root -e GOMAXPROCS=1 "$image" bash -ec '
head -c16 /dev/urandom | od -An -tx1 | tr -d " \n" > /etc/machine-id
mkdir -m 700 /tmp/w /tmp/s5 /tmp/current
REVS5_STORE_OUT=/tmp/s5 REVS5_WRITER_GID=61002 \
  /fixtures/writer -test.run "^TestRevS5PublishedStoreWriter$" -test.v -test.count=1
SHAPEBOX_PUBLISHED_DRAIN_OUT=/tmp/current setpriv --regid=61002 --clear-groups \
  /fixtures/current -test.run "^TestPublishedTransitionDrainWriter$" -test.v -test.count=1
mv /tmp/current/workspace /tmp/current/root/fleet/77777777777777777777777777777777
SHAPEBOX_R4_PUBLISHED_STORE=/tmp/current AGENTS_CLOUD_R4_S5_PUBLISHED_STORE=/tmp/s5 \
  /fixtures/reader -test.v -test.count=1 -test.run "^TestR4DrainsOnPublishedStores$"
'
```

### Reproduce the 11 focused tests

```sh
set -eu
d=$(mktemp -d "$HOME/.s39-extras.XXXXXXXX")
trap 'rm -rf "$d"' EXIT
umask 022
mkdir "$d/src" "$d/bin"
revision=e84ecc836307582b2cb9454ee3e902babe3358d7
echo "$revision"
git archive "$revision" | tar -xf - -C "$d/src"
cd "$d/src"
export GOPROXY=off GOMAXPROCS=2 GOOS=linux GOARCH=arm64 CGO_ENABLED=0
for pkg in serviceinstall hostruntime; do go test -c -trimpath -o "$d/bin/$pkg" "./internal/$pkg"; done
image=golang@sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e
docker \
  --context colima run \
  --pull=never \
  --rm \
  --network none \
  --security-opt=no-new-privileges \
  --cpus=1 \
  --memory=640m \
  --pids-limit=128 \
  --mount "type=bind,src=$d/bin,dst=/fixtures,readonly" \
  --tmpfs /tmp:rw,exec,nosuid,nodev,size=420m,mode=0755 \
  --workdir /tmp \
  -e TMPDIR=/tmp/w -e HOME=/root -e GOMAXPROCS=1 "$image" bash -ec '
head -c16 /dev/urandom | od -An -tx1 | tr -d " \n" > /etc/machine-id
mkdir -m 700 /tmp/w
sha256sum /fixtures/*
status=0
SHAPEBOX_SERVICEINSTALL_ROOT_TEST=disposable-container /fixtures/serviceinstall \
  -test.run "^TestRetirementPolicy(InstallerNoWiderThanHelper|ApplyReadBackOnHost|ReplayOnHost|LegacyReplayOnHost)$" -test.v -test.count=1 || status=1
SHAPEBOX_DRAIN_TEST_BINARY=/fixtures/serviceinstall /fixtures/hostruntime \
  -test.run "^Test(RestoreFileDigest|RebootInventoryRestoreNetworkRealRoot|OrdinaryCleanupProtectedRemoval|DrainFleetWithOrdinaryAndTransitionCleanedOwners|SettledSuspendOwnerDrain|PublishedTransitionLifecycleDrain|PublishedTransitionDrainBesideSettledAbort)$" -test.v -test.count=1 || status=1
cat /sys/fs/cgroup/memory.events
exit "$status"
'
```

## Nodeclient default suite at `f9ca39ff0`

The [Linux ARM64 results](evidence/s39-linux-nodeclient-2026-12-14.txt)
show 446 top-level passes and one skip. The
[retention crash helper](../../internal/nodeclient/publication_journal_retention_crash_test.go)
skips a direct invocation. Its parent test ran the helper in subprocesses
and verified the expected process death. The suite also recorded
1,156 passing subtests. No integration tags were set. The optional
[S3 storage-full test](s39-linux-storage-full-2026-12-14.md) passed separately.

This run used the workflow's 110-minute test timeout. To fit alongside
other container workloads, Go 1.27.3 on macOS built a Linux test binary
from a clean archive. The test binary ran against that archive in a
network-isolated Linux container with a private writable `/run`.

```sh
set -eu
d=$(mktemp -d "$HOME/.s39-nodeclient.XXXXXXXX")
trap 'rm -rf "$d"' EXIT
mkdir "$d/src" "$d/bin"
revision=$(git rev-parse f9ca39ff0)
echo "$revision"
git archive "$revision" | tar -xf - -C "$d/src"
cd "$d/src"
go version
GOPROXY=off GOMAXPROCS=2 GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c -trimpath -o "$d/bin/client" ./internal/nodeclient
image=golang@sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e
docker \
  --context colima run \
  --pull=never \
  --rm \
  --network none \
  --read-only \
  --security-opt=no-new-privileges \
  --cpus=2 \
  --memory=768m \
  --pids-limit=128 \
  --mount "type=bind,src=$d/bin,dst=/fixtures,readonly" \
  --mount "type=bind,src=$d/src,dst=/src,readonly" \
  --workdir /src/internal/nodeclient \
  --tmpfs /tmp:rw,exec,nosuid,nodev,size=480m,mode=1777 \
  --tmpfs /run:rw,noexec,nosuid,nodev,size=32m,mode=0755 \
  -e GOMAXPROCS=2 -e GOMEMLIMIT=420MiB "$image" bash -ec '
cd /src
bash scripts/ci/check-cpu-only.sh
cd internal/nodeclient
uname -srmo
grep -E "^(CapEff|CapBnd|NoNewPrivs):" /proc/self/status
sha256sum /fixtures/client
status=0
/fixtures/client -test.v -test.count=1 -test.timeout=110m || status=1
cat /sys/fs/cgroup/memory.events
exit "$status"
'
```

## Checkpoint default suite at `032ed1285`

The [Linux checkpoint run](evidence/s39-linux-checkpoint-2026-12-14.txt)
recorded 127 top-level passes and 429 passing subtests.
Two child helpers skipped direct invocation. Their process-death and
ownership tests ran them separately. Both inode identity tests also passed
on the private disk volume after the tmpfs run.

The [durability matrix](../../internal/checkpoint/durable_fault_linux_test.go)
reported zero violations. The publish step returned `ErrRecoveryRequired`
on 10 retries. The
[recovery contract](checkpoint-fsync-powerloss-injection-2026-11-18.md)
requires refusal when a durable provenance record prevents reuse of an
unpublished generation. Counts are summed by step. A state may appear in
more than one step. The retry row repeats the
[focused retry cases](ckp03-retry-faults-2026-12-14.md). The modeled
power losses and injected errors leave installed host recovery, physical
power interruptions and real storage faults unverified.

| Path | Steps | Modeled power-loss states | I/O injections | States after injection or replay |
| --- | ---: | ---: | ---: | ---: |
| Ordinary | 7 | 397 | 143 | 4,503 |
| Retry | 6 | 245 | 99 | 1,264 |
| Transition | 5 | 216 | 90 | 1,185 |
| Terminal | 1 | 95 | 52 | 799 |
| Total | 19 | 953 | 384 | 7,751 |

### Reproduce the checkpoint job

Use the Linux unit container recipe above with archive
`032ed1285259ed268a7bb78941f990a8e714f107`. Replace the `/root` tmpfs
with `--volume /root`, set `chmod 0700 /root` inside the container before
testing, and add the following Docker arguments.

```text
--tmpfs /checkpoint-ci:rw,nosuid,nodev,size=2g,mode=0700,uid=0,gid=0
-e SHAPEBOX_CHECKPOINT_TEST_PARENT=/checkpoint-ci
```

Inside the container, replace everything after the CPU-only check with
the following commands. The second test invocation clears the parent
override so the recorder uses the private home volume.

```sh
test "$(stat -f -c %T "$SHAPEBOX_CHECKPOINT_TEST_PARENT")" = tmpfs
test "$(stat -c "%a:%u:%g" "$SHAPEBOX_CHECKPOINT_TEST_PARENT")" = 700:0:0
status=0
go test -json -count=1 -timeout 50m ./internal/checkpoint || status=1
echo "end of full checkpoint default test selection, status $status"
SHAPEBOX_CHECKPOINT_TEST_PARENT="" go test -count=1 -timeout 2m -v -run "^TestDFRecorder(PinsMaterialisedInodes|RefusesUnpinnedIdentity)$" ./internal/checkpoint || status=1
exit "$status"
```

## Collection and upgrade recheck

At `f8b150d96`, a clean export passed 62 Linux ARM64 runtime checks, the
host path inventory and all ten helper, guest and outbox checks. The
privileged transition test again skipped. The runtime binary ran under
Docker init. The first container limited memory to 1,450 MiB and the
inventory process was killed. The complete rerun with 2,560 MiB,
`GOMEMLIMIT=800MiB` and `GOFLAGS=-p=1` passed the inventory in 41.42
seconds. The rerun recorded zero cgroup OOM events. Both used the
offline Go image above, a read-only source tree and no Linux capabilities.

## Transfer interruption and power loss

On `db242e15f`, the Linux ARM64 hostruntime binary passed
`TestHostruntimeTransferProcessDeathAtEveryDurableOperation` across 26
sequences without stride sampling. It exercised 1,867 forced child exits.
34 replays refused with an expected recovery requirement. Successful
replays required two matching lookups. The separate
`TestHostruntimeTransferPowerLossAtEveryDurableBoundary` matrix covered
6,856 simulated power-loss states across 31 sequences with zero reported
violations. These totals exclude the I/O injection matrix.

The run used Go 1.27.3, a synthetic machine ID, private temporary
filesystems, Docker init, network disabled and a read-only container root.
The serviceinstall test binary was supplied for drain fixtures. Results
apply to these two tests only. They do not prove physical power-loss
recovery or qualify the ARM64 environment for installed workloads.

## Whole-package timeouts

The isolated ARM64 package attempts at `431085c65` and `db242e15f`
both exhausted their 90-minute package budgets during the
`transition-repair` I/O matrix. Neither container reported a cgroup
OOM or OOM kill. The first run also failed
`TestDelegatedCgroupIncarnationChangesGeneration` because its live
fixture required amd64. That case passed on `db242e15f` and
`f6ca55a9e`. No complete hostruntime suite pass is claimed.

The separate native macOS race selection at `5092dc4ba` passed 126
packages. It excluded hostruntime, checkpoint, nodeclient and the
Linux nested mount test. Later transition changes need their own checks.

## Split Linux coverage

At `f6ca55a9e` the [Linux ARM64 selection](evidence/s39-linux-selection-2026-12-14.txt)
had **1,435 distinct top-level passes and 42 skips** outside the two
long transfer matrices. The skipped cases include 23 child entry points
and 19 cases requiring another architecture, kernel support or an
explicit fixture. Nested skips are outside these counts. There was no
whole-package pass. A repeated name counts once.

The [group checker](../../scripts/ci/hostruntime-chunks.sh) at `f1ce3ec60`
mapped all 1,479 names from the compiled binary, including two fuzz
targets. Linux and macOS produced the same total. This checks partition
membership only. Five [runner tests](../../scripts/ci/test_hostruntime_chunks.py)
also checked the flags and refusals for incomplete samples, duplicate
names, missing matrices and selector overrides.

The first selection ran up to the I/O matrix. It was stopped deliberately
when it reached a sequence already completed separately. The later
selection ran the cases after the I/O matrix. Its additional checkpoint,
reboot and qualification runs overlapped and are excluded from the count.
The simulation of sudden power loss reported no violations in 6,856
states across 31 sequences. The two transition repair cases reported
1,000 and 1,014 I/O injections respectively with no failing or missed
injections. These are individual sequence results.

A separate network-disabled Noble container with all capabilities
dropped, a private executable tmpfs under `/root`, Python 3.12.3 and
mke2fs 1.47.0 passed the release smoke profile and regular-file ext4
fixture skipped in the Go image. It also ran the validation formula
comparison paused in the first selection. All three are included above.
The ext4 image was never mounted.

## Process death and recovery outcomes

At `f6ca55a9e` all three Linux ARM64 groups for
[TestHostruntimeTransferProcessDeathAtEveryDurableOperation](../../internal/hostruntime/durable_transfer_death_linux_test.go)
passed. The [sequence totals](evidence/s39-linux-faults-2026-12-14.txt)
cover 26 distinct cases and 1,867 child deaths. The fixture checks that
the child reached each operation and died by SIGKILL. Of these replays,
34 returned an expected recovery-required refusal. The other 1,833
completed and returned matching digests on two lookups. No sequence
was sampled. These were isolated processes in a disposable container.
The test did not interrupt a physical host.

## Machine ledger mutation checks

At `6630b9f62`, 126 macOS race-test packages passed and
`internal/machines` failed. Two examples in the
[transition ledger guard](../../internal/machines/multi_generation_guards_test.go)
still matched the old return syntax after `ca7bd2f71`. They stopped
before exercising the guard. At `3b886ee24`, all 78 top-level package
tests passed under the race detector. Both examples again exercised
the intended guard and rejected signing without a ledger entry and
creating the missing entry during lookup. No production code changed
in that correction.

## I/O failures during durable transfers

The [retained results](evidence/s39-linux-faults-2026-12-14.txt) at
`f6ca55a9e` contain exactly one summary for each of the 31 sequences
in the separate power-loss run. Across 10,158 injections the fixture
evaluated 3,588,908 simulated power-loss states. It reported zero
failures, tolerated injections or missed injections. It refused 1,011
retries as expected. The separate 6,856 states above are excluded.

The first selection finished the four `io-a` sequences before it was
stopped during duplicate work. A separate `io-a` run passed in 2,547.43 seconds.
All four injection summaries matched the original rows. The totals
include each row once.
The second selection passed `io-b` through `io-d` before it was stopped
during the repeated `io-e` run. Separate selections passed `io-e` through
`io-rest`. The [timing report](s39-linux-timing-2026-12-14.md) identifies
which durations are available. These results cover simulated faults
on Linux ARM64. A whole-package pass and physical power cuts remain
outside this evidence.

## Clean regression runs

At `913860358`, 127 packages passed the macOS race selection. It excluded
hostruntime, checkpoint, nodeclient and the privileged nested mount case.
At `a21a73155`, all 354 Node tests in 24 files passed without skips after
the dashboard signals fixture was updated for the renderer arguments.
The Python staging check caught the outdated snapshot adapter digest.
At `35249dd95`, all three staging tests passed under both local Python
interpreters, including rejection of either mismatched adapter before
writing the output directory.

## Optional transfer sequences

At `df127ec991a6092aa9e81771286872eea2076e75` both Linux ARM64 matrix
parents passed with exactly eight named children each. The private
network-disabled fixture used Go 1.27.3 and copied 228 fixture disks
because reflinks were unavailable. There were zero violations, failing
injections or missed injections. In 18 publication abort cases the first
attempt succeeded despite the injected error. The fixture still checked
that the returned digest matched a subsequent lookup. These opt-in sequences
are separate from the 31 default I/O cases above.

| Sequence | Plain power-loss states | Injections | States during injections | Retries refused | Tolerated |
| --- | ---: | ---: | ---: | ---: | ---: |
| smoke-run | 19 | 41 | 1128 | 20 | 0 |
| smoke-fence | 10 | 16 | 194 | 13 | 0 |
| persistent-delete | 19 | 35 | 836 | 14 | 0 |
| persistent-shutdown | 32 | 58 | 1793 | 37 | 0 |
| publication-allocation | 20 | 64 | 1916 | 0 | 0 |
| publication-seal | 15 | 47 | 668 | 0 | 0 |
| publication-abort | 25 | 58 | 1602 | 14 | 18 |
| snapshot-restore | 48 | 113 | 7750 | 0 | 0 |
| Total | 188 | 432 | 15887 | 98 | 18 |

For the [durable transfer tests](../../internal/hostruntime/durable_transfer_fault_linux_test.go)
use the same isolated Linux fixture as above. Apply this selection only
to the optional run. Keep both variables unset for default CI jobs.

```sh
SHAPEBOX_HJ_SEQUENCES=smoke-run,smoke-fence,persistent-delete,persistent-shutdown,publication-allocation,publication-seal,publication-abort,snapshot-restore \
SHAPEBOX_HJ_STRIDE=1 go test -count=1 -timeout=120m -v \
  -run '^TestHostruntimeTransfer(PowerLoss|IOErrorInjection)AtEveryDurableBoundary$' ./internal/hostruntime
```

## Installer baseline comparison

Python 3.12.13 at `35249dd95` met CI policy with 219 selected files
of 227 tracked, 2,961 tests, 72 skips, two listed failures and no retries.
The seven archived files and root-only APT fixture were excluded.
Both listed M3 and M5 tests passed unchanged in a clean archive at
`56f4fd5da`, the parent of the R8 rename. The installer scripts and
their tests are byte-identical between that parent and `df127ec99`.
The original tests look for the old control-plane unit filename and
service release root. The current unit and release root use Shapebox
names. No baseline or policy changed.

## Publication abort and final accounting

A diagnostic run logged the 18 tolerated errors. All occurred during the
last five operations, after the [receipt write](../../internal/hostruntime/publication_import_abort.go).
The [idle check](../../internal/hostruntime/fleet.go) reads the fleet
entry and its directory, then reads the closing record, receipt and abort
directory. Each file sync had four fault cases and each directory sync
had three. Failure during these reads leaves idle lock release unconfirmed.
The abort receipt is already durable at that point.

A [new test](../../internal/hostruntime/publication_abort_fault_linux_test.go)
checks the final five operations and the preceding receipt directory sync.
It requires every earlier injected error to prevent immediate success.
All three repetitions passed on Linux ARM64 using `df127ec99` plus this
test. Each repetition exercised all 58 injections. The fixture has a
routed owner without a materialized import. It cannot establish physical
disk removal.

## Source and packaging checks

Both vet modes passed on macOS at `df127ec99` with 24 runtime source
tests and the host path guard. On Linux ARM64, 62 runtime tests, the
host path guard, three local helper tests, three guest protocol tests
and four outbox checks passed. The privileged real-boot case skipped.

At `5e4dfff6c`, the [packaging test](../../internal/releasebuild/packaging_test.go)
required each relay flag exactly once. It rejected eleven malformed
variants and accepted the original and a reordered control. The separate
[APT fixture](s39-local-apt-2026-12-14.md) passed twice on Noble ARM64.
