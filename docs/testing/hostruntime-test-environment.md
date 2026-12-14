# hostruntime test environment

`internal/hostruntime` tests exercise the helper's protected storage, journals and network transactions against real Linux file-system semantics. They run anywhere Go runs, but only in an environment that provides the properties below. Otherwise whole fixture families fail with errors that look like product defects.

On Linux, the package's `TestMain` (`internal/hostruntime/testenv_linux_test.go`) checks these preconditions before any test runs. If one is missing, it prints each one by name and exits with status 2. A run that selects tests with `-run` (or lists them with `-list`) gets the same report as a warning and continues, because the selected tests may need none of them: the source guards, such as `go test -run '^TestOwnerLock' ./internal/hostruntime`, run anywhere. Status 2 never stands for a test failure; failing tests exit 1 as usual. Fixtures that need root skip, with the reason, when the run is not root.

## Pinned Linux fixture check

For [TST-005](../security/findings-register.md#tst-005), use the
[CI job definitions](../../.github/workflows/ci.yml) for the regular unit,
checkpoint, nodeclient, source guard and PostgreSQL jobs. Reproduce each job
separately, with its own [selection and service settings](../ci.md).
Historical non-root and root failure counts are never allowances. A failed
test, timeout, resource kill or missing precondition requires investigation.

For the Linux-specific families below, run the supplemental
[offline check](../../scripts/ci/linux-fixture-check.sh) from the repository
root. It tests the selected commit, ignoring uncommitted edits. Use a trusted
checkout, Docker with cgroup v2, the cached CI Go image, and a populated
Go module cache in `GOMODCACHE` or `$HOME/go/pkg/mod`. No host binds,
network, image pull or privileged mode are used.

```sh
scripts/ci/linux-fixture-check.sh HEAD
```

The script pins the Go 1.27.3 image by digest and checks the source modules
against `go.sum`. It runs UID 0 with an init process, two CPUs,
`GOMAXPROCS=2`, `-p 1`, 3 GiB memory, a 1 GiB executable private tmpfs
for `HOME` and `TMPDIR`, a separate writable `/run`, and a disk-backed
build cache. Keep the compiler cache off the fixture tmpfs. The container
gets a fresh machine ID. Only CHOWN, DAC_OVERRIDE, DAC_READ_SEARCH, FOWNER
and SETGID are retained for protected artifacts, journal linking and the
service group subprocess. These capabilities apply only to this check.

Every selected top-level test must pass. The script rejects a missing pass,
a hostruntime precondition warning, a missing unsupported-reflink branch
or a cgroup OOM kill. Read the [verification record](../reports/tst-005-pinned-2026-12-14.md)
for the exact scope, architecture limits and separate kernel requirements.
Use the [chunk runner](../../scripts/ci/README.md#hostruntime-chunkssh)
for full hostruntime scheduling. This check does not replace any job.

## Root run (full coverage)

Use a disposable container or VM; the lab and the Mac's Colima use `--privileged`. Root fixtures write root-owned paths such as `/run/shapebox-helper-network.lock` and build protected namespaces that must be owned by uid 0.

```sh
docker run --rm -it --init --privileged \
  --tmpfs /root:rw,exec,size=900m \
  -v agents-cloud-gocache:/gocache -e GOCACHE=/gocache \
  -v "$PWD":/src -w /src golang:1.27.3 sh -c '
    head -c16 /dev/urandom | od -An -tx1 | tr -d " \n" > /etc/machine-id
    mkdir -p /root/tmp
    unset GOTMPDIR
    TMPDIR=/root/tmp go test -count=1 ./internal/hostruntime'
```

| Precondition | Why | Symptom without it |
| --- | --- | --- |
| A **tmpfs `/root`** mounted **with `exec`** (`--tmpfs /root:rw,exec,size=900m`), and `TMPDIR=/root/tmp` | Fixtures are created in two places. `t.TempDir()` uses `TMPDIR`. The checkpoint projection, backend, cleanup, disposal and qualification-provenance fixtures use `os.MkdirTemp($HOME, …)`, and root's `HOME` is `/root`. `SHAPEBOX_CHECKPOINT_TEST_PARENT` overrides that for every fixture except qualification provenance. Both places must follow [the fixture directory rules](#fixture-directories-protected-ancestry-and-o_tmpfile); only the `t.TempDir()` place needs `O_TMPFILE`. tmpfs supports `O_TMPFILE`, and `/root` (mode 0700, root-owned) gives every ancestor the protected shape. Some fixtures run programs from these directories. | `checkpoint store requires exact protected artifacts`, `smoke recovery required`, `O_TMPFILE` errors, or `fork/exec … permission denied` with `noexec` |
| **`GOTMPDIR` unset** | With the pinned Go 1.27.3, `t.TempDir()` creates its directory under `GOTMPDIR` when it is set (`os.MkdirTemp(os.Getenv("GOTMPDIR"), …)`), not under `TMPDIR`. A `GOTMPDIR` on the container's overlayfs puts every fixture there. | Same as an overlayfs `TMPDIR`, even though `TMPDIR` is correct |
| **`GOCACHE` on disk** (a volume, not tmpfs) | The build cache for this package and its dependencies is large. On tmpfs it competes with the 900m `/root` and with the compiler for the VM's memory. | Compiler OOM kills, or tmpfs `no space left on device` |
| **`/etc/machine-id`** present: 32 lowercase hex digits | Host generation fixtures read it the same way `ObserveHostGeneration` does on a node. Container images usually have none. | `open /etc/machine-id: no such file or directory` in `TestObserveHostGenerationStable`, `TestDelegatedCgroupIncarnationChangesGeneration` and `TestCandidateGenerationCaptureIncludesConfiguredShape` |

For focused work, build the test binary once (`go test -c -o /src/ht.test ./internal/hostruntime`) and run it from `internal/hostruntime` with the same environment. The power-loss and I/O fault matrices dominate a whole-package run. On the Mac's Colima VM (arm64, 6 CPUs, 4 GiB), `TestHostruntimeTransferIOErrorInjectionAtEveryDurableBoundary` alone runs for more than 30 minutes, so a default `-timeout` of 10m, or even 50m, is not enough. Use `-test.timeout=120m`, or `-test.skip 'TestHostruntimeTransfer(IOErrorInjection|PowerLoss)AtEveryDurableBoundary'` when you are not working on the transfer journal. To run the whole package in 60-minute lanes, such as on the lab-host runner, use the groups of [`scripts/ci/hostruntime-chunks.sh`](../../scripts/ci/README.md).

### Fixture directories: protected ancestry and O_TMPFILE

`TestMain` checks every directory fixtures are created under: `GOTMPDIR` (when set), `TMPDIR`, `SHAPEBOX_CHECKPOINT_TEST_PARENT` (when set) and `HOME`. Each must be writable, mounted with `exec`, and have protected ancestry (rule 1). Only the `t.TempDir()` parents, `GOTMPDIR` and `TMPDIR`, also need `O_TMPFILE` (rule 2). Two independent rules make an ordinary container `/tmp` unusable:

1. **Protected ancestry.** `checkpoint.Open` opens every component of a store root with `O_NOFOLLOW`. It refuses a component that is not owned by root or the test user, or that has a group or other write bit. The protected profile namespace (`trusted`) applies the same rule and also requires uid 0. A default `/tmp` has mode `01777`, so every store under `t.TempDir()` is refused.
2. **`O_TMPFILE`.** The host journals (`writeRebootJournalWithHook`) and the publication import allocation publish files through an anonymous `O_TMPFILE` inode and `linkat(AT_EMPTY_PATH)`. overlayfs refuses `O_TMPFILE` with `EOPNOTSUPP`; this was observed on Colima's 6.8 kernel. tmpfs, ext4 and XFS support it. The fixtures that reach these paths are created under `t.TempDir()`; for example, `TestRebootJournalPublicationIsExclusiveAndCanonical` fails with `operation not supported` when `TMPDIR` is a `0700` directory on overlayfs. The `HOME` and `SHAPEBOX_CHECKPOINT_TEST_PARENT` fixtures do not use `O_TMPFILE`. A root run of every test that reaches them, with `HOME` on overlayfs (mode `0700`, `exec`), gave the same results as on tmpfs: only the reflink failures below. So `TestMain` does not require `O_TMPFILE` there. With `HOME` on a `noexec` mount, 23 of those tests fail: `fork/exec … permission denied`, or `root-owned protected namespace required`; all 23 pass on the same overlayfs with `exec`. That is why `exec` is checked everywhere.

#### The misleading `ErrRecoveryRequired`

A store refused under rule 1 returns `checkpoint.ErrRecoveryRequired`, whose text is **"checkpoint store requires exact protected artifacts"**. Many helper-level fixtures surface the same refusal as `hostruntime.ErrRecoveryRequired` ("smoke recovery required"). A root run of the base package with the default container `/tmp` failed 112 top-level tests: 180 failure lines read "checkpoint store requires exact protected artifacts", 94 read "smoke recovery required" and 49 read "operation not supported". On a node, both mean that the on-disk evidence is not exact and that an operator must recover. In a test they only mean that the test directory sits under a group- or world-writable or foreign-owned ancestor. Nothing in the message names the directory, so the failure reads like a product regression in the checkpoint store, the transition projection or qualification provenance.

The two rules have different causes. A default `/tmp` (overlayfs, `01777`) breaks both of them. A `0700` directory on overlayfs passes rule 1 but still fails rule 2. A `01777` tmpfs `/tmp`, such as `--tmpfs /tmp`, passes rule 2 but still fails rule 1. That last case is why moving `/tmp` to tmpfs alone does not help.

`TestMain` now reports each rule separately, naming the variable, the directory, the offending ancestor and its mode, or the file-system type:

```text
hostruntime tests: the test environment does not meet 2 precondition(s); see docs/testing/hostruntime-test-environment.md
  - TMPDIR=/tmp: /tmp has mode 01777, which is group- or other-writable. Protected fixtures refuse it with checkpoint.ErrRecoveryRequired ("checkpoint store requires exact protected artifacts"); use a directory whose every ancestor is writable only by its owner, such as a tmpfs /root with TMPDIR=/root/tmp
  - TMPDIR=/tmp: the overlayfs filesystem does not support O_TMPFILE (operation not supported). …
```

A `-run` selection only prints this as a **warning** and then runs. A reviewer who skims past it will read the failures as a regression. Before you classify a hostruntime failure, check the top of the log for `hostruntime tests: warning`. If it names `TMPDIR`, the run says nothing about the code.

#### Lab-host runner (root, not privileged, `--tmpfs /tmp`)

The guarded lab-host runner starts `golang:1.27.3` as root without `--privileged`. It mounts `--tmpfs /tmp:exec` (mode `01777`) and does not mount a tmpfs `/root`. It therefore falls under the last case above: `TMPDIR=/tmp` breaks rule 1. `/root/tmp` there sits on the image's overlayfs, not on tmpfs. To meet both rules, remove the group and other write bits from the tmpfs (this changes only the container's own `/tmp`) and use a private directory on it:

```sh
head -c16 /dev/urandom | od -An -tx1 | tr -d ' \n' > /etc/machine-id
unset GOTMPDIR
chmod 755 /tmp && mkdir -m 700 /tmp/w
go test -c -o /tmp/ht.test ./internal/hostruntime && cd internal/hostruntime
TMPDIR=/tmp/w /tmp/ht.test -test.count=1 -test.timeout 120m -test.run '…'
```

`HOME` stays `/root`, which is `0700` on overlayfs. That is enough for the `HOME` fixtures (see rule 2).

On 2026-11-23 this was checked on the frozen M5 candidate REV_S3 (`3cadf7d1`), with one test binary run two ways:

| Selection | `TMPDIR=/tmp/w` (recipe above) | `TMPDIR=/tmp` (`01777`) |
| --- | --- | --- |
| `TestAssembleTransitionEvidence*` (3), `TestTransition*Shutdown*` (3) | all pass | all 6 fail: `smoke recovery required`, `typed disk projection checkpoint store requires exact protected artifacts` |
| `TestHostruntimeTransferPowerLossAtEveryDurableBoundary` | pass (38 s) | fail, same messages (transition, chain2 and ordinary transfer families) |
| `TestHostruntimeTransferProcessDeathAtEveryDurableOperation` | pass (3768 s with 8 CPUs) | fail, same messages |

A review of #598 reported the same failures with the default `TMPDIR=/tmp`. It reported the three Shutdown tests and the PowerLoss and ProcessDeath matrices on both `3cadf7d1` and `c28cb609`, with the same 36 failures on both, and the Assemble tests on `3cadf7d1`. The `TMPDIR=/tmp` run above has 36 `--- FAIL` lines for those 5 tests (the 5 tests and 31 subtests), and 17 for the Assemble tests (3 tests, 14 subtests): 53 in all. On Colima (one unprivileged container with `--tmpfs /root:exec` and `TMPDIR=/root/tmp`), the Assemble and Shutdown tests that exist at each commit pass: 4 at `49a1a075` (REV_S2), 5 at `c28cb609`, and all 6 at `f93e0dc7` and `aa73e139` (the #587 heads) and at `3cadf7d1`. With `TMPDIR=/tmp` they fail at every one of those commits.

## Non-root run

A non-root run covers everything except the root-only fixtures. It needs the same `machine-id` and `exec` properties for both `TMPDIR` and `HOME`, and `O_TMPFILE` for `TMPDIR`. Protected ancestry also applies, but a directory owned by the test user is accepted. `nobody`'s home is `/nonexistent`, so set `HOME` too. For example, as root on a `--tmpfs /tmp:exec` container, before switching user:

```sh
mkdir -p /tmp/w/tmp && chown nobody /tmp/w /tmp/w/tmp
chmod 755 /tmp /tmp/w && chmod 700 /tmp/w/tmp
su nobody -s /bin/sh -c 'TMPDIR=/tmp/w/tmp HOME=/tmp/w ./ht.test'
```

Root-only fixtures call `requireRoot` (or `requirePoolTransactionLock` or `requireRootOwnedNamespace`) and skip with the reason:

- **Persistent network transactions:** `Setup` takes `/run/shapebox-helper-network.lock`. This covers the `TestRestoreNetwork*` family, `TestPersistentNetwork*`, `TestPool{TransactionLock,Ambiguous,Identity}*` and `TestQualificationKernelInventoryRejectsMetadataFreeResidue`. It also covers `TestPersistentNetworkUncertainClaimBlocksReuse`, whose expected refusal would otherwise pass for the wrong reason: the lock's permission error.
- **Collected checkpoint history and drain metadata:** read through the uid-0 protected namespace (`checkpointDrainFixture`, `TestCheckpointDrainMetadataMaximumExpectedInventory`).
- Several older root fixtures already skip on their own (`protected checkpoint fixtures require Linux root`, and similar).

## Fixture PIDs

### Running a compiled test binary in Docker

Use `docker run --init` so the test binary runs with a PID greater than 1.
Alpine's `sh -c` can replace itself with the last command, so even a shell
that prepares the workspace can leave the binary running as PID 1.
The [process identity reader](../../internal/hostruntime/persistent_ownership_linux.go)
rejects PID 1. In a cleaned-owner fixture the
[disposal executor](../../internal/hostruntime/ordinary_resume_disposal_pins_linux.go)
checks its own identity before collection starts.

On 14 December 2026, the same Linux ARM64 binary from `b380ca497` ran
`TestRebootCollectionRemovesCleanedOwner` twice on Colima. Both runs used
`alpine:3`, a read-only container with no network or host mounts,
`--cap-add DAC_READ_SEARCH`, a protected executable tmpfs at `/root`,
`HOME=/root` and `TMPDIR=/root/tmp`. Only the init option changed.

| Docker option | Cleaned owner first | Peer retired first |
| --- | --- | --- |
| Default PID 1 entrypoint | `disposal prepare smoke recovery required` | `disposal prepare smoke recovery required` |
| `--init` | Passed | Passed |

### PIDs recorded in fixture data

Executors prove that a recorded process (an exited runtime, a historical helper, a launched Firecracker process) is gone by reading `/proc/<pid>` (`ownershipProcess`). Any live occupant of that PID, even an unrelated one, is a refusal with `ErrRecoveryRequired`. Fixtures therefore record PIDs above `PID_MAX_LIMIT` (4194304 on 64-bit Linux), such as 2000000100. `kernel.pid_max` can never exceed that limit, so the kernel never assigns such a PID in any namespace.

Fixtures used to record small PIDs (100, 101, 123, 234, 300, 999, and others). In a fresh container PID namespace a toolchain process or one of the test binary's own threads can hold such a PID, and the transition, ordinary-recovery, cleanup and inventory fixtures then failed intermittently with `smoke recovery required` (or as power-loss and death-matrix violations). `TestFixturePIDsCannotBeLive` (`internal/hostruntime/fixture_pid_guard_test.go`) fails on any integer literal at or below the limit that a test assigns to a PID, apart from a short list of values that are never looked up in `/proc`.

`internal/hostruntime/testdata/run-with-pinned-pids.sh` reproduces the old flake deterministically. As root, it pins a live process on every PID from 2 to 1100 and on 999981, 999991 and 999994 in a fresh PID namespace, then runs the command:

```sh
cd internal/hostruntime
testdata/run-with-pinned-pids.sh -- /src/ht.test -test.skip 'TestHostruntimeTransfer(IOErrorInjection|PowerLoss)AtEveryDurableBoundary|TestHostruntimeTransferProcessDeathAtEveryDurableOperation' -test.timeout 120m
```

Require a passing run and review [environment-specific outcomes](#expected-environment-failures).

## Cold fixtures without reflink

The product clones cold-recovery disks with `FICLONE` (`checkpointColdDiskClone`, always `unix.IoctlFileClone`) and refuses where the filesystem cannot reflink; it never byte-copies. Test workspaces usually cannot reflink: tmpfs, and ext4 under Docker's overlayfs on the lab host, refuse with `operation not supported` (`EOPNOTSUPP`), and a clone across filesystems fails with `EXDEV`. So `TestMain` installs a fixture fallback (`internal/hostruntime/checkpoint_cold_reflink_fallback_linux_test.go`) before any test runs: a clone that fails with `EOPNOTSUPP`, `EXDEV` or `ENOTTY` is served by a byte copy, and any other result is returned unchanged. Where `FICLONE` works, the fixtures still reflink. When the fallback copied anything, the run ends with `hostruntime tests: FICLONE is unsupported in the test workspace; cold fixtures byte-copied N disk(s)`.

Two tests keep the product rule visible. `TestCheckpointColdFixtureFallbackBranches` drives the fallback with a scripted clone: success and every other errno are never followed by a copy. `TestCheckpointColdProductCloneRequiresReflink` probes `FICLONE` in the fixture workspace and runs cold disk preparation with the product seam: without reflink it must refuse with the unsupported-reflink errno, and the fallback must copy both disks; with reflink it must succeed and the fallback must copy nothing. The subtest for the other filesystem kind skips and names the probe result. `TestCheckpointColdDiskCloneSeamIsReflinkInProduct` still pins the product seam to `unix.IoctlFileClone`.

The snapshot restore clones its paired snapshot the same way (`snapshotRestoreDiskClone`, always `unix.IoctlFileClone` in the product), and `TestMain` gives it the same fallback, so the SEC-90 slice 5f fixtures restore where the workspace cannot reflink. `TestSnapshotRestoreDiskCloneSeamIsReflinkInProduct` pins that seam to `unix.IoctlFileClone`.

Before this fallback, the `TestCheckpointCold*`, `TestColdContained*` and CKP-100 cold tests (13 to 19 of them, depending on root) failed with `operation not supported` on tmpfs, on the lab host and on Colima.

## Expected environment failures

No failure baseline is accepted. Distinguish architecture coverage and conditional kernel skips when reviewing results.

- **Host generation:** live observation requires Linux AMD64. The delegated cgroup, generation stability and configured shape fixtures use [synthetic host facts on other architectures](#host-generation-on-other-architectures). A failure of those tests on ARM64 requires investigation.


`TestOwnerLockGuardRejectsUnfencedPrimitives` and `TestOwnerLocksApplyRebootRecoveryFence` failed on integration bases between #481 and #508, because the `internal/m3purge` lock sites were not classified. #508 (G12 finding R1b) classified them, and both pass on the integration tip. A failure of either is a real source-guard failure, not an environment one.

### Kernel-dependent skip: `TestPublicationAllocationMissingLinkCapabilityFailsClosed`

The allocation publishes its disks by linking anonymous `O_TMPFILE` inodes with `linkat(fd, "", dir, name, AT_EMPTY_PATH)`. Without `CAP_DAC_READ_SEARCH` the kernel refuses that link with `ENOENT`, and the test proves that the allocation then fails closed. The upstream change "vfs: relax linkat() AT_EMPTY_PATH - aka flink() - requirements" (2024, believed to be 6.10) needs the capability only when the file was opened under other credentials than the caller's. A `capset` always installs new credentials, so the test has two subtests, and a child process reports which rule the kernel applies.

Before anything else, the child records two facts about its starting state: whether `CAP_DAC_READ_SEARCH` is in the thread's effective set (`capget`), and whether `linkat(AT_EMPTY_PATH)` of an `O_TMPFILE` opened under the starting credentials succeeds. The test process need not hold the capability: the lab-host container never has it (`CapEff` `a80425fb`). The parent accepts only three starting states; any other, such as the capability held but the link refused (for example a capability that is effective only in a non-initial user namespace), or an `O_TMPFILE` error, fails with `initial probe: …`:

| Capability at start | Initial link | Meaning |
| --- | --- | --- |
| held | linked | Links work on every kernel. |
| not held | linked | Relaxed kernel: a same-credential link needs no capability. This is the lab host (kernel 7.0). |
| not held | `ENOENT` | Kernel without the relaxation, started without the capability. |

- **`opened before drop`**: the allocation opens both disks, then the child drops the capability at `attempt-durable`, just before the first disk link. A probe file opened before the drop must be refused with `ENOENT`; otherwise the test fails with `precondition not constructed`. The allocation must then fail with `ENOENT`, right after `attempt-durable`, with no disk linked and no `publication-import-disks.json`. In the third starting state this precondition cannot be constructed: the allocation's first `AT_EMPTY_PATH` link, the attempt intent record, is refused at `tmp-data-synced`, before the drop hook at `attempt-durable` runs. The subtest then checks that refusal (`ENOENT` right after `tmp-data-synced`, the drop hook never reached, nothing published) and **skips** with `kernel without the relaxed flink rule, and the test started without CAP_DAC_READ_SEARCH …`. If the allocation reaches the drop in that state anyway, it fails. To run the subtest on such a kernel, start the test with `CAP_DAC_READ_SEARCH` (a `--privileged` container, or `--cap-add DAC_READ_SEARCH`).
- **`opened after drop`** is the original premise: the child drops the capability before the allocation opens anything. A probe opens an `O_TMPFILE` after the drop and links it. If the link succeeds, the kernel has the relaxed rule and the subtest **skips** with `kernel has the relaxed flink rule (probe: …)`. This is the expected result on the lab host (kernel 7.0). If the probe gives `ENOENT` (kernels without the relaxation; lab02's 6.8 should be one, backports not checked), the allocation must fail with `ENOENT` at the attempt intent record, before `attempt-durable`. Without the capability at start, the two same-credential probes must agree; a starting link refused and a later one allowed (or the reverse) fails with `kernel rule changed`.

`TestPublicationAllocationLinkCapabilityExpectations` checks these decisions on synthetic child reports, including the kernels the lab host cannot produce. `TestPublicationAllocationLinkCapabilityEffectiveProbe` checks the effective-capability probe against `CapEff` in `/proc/thread-self/status`.

Both subtests check the `linkat` errno and the last allocation boundary, so an `O_TMPFILE` refusal (`EOPNOTSUPP` on overlayfs, see rule 2) is a failure, not a pass. Before this change the test checked only that the allocation returned some error: it failed on 7.0 (`allocation linked without required capability`), and it could pass on overlayfs for the wrong reason. This was not a product gap, because production links only files it opened itself.

## Host generation on other architectures

The production observer requires Linux AMD64. At `431085c65` the ARM64
run of `TestDelegatedCgroupIncarnationChangesGeneration` stopped at this
refusal before comparing the two delegated cgroups. At `db242e15f` the
tests still call the full observer on AMD64. On other Linux architectures
they exercise the same profile capture, runtime binding and generation
hash with synthetic host facts. The stability test first checks that
live observation refuses before consulting the cgroup verifier and
returns no generation. Synthetic success supplies no hardware qualification.

The cgroup incarnation, stable generation, configured shape and CPU
identity tests passed three times on Linux ARM64. Linux vet passed for
AMD64 and ARM64. The AMD64 live path still requires its own test host.
