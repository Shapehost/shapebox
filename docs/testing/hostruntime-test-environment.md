# hostruntime test environment

`internal/hostruntime` tests exercise the helper's protected storage, journals and network transactions against real Linux file-system semantics. They run anywhere Go runs, but only in an environment that provides the properties below. Otherwise whole fixture families fail with errors that look like product defects.

On Linux, the package's `TestMain` (`internal/hostruntime/testenv_linux_test.go`) checks these preconditions before any test runs. If one is missing, it prints each one by name and exits with status 2. Fixtures that need root skip, with the reason, when the run is not root.

## Root run (full coverage)

Use a disposable container or VM; the lab and the Mac's Colima use `--privileged`. Root fixtures write root-owned paths such as `/run/agents-cloud-helper-network.lock` and build protected namespaces that must be owned by uid 0.

```sh
docker run --rm -it --privileged \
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
| `TMPDIR` on a **tmpfs `/root`**, mounted **with `exec`**, e.g. `--tmpfs /root:rw,exec,size=900m` and `TMPDIR=/root/tmp` | See [the TMPDIR rules](#tmpdir-protected-ancestry-and-o_tmpfile). tmpfs supports `O_TMPFILE`, and `/root` (mode 0700, root-owned) gives every ancestor the protected shape. Some fixtures run programs from the test directory. | `checkpoint store requires exact protected artifacts`, `smoke recovery required`, `O_TMPFILE` errors, or `fork/exec … permission denied` with `noexec` |
| **`GOTMPDIR` unset** | With the pinned Go 1.27.3, `t.TempDir()` creates its directory under `GOTMPDIR` when it is set (`os.MkdirTemp(os.Getenv("GOTMPDIR"), …)`), not under `TMPDIR`. A `GOTMPDIR` on the container's overlayfs puts every fixture there. | Same as an overlayfs `TMPDIR`, even though `TMPDIR` is correct |
| **`GOCACHE` on disk** (a volume, not tmpfs) | The build cache for this package and its dependencies is large. On tmpfs it competes with the 900m `/root` and with the compiler for the VM's memory. | Compiler OOM kills, or tmpfs `no space left on device` |
| **`/etc/machine-id`** present: 32 lowercase hex digits | Host generation fixtures read it the same way `ObserveHostGeneration` does on a node. Container images usually have none. | `open /etc/machine-id: no such file or directory` in `TestObserveHostGenerationStable`, `TestDelegatedCgroupIncarnationChangesGeneration` and `TestCandidateGenerationCaptureIncludesConfiguredShape` |

For focused work, build the test binary once (`go test -c -o /src/ht.test ./internal/hostruntime`) and run it from `internal/hostruntime` with the same environment. A run of the whole package takes tens of minutes, because the power-loss and I/O fault matrices dominate it.

### TMPDIR: protected ancestry and O_TMPFILE

Two independent rules make an ordinary container `/tmp` unusable:

1. **Protected ancestry.** `checkpoint.Open` opens every component of a store root with `O_NOFOLLOW`. It refuses a component that is not owned by root or the test user, or that has a group or other write bit. The protected profile namespace (`trusted`) applies the same rule and also requires uid 0. A default `/tmp` has mode `01777`, so every store under `t.TempDir()` is refused.
2. **`O_TMPFILE`.** The host journals publish records through an anonymous `O_TMPFILE` inode and `linkat`. overlayfs refuses `O_TMPFILE` with `EOPNOTSUPP`; this was observed on Colima's 6.8 kernel. tmpfs, ext4 and XFS support it.

#### The misleading `ErrRecoveryRequired`

A store refused under rule 1 returns `checkpoint.ErrRecoveryRequired`, whose text is **"checkpoint store requires exact protected artifacts"**. Fixtures that go through the helper's journals report the same refusal as `hostruntime.ErrRecoveryRequired` ("smoke recovery required"). On a node, both mean that the on-disk evidence is not exact and that an operator must recover. In a test they only mean that the test directory sits under a group- or world-writable or foreign-owned ancestor. Nothing in the message names the directory, so the failure reads like a product regression in the checkpoint store, the transition projection or qualification provenance.

The two rules have different causes. A default `/tmp` (overlayfs, `01777`) breaks both of them. A `0700` directory on overlayfs passes rule 1 but still fails rule 2. A `01777` tmpfs `/tmp`, such as `--tmpfs /tmp`, passes rule 2 but still fails rule 1. That last case is why moving `/tmp` to tmpfs alone does not help.

`TestMain` now reports each rule separately, naming the variable, the directory, the offending ancestor and its mode, or the file-system type:

```text
hostruntime tests: the test environment does not meet 2 precondition(s); see docs/testing/hostruntime-test-environment.md
  - TMPDIR=/tmp: /tmp has mode 01777, which is group- or other-writable. Protected fixtures refuse it with checkpoint.ErrRecoveryRequired ("checkpoint store requires exact protected artifacts"); use a directory whose every ancestor is writable only by its owner, such as a tmpfs /root with TMPDIR=/root/tmp
  - TMPDIR=/tmp: the overlayfs filesystem does not support O_TMPFILE (operation not supported). …
```

## Non-root run

A non-root run covers everything except the root-only fixtures. It needs the same `machine-id`, `O_TMPFILE` and `exec` properties. Protected ancestry also applies, but a directory owned by the test user is accepted. For example, as root before switching user:

```sh
mkdir -p /tmp/w/tmp && chown nobody /tmp/w /tmp/w/tmp
chmod 755 /tmp /tmp/w && chmod 700 /tmp/w/tmp
su nobody -s /bin/sh -c 'TMPDIR=/tmp/w/tmp ./ht.test'
```

Root-only fixtures call `requireRoot` (or `requirePoolTransactionLock` or `requireRootOwnedNamespace`) and skip with the reason:

- **Persistent network transactions:** `Setup` takes `/run/agents-cloud-helper-network.lock`. This covers the `TestRestoreNetwork*` family, `TestPersistentNetwork*`, `TestPool{TransactionLock,Ambiguous,Identity}*` and `TestQualificationKernelInventoryRejectsMetadataFreeResidue`. It also covers `TestPersistentNetworkUncertainClaimBlocksReuse`, whose expected refusal would otherwise pass for the wrong reason: the lock's permission error.
- **Collected checkpoint history and drain metadata:** read through the uid-0 protected namespace (`checkpointDrainFixture`, `TestCheckpointDrainMetadataMaximumExpectedInventory`).
- Several older root fixtures already skip on their own (`protected checkpoint fixtures require Linux root`, and similar).

## Expected environment failures

These still fail in an otherwise correct environment. They are not regressions:

- **Reflink fixtures:** the cold-storage fixtures need a file system with `FICLONE` (XFS with reflink, or btrfs) at the workspace. tmpfs has no reflink.
- **amd64-only fixtures:** the qualified-base and qualification fixtures pin `amd64` artifacts and CPU identity. On arm64 hosts (Colima on Apple silicon) they fail. Run them on the amd64 lab host.

`TestOwnerLockGuardRejectsUnfencedPrimitives` and `TestOwnerLocksApplyRebootRecoveryFence` currently fail on the integration base, because of the `internal/m3purge` lock sites. That is a source-guard failure, not an environment one.
