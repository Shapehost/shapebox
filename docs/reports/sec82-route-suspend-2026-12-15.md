# SEC-82 route and suspend journal reads, 15 December 2026

**Both regressions passed three times each on Linux ARM64 at `229c7d2a4`.**
The six executions completed without warnings or skips.
[SEC-82](../security/findings-register.md#sec-82) remains open. The initial pair and the
follow-up below add tests only.

## What the tests established

- [TestSEC82RetiredRouteReadBarriers](../../internal/hostruntime/sec82_retired_route_test.go)
  at `90b242cfd` exercises both [retiredRoute](../../internal/hostruntime/fleet_route_retired.go)
  reads through [readJournalMode](../../internal/hostruntime/journal.go).
  When both names exist, the trace shows the retired file and directory
  synced first, then the live file and directory. Injecting EIO before
  each sync in turn returned no route or bytes. The retired pair returned
  EIO and the live pair returned ErrRecoveryRequired. Each retry returned
  the exact route bytes. After the fixture removed the live name, replay
  used only the retired pair and left the live name absent.
- [TestSEC82SettledSuspendReadBarriers](../../internal/hostruntime/sec82_settled_suspend_linux_test.go)
  at `229c7d2a4` supplies a suspend intent, abort intent and abort receipt.
  [VerifySettledSuspendHistory](../../internal/hostruntime/checkpoint_suspend_settled_drain.go)
  reads the first intent directly through readJournalFile. The test
  identifies the intent and journal directory by inode and checks that
  their syncs occur in that order before the full projection. A simulated
  intent sync failure returned ErrRecoveryRequired. A directory sync
  failure returned EIO. Both stopped the scan at the failed operation.
  The same history verified successfully after each fault cleared.

## Execution evidence

On macOS ARM64 at `90b242cfd`, Go 1.27.3 ran the retired-route test
and three durability hook tests three times each under the race detector.
All 12 executions passed without skips. The Linux AMD64 test binary
compiled only. The settled-suspend test is Linux-only.

```sh
go test -p 1 -race -v -count=3 \
  -run '^Test(SEC82RetiredRouteReadBarriers|HostruntimeDurableSeam.*)$' ./internal/hostruntime
```

The first Linux container ran the retired-route test alone. All three
executions passed with environment warnings about missing machine identity,
the shared `/tmp` and an unwritable home directory.

The clean repeat used a static Go 1.27.3 Linux ARM64 binary without race
instrumentation on kernel `6.8.0-100-generic` (aarch64). The Alpine 3
container had networking disabled, UID 0 with all capabilities dropped,
an init process, a machine ID and protected `/root/tmp` scratch space.
The [fixture requirements](../testing/hostruntime-test-environment.md)
explain the ownership and process checks. The selected test command was

```sh
./runtime.test -test.v -test.count=3 \
  -test.run '^TestSEC82(SettledSuspend|RetiredRoute)ReadBarriers$'
```

## Follow-up evidence for disposal and qualification

Both follow-up runs used Go 1.27.3 static Linux ARM64 binaries on
`6.8.0-100-generic` (aarch64) in Alpine 3 with init, networking disabled,
UID 0, all capabilities dropped, a machine ID and protected scratch.
All 12 executions passed without warnings or skips.

| Source | Selection | Result |
| --- | --- | --- |
| `b60e7389c` | Retired route, settled suspend and repaired ordinary disposal | Three passes per test, nine total |
| `7d8ef5bbd` | TestSEC82RunWithPolicyWorkspaceBusy | Three passes |

[TestSEC82OrdinaryDisposalRepairReadBarriers](../../internal/hostruntime/sec82_ordinary_disposal_test.go)
checks [disposal history](../../internal/hostruntime/ordinary_resume_disposal_history.go)
against the repair generation. A missing repair record failed even with
the original present. The original execution under the repair name also
failed. The test injected EIO at each file and directory sync for the
shared plan and repair record. Each failure stopped the read and the
next fault-free replay succeeded.

The [earlier synthetic inputs](profile-disk-verification-2026-12-15.md)
stopped at release-pin validation. At `7d8ef5bbd` the exported
[RunWithPolicy](../../internal/hostruntime/policy.go) reached the
[workspace lock](../../internal/hostruntime/journal.go) with the pinned
pair and returned `ErrBusy`. Under the same lock, a synthetic jailer
failed the release pin check first. Both refusals left the workspace
empty, returned no receipt and skipped the policy observer.

### Reproducing the selections

Build at each listed revision from the repository root with Go 1.27.3
and cached dependencies. Use that revision's binary for its selection.

```sh
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 GOPROXY=off go test -c -o runtime.test ./internal/hostruntime
```

In the isolated container use the [protected fixture environment](../testing/hostruntime-test-environment.md)
with `HOME=/root`, `TMPDIR=/root/tmp` and `GOTMPDIR` unset.
For `b60e7389c` run

```sh
./runtime.test -test.v -test.count=3 \
  -test.run '^TestSEC82(RetiredRoute|SettledSuspend|OrdinaryDisposalRepair)ReadBarriers$'
```

For `7d8ef5bbd` supply the exact [v1.16.0 release pins](../../internal/hostruntime/profile.go)
as root-owned, non-executable mode `0600` copies named
`/root/pins/firecracker` and `/root/pins/jailer`. Keep the directory
root-owned and mode `0700`. The test supplies synthetic kernel and disk
files. An unset input variable skips this test, so require three explicit
passes.

```sh
SHAPEBOX_TEST_POLICY_ARTIFACTS=/root/pins ./runtime.test -test.v -test.count=3 \
  -test.run '^TestSEC82RunWithPolicyWorkspaceBusy$'
```

## Remaining limits

The [test hook](../../internal/hostruntime/durable.go) suppressed individual
syncs in disposable fixtures. These results do not establish power-loss
durability, installed recovery, live route retirement, hostile path handling
or safety during concurrent namespace changes. The settled fixture covers
the abort history only. The disposal fixture verifies records without
removing real disk data. The exported qualification test stops at lock
contention. It exercises no post-lock admission, host generation observation,
operations journal or runtime execution. The [source analysis limits](../security/host-path-inventory.md#limits-of-the-analysis)
remain unchanged.
