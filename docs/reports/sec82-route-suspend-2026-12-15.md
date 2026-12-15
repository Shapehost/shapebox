# SEC-82 route and suspend journal reads, 15 December 2026

**Both regressions passed three times each on Linux ARM64 at `229c7d2a4`.**
The six executions completed without warnings or skips.
[SEC-82](../security/findings-register.md#sec-82) remains open. The two
commits add tests only.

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

## Remaining limits

The [test hook](../../internal/hostruntime/durable.go) suppressed individual
syncs in disposable fixtures. These results do not establish power-loss
durability, installed recovery, live route retirement, hostile path handling
or safety during concurrent namespace changes. The settled fixture covers
the abort history only. Coverage beyond the release-pin check in the
exported RunWithPolicy path and the [source analysis limits](../security/host-path-inventory.md#limits-of-the-analysis)
remain separate.
