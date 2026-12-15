# Linux upgrade journal review across witness calls, 15 December 2026

At `bef7909c4`, the private `readJournal` and `checkNext` entry points
checked journal contents twice during record authentication. Both reads
fell between the first and second inventory challenges. In the proposal
path the final clock callback also ran after the last journal read.

The [Linux regression](../../internal/serviceinstall/upgrade_plan_journal_linux_test.go)
starts with a witnessed rollback that consumed one authorization. With
the earlier reader, the following eight cases all returned success.

- The DATA descriptor started unlocked or held only a shared lock.
- The first or second inventory callback replaced the installation receipt
  with identical bytes on another inode.
- The second callback created a dangling pending marker, released the
  installer lock or renamed DATA.
- The final proposal clock callback created an empty pending marker.

The [reader](../../internal/serviceinstall/upgrade_plan_journal_linux.go)
now checks the exclusively locked DATA descriptor against its name and
compares two additional journal scans around the full review. All eight
cases return `ErrRecoveryRequired` with no consumption result. The first
two stop before contacting the witness. The unchanged control returns
one consumed authorization. The caller must still hold the installer
lock continuously. The observations cannot prove that a lock was never
released and reacquired between checks.

## Proposal deadlines through the final scan

At `98f114c62`, `TestUpgradePlanJournalElapsed` reproduced two accepts
that should have failed. The grant had reached expiry in one case. In the
other the certificate had one nanosecond less than 30 minutes remaining.
The fixture uses Go's synthetic clock to delay the single proposal clock
call while it returns the original valid timestamp. This models elapsed
review time without simulating slow disk I/O.

The journal and locked issuer reviews now share the same elapsed-time
check. They add the monotonic duration from just before the last clock
sample through the final journal comparison to the sampled wall time.
Neither invokes the proposal clock after that comparison. Both failing
cases now return `ErrRecoveryRequired`. A grant with one nanosecond
remaining and a certificate with exactly 30 minutes remaining still pass.
All four journal cases assert a single clock call.

## Local verification

Go 1.27.3 built the Linux ARM64 test binary. The earlier reader was
selected with a Go test overlay to reproduce the failures. The initial fix
passed 195 top-level executions across three repetitions. With the proposal
deadline regression included, three repetitions passed 198 top-level
executions with no skips. Linux AMD64 vet passed.

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./internal/serviceinstall
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c -o si.test ./internal/serviceinstall
# Inside the disposable Linux environment
./si.test -test.v -test.run '^TestUpgrade' -test.count=3 -test.timeout=4m
```

The Alpine container had no network or host mounts, a read-only root
filesystem, private tmpfs at `/root` and `/run`, and `TMPDIR=/root/tmp`.
The root fixture retained CHOWN, DAC_OVERRIDE and FOWNER to exercise
agent-owned state. An initial run without writable `/run` could not create
the profile fixture. The authenticated journal fixture now explicitly
sets the required DATA mode `0700` under the normal `022` umask.

This is offline review only. The checks grant no apply, restart, rollback
or recovery authority. The [installed S08 requirements](../design/node-service-upgrade.md#recovery-outcomes-required-of-s08)
remain open.
