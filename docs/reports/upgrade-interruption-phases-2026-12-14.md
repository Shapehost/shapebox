# Offline node upgrade interruption review, 14 December 2026

A service stop can finish before the installer writes its journal record.
At `6679cbb44`, a test that appended the journal one phase at a time
identified two points where the diagnostic stopped its review too early.
At `4ec1490f7`, the [interruption classifier](../../internal/serviceinstall/upgrade_interruption.go)
accounts for the next action that may already have run.

| Last complete record | Unrecorded action to consider | Offline diagnostic |
| --- | --- | --- |
| `staged` | Node stop before `admission_closed` | Inspect admission and node state |
| `helper_quiescent` | Helper stop before `helper_stopped` | Inspect ownership and backups, or retain if state compatibility is unsafe |
| `swapped` | Candidate helper start before `helper_started` | Apply the candidate's rollback floor |
| `admission_reopen_intent` | Pending write or node start | Retain for operator review even without the pending marker |

## Journal and rollback fixtures

The [Linux tests](../../internal/serviceinstall/upgrade_interruption_phases_linux_test.go)
used disposable keys, signed release archives, synthetic issuer and inventory
witnesses, and a private DATA directory under the installer lock.

- The interruption test followed a witnessed rollback with one new attempt.
  It checked a plan alone, each of 13 truncated records and its complete
  replacement, the pending marker, and a torn and then complete unwitnessed
  receipt. All 30 checks compared the journal before and after review.
  Ordinary replay refused every unfinished or unwitnessed state.
- The rollback test built a separately signed inventory head for a
  `rolled_back` receipt after each phase. All nine prefixes through
  `helper_verified` retained exactly one consumed authorization. The four
  prefixes beginning at `admission_reopen_intent` refused rollback.
  Repeating each check with an empty pending marker refused all 13 cases.

## Verification and limits

Go 1.27.3 ran the portable upgrade tests three times under the race
detector on macOS ARM64. All 150 top-level executions passed. A Linux
ARM64 build ran in an isolated Alpine container as root with a read-only
root filesystem, private scratch space and networking disabled. All 189
top-level executions passed without skips. Linux AMD64 vet passed.

```sh
go test -p 1 -race -count=3 -run '^TestUpgrade' ./internal/serviceinstall
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./internal/serviceinstall
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c -o review.test ./internal/serviceinstall
# Run the copied binary inside the disposable Linux ARM64 container.
./review.test -test.v -test.count=3 -test.run '^TestUpgrade' -test.timeout=4m
```

The test writes journal bytes and exercises the readers. It does not kill a
live installer, operate systemd or restore unit files. No disposition grants
permission to restart a service, roll back or begin another apply.
[Installed recovery](../design/node-service-upgrade.md#recovery-outcomes-required-of-s08)
still requires authenticated service state, exclusive runtime ownership,
drain and compatibility evidence, intact backups and the installed rehearsal.
