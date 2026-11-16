# Bounded Android logcat

The original implementation plan explicitly requires bounded logcat in M6.
This slice adds a `logcat` action to the existing Android action endpoint and
an Android panel button, “Read recent Android log”. It does not complete M6.

The action requires the same fresh control permission, current authenticated
session, project/machine ownership, Android profile and signed execution grant
as other typed Android operations. Viewer access is denied. Its request carries
only the fixed action and exact version-2 boot, agent and container incarnation
binding. Package filters, arguments, host paths, shell, ADB endpoints and uploads
are not accepted. Existing private operation lookup and retention rules apply.
Logs can contain application-sensitive data; no public log route is introduced.

Inside the guest the only command is Docker exec against the verified container
ID running `/system/bin/logcat -b main -d -t 64 -v brief`. It dumps recent main
buffer entries and does not clear buffers or stream indefinitely. A five-second
inner deadline is bounded further by the signed command deadline. The existing
command runner caps captured output at 64 KiB and fails on overflow. Before and
after execution the current container incarnation must match. Cancellation,
command failure or a changed incarnation returns no accepted log result.

The result retains at most a UTF-8-aligned 1024-byte tail and explicitly marks
truncation. Invalid UTF-8 is rejected. Worst-case JSON escaping remains within
the existing 16 KiB Android result limit. Plain text is assigned through
`textContent`; HTML in log entries is never interpreted. Refresh clears the old
text, and a late result cannot render after panel disposal. Operation identity
and runtime binding are checked before displaying a result.

No existing request serialization changed. New result fields are omitted when
empty, and logs are invalid on other actions. Older implementations reject the
unsupported action through their existing typed-action validation. This is a
bounded snapshot, not a log subscription or raw ADB capability.

## Validation

Code `d4830d9` passed native tests for `internal/androidops`, `internal/guestexec`,
`internal/httpapi` and `internal/machines`; six Android UI tests passed. Tests
cover action/request bounds, result identity and UTF-8/size limits, HTML displayed
as text, stale binding, oversized UI output and disposal. Linux test binaries
compile for ARM64, including fixed command/timeout, changed incarnation,
cancellation, command failure and UTF-8-tail cases. Compilation with integration
tags succeeded; the `-run '^$'` invocation executed no tests and is not database
acceptance. The expanded integration test covers logcat viewer, foreign project
and foreign session denial; subsequent coordinator execution is recorded below.

A real Android logcat/browser result remains open. The prior immutable Android acceptance bundle
is unchanged and does not include this action. A new reviewed source/binary bundle
is needed before testing it. Uninstall, text input, orientation, Android fork and
full managed checkpoint acceptance remain separate requirements.


## Coordinator Linux and PostgreSQL validation

At reviewed source `782ebff` (executable code `d4830d9`), the coordinator reported
both selected tests passing on native Linux ARM64 in an isolated diagnostic
container with networking disabled, a read-only root and scoped tmpfs:

```sh
/tests/androidops.test -test.run '^TestLogcatTypedBoundsAndIdentity$' -test.v
/tests/guestprotocol.test -test.run '^TestAndroidLogFixedCommandBoundsAndRestart$' -test.v
```

The exact binary pins in
`/Users/cristian/.local/share/agents-cloud-android-logcat-tests` were:

- `androidops.test`: `0a7b7997f1dee634cb35901cf4c47512457a5d21adf93b4ae09fb4ff77ce2c29`.
- `guestprotocol.test`: `946139c14007f2dd5cd1a1a03de8ba7e1211f723638aface194128001ff123f5`.

The coordinator reported both containers completed and were removed by `--rm`.
These are historical coordinator-observed results; no separate saved Linux log
was available to the documentation agent. They do not establish Android hardware
or device-command execution.

The coordinator then ran the actual isolated PostgreSQL selection:

```sh
go test -tags=integration -count=1 -v ./internal/machines -run 'TestAndroidAuthorityRejectsRevokedCrossProjectAndViewer|TestAndroidQueueSessionBindingAndLateRevocation'
```

Both top-level tests passed, with no skips; package time was 3.779 seconds.
The documentation agent read the retained log at
`/Users/cristian/.local/share/agents-cloud-android-logcat-tests/pg-review.log`
and verified its SHA-256: `93354e58264c4d7a22321bcf0c7d023c8a8ff8f4ff68c0ad86b94e6bb6db211c`.
The authority test exercised foreign project, viewer and foreign session denial;
the queue test exercised session binding and late revocation. This supersedes
the earlier compile-only status without crediting that zero-test invocation.

No new runtime mutation or source change accompanied this evidence update.
Real managed Android log output and browser acceptance, and the remaining M6
product requirements, remain open.
