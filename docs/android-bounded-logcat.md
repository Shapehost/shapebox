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
and foreign session denial and awaits coordinator PostgreSQL execution.

Actual Linux execution, PostgreSQL authorization execution and a real Android
logcat/browser result remain open. The prior immutable Android acceptance bundle
is unchanged and does not include this action. A new reviewed source/binary bundle
is needed before testing it. Uninstall, text input, orientation, Android fork and
full managed checkpoint acceptance remain separate requirements.
