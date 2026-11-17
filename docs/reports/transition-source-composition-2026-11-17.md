# Transition source composition, 17 November 2026

This source-only composition brings the transition vertical and operator toolkit
onto the network integration branch. It does not qualify an installed transition,
release retained resources, or complete a milestone. Existing historical reports
remain unchanged.

## Exact inputs and reconciliation

- Network integration: `185bae48559d6bdf8fbd683e62c10b4050a729ea` (includes PR284).
- Transition vertical: `209fdf2a6041e35dfb5e0f949243e3490a1b4f4c` (includes PR285).
- Main: `b3ae8be2fa4f5954323408b731a929a97212aef8`.
- Tested combined source: `a414c471939899a1bf78b7e1db59f384dbb2f3d9`;
  tree `b2ab7e5a63208444986f68eb43ec846f4234924f`.

The shared HTTP dispatcher retains Android action handling and adds transition
checkpoint/recovery handlers. A PostgreSQL-backed regression checks that Android
actions still enforce authentication, origin and CSRF checks and reach their
input/method validation. The automatically merged exec-policy change preserves
the approved transition runtime policy rather than reverting to the original
template policy. Tracker histories from both branches and main's actual Android
storage-validation record are retained.

## Validation and retained failures

Native `go test -count=1` passed for `internal/checkpoint`, `executiongrant`,
`hostruntime`, `localhelper`, `nodeclient`, `httpapi`, `machines`,
`guestfilestream`, `userclient`, `cmd/node-agent`, `cmd/vmctl` and `migrations`.
These runs use the repository's Go toolchain with `CGO_ENABLED=0` and
`GOFLAGS=-buildvcs=false`; they are not race runs.

Before the toolkit merge, actual PostgreSQL HTTP/machines selection
`TestTransition|TestExecAdmission|TestExecGrant|TestCheckpointCollect|TestAndroid`
passed 33 top-level tests without skips at `81f18fcb`. The Android route regression
then passed separately. The toolkit does not change machines source. At the final
combined source, the HTTP transition/Android selection and migration preparation
upgrade/concurrent-apply checks passed eight top-level tests without skips
(HTTP 16.493s, migrations 10.757s), covering the changed client dependencies.

Linux ARM64 tests ran in disposable, network-disabled containers with dropped
capabilities except CHOWN/DAC_OVERRIDE/FOWNER, one CPU, 1 GiB memory and 128 PIDs.
The initial host selection `TestTransition|TestWarmCleanup|TestCheckpointProjection`
hit its 180-second timeout during terminal-repair process-death testing after 54
top-level passes. That process failed and its log is preserved. A fresh bounded
container ran only the 31 unfinished top-level tests: 25 passed and six fixtures
failed because they create files beneath the user's home directory on the
read-only image. Those six alone then passed with an ephemeral writable image
layer and the projection fixture parent explicitly set to `/run`; the binary
bind remained read-only. No implementation change was needed. Across the retained
runs, all 85 selected substantive top-level tests passed. Three child-process
entrypoints skip outside their parent-controlled environment; their parent crash
tests passed. This is not a claim that the original timed-out process passed.

The separate actual Unix-socket/helper selection passed 12 top-level tests with
zero skips. Managers/process observations remain injected; this does not prove
jailer/KVM execution. The same-unit delivery wrapper's 11 fake-systemd tests
passed in 0.197s. `git diff --check` passed.

Private raw logs are retained under
`agents-cloud-tools/transition-final-composition/`:

| Log | SHA-256 |
|---|---|
| native.log | `c47fb57ca9d110f92f59e211b4a3b17fed38916af5f7780a7885b4bb932d8ac4` |
| postgres-final.log | `406b3990b1b2c64be5199470e83b75b5903088cdf8012ce88f8e9e09f0d23c52` |
| hostruntime.test.log | `c4216ab178d0dbc8ed3fcc10e7d9b249b2ef4c7c8c313bcf3f191137376c4918` |
| hostruntime-continuation.log | `17f580520698e678da08455743954f459fa95b582719e56abbd70e16eab5e750` |
| hostruntime-fixture-retry.log | `1c210193d75b6eef91a008ae77149e3bd7355953f175462c3a0c4d503dab9570` |
| localhelper.test.log | `ea9c65c9c269954faef76573f31be62a73473981ec12d188f9f046a86cebcb0b` |

## Remaining gates

Root review of the final composition is required before merging its PR. Current
helper retirement admission, helper revision handoff and the full installed M5
proof runner remain separate follow-ups. Installed launch/continuity/successor
and typed cleanup evidence remains required after persistent M3/M1 acceptance
and explicit teardown. Historical signer lookup does not prove key rotation.
The separate reboot-retirement PR chain remains unmerged; no parent draft is
closed or promoted by this composition. The [full milestone scope and execution
order](../runbooks/milestone-execution-order.md) continues to apply.
