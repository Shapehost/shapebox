# Android signed orientation

Implementation source: `e366886caf5b2a3cf51f87ef4afab6c727be347a`. This implements the M6 orientation control; it does not establish managed Android/device acceptance.

## Contract and authority

`POST /v1/projects/{project}/machines/{machine}/android/actions` accepts `action: "orientation"`, `orientation: "portrait" | "landscape"`, `display_epoch`, the current Android binding and the existing operation key. It uses the existing control-role, authenticated-session, current machine/container incarnation, durable queue/grant and late-revocation checks. No arbitrary dimensions, shell, ADB or keyevent options are added. `describe` returns a display snapshot with epoch, orientation, dimensions and readiness.

Only native portrait 720×1280 and landscape 1280×720 are supported. Desktop session creation accepts optional `orientation: "landscape"`; omission retains the existing portrait policy and legacy request hash. The selected exact policy is signed through desktop admission, discovery, authorization and relay. The guest refuses a signed policy that differs from its current display state. Linux desktop policy remains unchanged.

Queued literal text now also requires the current `display_epoch`. The signed command hash covers this field. Earlier text payloads without the field fail closed; update clients alongside this guest/control-plane change. Existing non-text/non-orientation serialized requests remain unchanged. Old guests reject the unsupported action rather than interpreting empty raw argv.

## Rotation and frame fencing

The guest uses a root-owned private `/run/agents-cloud-android-display` store, atomic snapshots and a cross-process flock. The owner derives from boot and exact container incarnation. Rotation takes the exclusive lease, publishes a new not-ready epoch before invoking fixed window-manager commands, then confirms the native PNG dimensions before publishing ready. Capture, pointer injection and literal text take shared leases against their exact expected snapshot. Rotation waits for current operations; stale operations cannot acquire a lease afterward.

An interrupted or failed rotation leaves the new epoch not ready. It does not return to the prior epoch or automatically repeat the action. A fresh describe and explicit new rotation operation can recover using the new epoch. Unknown outcomes retain the existing operation identity in the UI.

After the managed IME starts, the guest selects portrait. Startup and
rotation use the same three commands on the default display.

1. `wm set-ignore-orientation-request true` prevents an app from selecting
   another orientation.
2. `wm fixed-to-user-rotation enabled` makes the display follow the
   user's rotation preference.
3. `wm user-rotation lock 0` selects portrait. Landscape uses
   `wm user-rotation lock 1`.

Android 14 can ignore a locked preference on a display without automatic
rotation support. Its [display rotation logic](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-14.0.0_r1/services/core/java/com/android/server/wm/DisplayRotation.java#1217)
checks fixed mode before considering sensors. The [window manager shell](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-14.0.0_r1/services/core/java/com/android/server/wm/WindowManagerShellCommand.java#476)
can report the mode independently. Require all three query responses,
including `enabled` for fixed mode. Capture and pointer dispatch also
verify this policy. Pointer dispatch checks native PNG dimensions.

The ten-second rotation budget covers the commands, identity checks and
frame confirmation. While the display settles, the guest can inspect
new frames. It never repeats a setter. Confirmation requires a complete
PNG no larger than 4 MiB at the requested dimensions, followed by a
successful check of the same container before the deadline. Failure of
that final identity check ends the attempt immediately.

The [first isolated run](reports/android-first-boot-2026-12-30.md#landscape-check-on-31-december)
used the earlier two-command policy. Its timeout does not identify which
step failed. A [fresh boot on 31 December](reports/android-builder-2026-12-31.md#isolated-input-result)
with the three-command policy confirmed landscape rotation, rejected
the old epoch and restored portrait with a third distinct epoch.

Each RFB connection retains immutable geometry and display epoch. A watcher cancels connections whose epoch changes or becomes unavailable. Old pointer input is rejected even before transport closure. A frame captured before rotation remains associated with the old attachment; transport bytes already sent cannot be retracted. The initiating browser clears its canvas/export and closes the prior desktop session before admitting rotation. A failed session close prevents the handoff. Reconnection explicitly creates a session for the selected signed geometry; native screenshot export requires a complete frame and invalidates asynchronous exports on disconnect/rebind.

## Validation and remaining gates

Local native tests passed for `androidorientation`, `androiddisplay`, `androidops`, `androidruntime`, `guestdesktop`, `guestdesktopbridge`, `guestexec`, `guestprotocol`, `hostruntime`, `httpapi` and `machines`. Linux-only assertions are not credited by native macOS execution. The two browser-controller suites passed 27 tests after the UI recovery correction:

```sh
node --test internal/httpapi/android_ui_test.mjs internal/httpapi/desktop_ui_test.mjs
```

Static Linux ARM64 test binaries compile from the exact source above. The coordinator's local receipt is `$HOME/.local/share/agents-cloud-orientation-tests/build-receipt.json`; coordinator execution passed all 12 selected Linux top-level tests and both PostgreSQL tests. Revision-specific evidence is below. Focused selections:

- `androidorientation`: all five top-level tests (pending state, foreign owner/files, cancellation, shared lease and fixed window commands).
- `androiddisplay`: all four top-level tests, including landscape native frame and pointer bounds.
- `guestdesktopbridge`: `TestDynamicAndroidPolicyRejectsOldGeometryBeforeDial`.
- `guestprotocol`: `TestAndroidDisplayFencesContainerRestartAndFixedInput|TestAndroidRotationFixedCommandsGeometryAndIncarnation`.
- PostgreSQL: `TestAndroidAuthorityRejectsRevokedCrossProjectAndViewer|TestAndroidQueueSessionBindingAndLateRevocation`, with the `integration` build tag. These include unauthorized rotation, signed landscape session and mismatched replay checks.

The isolated boot covers one guest and its window manager. Managed cold
startup, native captures in both orientations, browser pointer mapping,
view-only behavior, second-client rotation and revocation, stale frame
export, focused IME delivery, restore and fork behavior remain open.
M6 still requires the managed runs.

## Coordinator execution receipts

Production source `e366886` passed seven actual Linux tests: four androiddisplay, one guestdesktopbridge and two guestprotocol. The initial androidorientation fixture failed because Go testing.TempDir supplies a directory with permissions governed by the process umask rather than the required 0700; unchecked setup then caused a test deadlock. Revision `3a4347a` changes only this fixture: the store creates its private child directory, initialization errors are checked, and the lease-entry wait is bounded. Production permission guards were not weakened. All five corrected orientation tests passed, including two portrait/landscape window-policy subcases. The original failure log remains retained.

At `3a4347a`, actual PostgreSQL execution with the integration build tag passed both authority/session tests, including foreign-project, viewer and foreign-session subcases (package 4.410s). No skips were reported in these selected Linux or PostgreSQL logs. Local receipt directory: `$HOME/.local/share/agents-cloud-orientation-tests`.

| Receipt | SHA-256 |
| --- | --- |
| `androiddisplay-linux-e366886.log` | `9b04cee3e003b7a994978a4ddcf8a61d2296eaa0fe520e237ebc5cb17c351e04` |
| `androidorientation-linux-3a4347a.log` | `26b96e91a143ac7933c604aacfe3771172ffe82c85d2b88b9f363cdb9a5a03e9` |
| `androidorientation-linux-e366886.log` | `8e54cb511d2bdc6891100001b7b19df8c20139ab2a47b0b7a9b543ab072ecba4` |
| `guestdesktopbridge-linux-e366886.log` | `f20a2f0c5e622119de8b35a6d2d05e811b9589c1813a0ef9e9da20715c3981f6` |
| `guestprotocol-linux-e366886.log` | `1aa6e974a56e26e435b2376bcaa5be4b7de4380661ecffaa4c1ad0c2e81728c7` |
| `pg-3a4347a.log` | `8b226ab4df5a80050c8582920dc5635d4c781c5ba69c974213132d76179dd49f` |

These receipts establish the selected code paths with fixtures. They do not establish Android WM behavior, installed image startup, real IME delivery, live browser rotation or fork/restore acceptance. Final source review remains a separate gate.

## UI review correction

A failed pre-rotation session close now remains distinguishable from a submitted/pending rotation. An explicit successful Close access clears only the former block and allows reconnection with the original geometry; it does not imply a rotation occurred. Closing access does not clear a genuine uncertain rotation fence. Concurrent orientation selection is disabled/rejected while closure is pending, and manual selection cannot clear pending rotation. Two additional browser regressions cover failed DELETE → explicit successful close → reconnect, and concurrent selection/pending rotation recovery. Native Go source and its revision-specific Linux/PG receipts are unchanged.


## Final source review

The coordinating implementer reviewed final source
`93848c76fed7cf7f4f6e5fbaaa046c2a1c73f242`: signed geometry/epoch bindings, current
session authority, fixed guest commands, lease serialization, stale pointer/text
refusal, reconnect/session handoff and screenshot invalidation. The review finding
on failed pre-rotation closure was corrected: successful explicit closure restores
reconnect only when there is no pending rotation, and concurrent orientation
selection cannot clear that fence. Root reran both browser controller suites:
27/27 passed with zero skips (243ms), log
`$HOME/.local/share/agents-cloud-orientation-tests/ui-93848c7.log`.
No blocking source finding remains. This is the default implementation review;
no external independent review is claimed. GitHub reported mergeable with no
hosted checks or required review decision. The previously recorded 12 Linux tests
and two PostgreSQL tests remain revision-bound; the final change affects UI only.
Real WM/IME/device/browser acceptance and checkpointed Android execution remain
open. Frames already in transport are not retractable; stale input remains fenced.
