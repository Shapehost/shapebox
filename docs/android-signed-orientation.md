# Android signed orientation

Implementation source: `e366886caf5b2a3cf51f87ef4afab6c727be347a`. This implements the M6 orientation control; it does not establish managed Android/device acceptance.

## Contract and authority

`POST /v1/projects/{project}/machines/{machine}/android/actions` accepts `action: "orientation"`, `orientation: "portrait" | "landscape"`, `display_epoch`, the current Android binding and the existing operation key. It uses the existing control-role, authenticated-session, current machine/container incarnation, durable queue/grant and late-revocation checks. No arbitrary dimensions, shell, ADB or keyevent options are added. `describe` returns a display snapshot with epoch, orientation, dimensions and readiness.

Only native portrait 720×1280 and landscape 1280×720 are supported. Desktop session creation accepts optional `orientation: "landscape"`; omission retains the existing portrait policy and legacy request hash. The selected exact policy is signed through desktop admission, discovery, authorization and relay. The guest refuses a signed policy that differs from its current display state. Linux desktop policy remains unchanged.

Queued literal text now also requires the current `display_epoch`. The signed command hash covers this field. Earlier text payloads without the field fail closed; update clients alongside this guest/control-plane change. Existing non-text/non-orientation serialized requests remain unchanged. Old guests reject the unsupported action rather than interpreting empty raw argv.

## Rotation and frame fencing

The guest uses a root-owned private `/run/agents-cloud-android-display` store, atomic snapshots and a cross-process flock. The owner derives from boot and exact container incarnation. Rotation takes the exclusive lease, publishes a new not-ready epoch before invoking fixed window-manager commands, then confirms the native PNG dimensions before publishing ready. Capture, pointer injection and literal text take shared leases against their exact expected snapshot. Rotation waits for current operations; stale operations cannot acquire a lease afterward.

An interrupted or failed rotation leaves the new epoch not ready. It does not return to the prior epoch or automatically repeat the action. A fresh describe and explicit new rotation operation can recover using the new epoch. Unknown outcomes retain the existing operation identity in the UI.

Cold startup sets portrait, locks user rotation and disables application orientation requests after the managed IME is ready. The fixed commands are `wm set-ignore-orientation-request true` and `wm user-rotation lock 0|1`; query responses are checked exactly. Capture verifies the window policy, and pointer injection additionally verifies actual PNG dimensions before dispatch. The supported command/query semantics are documented in the [AOSP window-manager shell implementation](https://android.googlesource.com/platform/frameworks/base/+/a42e14ce6379/services/core/java/com/android/server/wm/WindowManagerShellCommand.java). The pinned Android image still requires actual-device validation of these commands.

Each RFB connection retains immutable geometry and display epoch. A watcher cancels connections whose epoch changes or becomes unavailable. Old pointer input is rejected even before transport closure. A frame captured before rotation remains associated with the old attachment; transport bytes already sent cannot be retracted. The initiating browser clears its canvas/export and closes the prior desktop session before admitting rotation. A failed session close prevents the handoff. Reconnection explicitly creates a session for the selected signed geometry; native screenshot export requires a complete frame and invalidates asynchronous exports on disconnect/rebind.

## Validation and remaining gates

Local native tests passed for `androidorientation`, `androiddisplay`, `androidops`, `androidruntime`, `guestdesktop`, `guestdesktopbridge`, `guestexec`, `guestprotocol`, `hostruntime`, `httpapi` and `machines`. Linux-only assertions are not credited by native macOS execution. The two browser-controller suites passed 25 tests:

```sh
node --test internal/httpapi/android_ui_test.mjs internal/httpapi/desktop_ui_test.mjs
```

Static Linux ARM64 test binaries compile from the exact source above. The coordinator's local receipt is `/Users/cristian/.local/share/agents-cloud-orientation-tests/build-receipt.json`; actual Linux and PostgreSQL execution remain pending. Focused selections:

- `androidorientation`: all five top-level tests (pending state, foreign owner/files, cancellation, shared lease and fixed window commands).
- `androiddisplay`: all four top-level tests, including landscape native frame and pointer bounds.
- `guestdesktopbridge`: `TestDynamicAndroidPolicyRejectsOldGeometryBeforeDial`.
- `guestprotocol`: `TestAndroidDisplayFencesContainerRestartAndFixedInput|TestAndroidRotationFixedCommandsGeometryAndIncarnation`.
- PostgreSQL: `TestAndroidAuthorityRejectsRevokedCrossProjectAndViewer|TestAndroidQueueSessionBindingAndLateRevocation`, with the `integration` build tag. These include unauthorized rotation, signed landscape session and mismatched replay checks.

Actual cold startup, WM command compatibility, portrait↔landscape native captures, browser pointer mapping, view-only behavior, second-client rotation/revocation, stale frame export, focused IME delivery and restore/fork behavior remain open. No runtime was mutated by this change. Existing lab admission/resource guards and immutable candidate bundles remain unchanged; M6 is not complete.
