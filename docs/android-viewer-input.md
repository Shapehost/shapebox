# Managed Android viewer, input and screenshots

This slice adds a bounded native Android viewer, fixed input actions and native PNG screenshot download. It reuses the existing desktop session and transport authority rather than placing continuous frame traffic on the exec queue. It does not provide scrcpy streaming, audio, text injection, clipboard, logcat, multi-touch, display resize, or Android fork acceptance.

## Authority and compatibility

Project viewers may create immutable view sessions; owners, administrators and operators may request control. Existing session/CSRF checks, one-use tickets, current runtime qualification and reservations, 30-second renewable attachment leases and independent five-second authorization checks remain in force. A project retains at most 1,024 desktop session records, with four live sessions per authentication session or machine, and one active attachment per machine. Session lifetime is at most 30 minutes and idle transport closes after 60 seconds. Input capability cannot be added to a view attachment.

Android machines with the exact approved Android shape and pinned kernel receive the explicit signed `android-rfb3.8-raw-v1` policy at 720×1280. Legacy desktop policy and serialized requests remain unchanged at 1280×800. Older validators reject the unknown Android policy. The trusted gateway requires ServerInit geometry to match the authorized policy exactly and independently rejects all viewer keyboard/pointer messages, unsupported encodings, clipboard, resize and extension messages. The helper additionally requires its owned Android boot profile for native Android sessions.

The viewer candidate builder includes the separate `android-desktop.service` artifact in its checksum manifest; the matching validator requires this service pin and refuses an older candidate missing it. The already frozen controller/APK builder and its historical candidates remain separate.

The Android guest service uses the existing host-CID-only desktop vsock port 1025. It creates no TCP listener. Its display epoch hashes the full pinned image/profile, guest boot, container ID, container PID and start timestamp. Discovery, opening and renewal validate this identity; each capture and input repeats the container check. Replacement or restarting the container invalidates the old session. A separate service instance has a fresh agent epoch, preventing reuse after service restart.

## Bounds and fixed operations

The guest only executes fixed `/system/bin/screencap -p` and allowlisted `/system/bin/input` operations through guest-owned Docker against the exact container ID. No tenant executable, host path, shell, Docker option or ADB endpoint is accepted. Capture output is limited to 4 MiB and PNG dimensions are checked before pixel allocation. Every returned frame covers the full native 720×1280 canvas, containing fewer pixels than the existing desktop budget. Frames are generated at most once every two seconds and pass through the existing 2 MiB/s paced relay with bounded chunks and backpressure.

Control supports tap, drag/swipe and Home, Escape/Back, arrows, Enter and Backspace. Coordinates must remain inside the native display; swipes last at most one second. Incomplete gestures are discarded on disconnect, and gestures held longer than five seconds are not submitted. Input actions are paced to at most ten per second; a stream exceeding 256 protocol messages per second closes. Keyboard text injection and all other key codes are unavailable. The guest service is limited to 256 MiB, 32 tasks and one CPU worth of execution inside the already reserved Android VM. Frame streams use the desktop lifetime/cancellation fence, independently of lifecycle/exec gates, and backend goroutines join before releasing ownership.

## Native screenshot download

The browser enables **Download native screenshot** only after a complete, validated 720×1280 frame has flushed. It copies that complete canvas with its current session, connection serial and frame-receipt timestamp; the PNG keeps native dimensions. A minimal documented noVNC patch emits the completed-frame event; upstream archive provenance and the patched file hash are retained in the vendor provenance file.

Disconnect, revoked access, stale runtime, session closure or a replacement attachment clears the saved frame and disables export. An asynchronous PNG encode checks the same session/connection identity again before download, preventing a late callback from exporting a revoked frame as current. The download is a snapshot of the last fully received frame, not an independently timestamped guest capture or a separate HTTP screenshot endpoint.

## Validation boundary

Native race tests cover policy/hash and exact-geometry isolation, complete native frames, hostile viewer input, fixed control actions, canceled gestures, PNG/input bounds and bridge policy substitution. Browser controller tests cover session-bound export, initial/foreign-size frame rejection and late encoding after disconnect. Linux compilation covers the fixed guest service and container-restart fences. PostgreSQL, actual Linux execution and real browser/device acceptance are recorded separately by the coordinator. This implementation does not close M6 until the managed runtime gates pass.
