# Ordinary-launcher Android API probe

`fixtures/android-api-probe` is a small source-owned input for permissioned APK installation, ordinary package launch, viewer input and native screenshot acceptance. It is separate from the managed RAM-counter fixture, which requires an explicit `run_id` and retains its unchanged startup/persistence fences.

The probe's package is `com.agentscloud.apiprobe`, with launcher activity `com.agentscloud.apiprobe.MainActivity`. It requests no permissions, is not debuggable, disables backup and cleartext traffic, and accepts no special launch extras. It stores no files, makes no network requests and runs no background services. Opening it through the ordinary typed package launch shows a title, a tap-count button and a colored horizontal-swipe area.

A successful visible input check increments **Tap count: 0** to **Tap count: 1**, changes **Swipe: none** to **Swipe: left** with a green area, then to **Swipe: right** with an amber area. Horizontal gestures must travel at least 48 pixels and exceed their vertical movement. Canceled or additional-pointer gestures do not update state. The counter saturates at one million. State is activity-local and resets on activity recreation; this app is not a RAM restore, persistence or checkpoint probe. Home/Back checks should observe normal Android navigation separately.

Build offline with `python3 scripts/lab/build_android_api_probe_apk.py --sdk /absolute/android-sdk --jdk /absolute/jdk --output /absolute/fresh-output`. It uses installed Android 34 tools and JDK 17, records input hashes, runs JVM bounds/transition checks, creates a disposable signing identity, verifies APK signing/package/launcher/no-permission/non-debuggable properties, and deletes the signing key with the scratch directory. It never installs, contacts a device, or invokes host Docker. Each build has its own signing identity, so treat its exact APK hash as the pinned input; do not assume a later build can update an earlier installation.

## Prepared artifact

Source `8444187` built `/Users/cristian/.local/share/agents-cloud-android-api-probe-final-20261115/android-api-probe.apk` (12689 bytes), SHA-256 `9f7b65df0bb61c78a4a0a6891d5670e1a6d56c2565e6a870bd3d8e3170a17f2b`. The adjacent `build-receipt.json` records exact source/tool hashes, signature verification and the passing `ProbeState bounds and visible transitions` JVM result. The current product `androidops.APKPackage` parser accepted the actual APK as `com.agentscloud.apiprobe`.

The first attempted build used Java lambdas unsupported by the installed Android stub bootclasspath and failed before producing an APK. That failed directory remains preserved at `/Users/cristian/.local/share/agents-cloud-android-api-probe-draft-20261115`; the final source uses ordinary listener classes. Compilation and parser checks do not prove Android execution. No installation, visible input, screenshot or device acceptance has run yet.
