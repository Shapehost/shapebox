# Android input and container persistence — 6 November 2026

The final run [`android-27e65b204143`](evidence/m0-android/android-27e65b204143.json) passed automated and visual input/container-persistence acceptance in **266.48441 seconds**, with cleanup verified. Harness SHA-256: `8d87eeebfdc1e853bbade66a3444ceb3dc1b6a45c35b2e21d70b2cc8a5f2e6df`. Root confirmed clear Settings before HOME, the actual launcher after HOME, and the launcher after restarting the same container. The [separate visual-review record](evidence/m0-android/android-27e65b204143-visual-review.json) binds these observations to the exported frame hashes.

The exact synced marker and setting `600123` survived the restart. The stop still reached its deadline with exit 137; this is not graceful shutdown or a full VM/RAM restore. All five recorded post-boot health checks succeeded immediately in the final run; the revised source additionally bounds and records retries for transient readiness timeouts.

Final visual evidence: [Settings](evidence/m0-android/android-27e65b204143-input-settings.png), [HOME result](evidence/m0-android/android-27e65b204143-input-home.png), [restart result](evidence/m0-android/android-27e65b204143-persistence-restart.png), and [initial screen](evidence/m0-android/android-27e65b204143-android-screen.png). Earlier receipts/images below remain unchanged and retain their original limitations.

## Earlier automated pass and visual limitation

Run [`android-e49327013fcb`](evidence/m0-android/android-e49327013fcb.json) passed in 219.67045 seconds with cleanup verified. Harness SHA-256 is `be43fc11b5068bd0ddd0aba441077cf8fa93c43535bb57c5e4cc6b88bdc12a5b`. The automated assertions prove the focused-activity effect of HOME and selected persisted values across a restart of the same ReDroid container inside the running microVM. Visual input acceptance was not established by this earlier attempt because the captured frames did not settle. It does not prove full microVM cold restart, RAM/device checkpoint restoration or general application durability.

## Observed assertions

The Android 14 focused activity was Settings before HOME input and `com.android.launcher3/.uioverrides.QuickstepLauncher` afterwards. The receipt records the `topResumedActivity` evidence and different decoded screenshots, so success is based on an observed effect rather than the input command's exit status alone.

A known marker retained its exact content including trailing newline, and the changed Android setting retained value `600123` after container restart. Container PID changed from 993 to 4531 with a later start time; boot_completed and ADB recovered, a post-restart screenshot decoded, and LMKD was running with PID 18. The same writable data/runtime paths were retained.

**The stop was not graceful.** After the 30-second Docker stop deadline the recorded container exit code was 137, with `OOMKilled=false`; the harness had issued sync beforehand. The result establishes persistence of these explicitly synced values after this bounded forced stop. It does not establish graceful Android shutdown, arbitrary in-flight write durability or crash consistency for all applications.

Exported 720×1280 screenshots:

- [Initial Android screen](evidence/m0-android/android-e49327013fcb-android-screen.png).
- [Settings before HOME](evidence/m0-android/android-e49327013fcb-input-settings.png).
- [Home after input](evidence/m0-android/android-e49327013fcb-input-home.png).
- [After container restart](evidence/m0-android/android-e49327013fcb-persistence-restart.png).

The harness validated PNG structure/dimensions and hashes. Root visually reviewed the frames and found a limitation: Settings was captured with a splash overlay, and the post-HOME frame still showed the Settings transition despite the launcher being the top resumed activity. The restart frame showed the home screen. Therefore this earlier automated run passed without visual input acceptance. Render-settle handling and the final rerun above resolved that gap; original receipts/images remain unchanged.

## Preserved failure and correction

First attempt [`android-3bb6909c2fc5`](evidence/m0-android/android-3bb6909c2fc5.json) failed after 148.457508 seconds at Settings focus detection, with cleanup passing. Boot/ADB/PNG checks passed but interaction/persistence did not. The initial harness omitted individual focus-probe output; the corrected revision understands Android 14 `topResumedActivity` and retains bounded probe diagnostics. Both attempts remain part of the record.

## Remaining gates

This increment extends M0-06 interaction evidence but does not complete M0-10 or the milestone exit. Android full-VM cold persistence, coordinated RAM/device/all-writable-disk recovery, clock/session behavior, representative app workloads and 100 counted Android cycles remain open. Original independent dedicated-host and broader fault/compatibility requirements remain unchanged. Parent preservation was rechecked before this run; root verified the post-run baseline of eight containers, 55 services and normalized firewall rules unchanged; source and PNG hash validation passed. Final source `c38e420cb53b5584ea49e3d8fa84602843f60320` passed root review; [PR #9](https://github.com/ccycv/agents-cloud/pull/9) merged as `6530da2`. The final automated/visual interaction acceptance is now complete; the broader gates remain open.

The render-settle revision's next run, [`android-1fb8f4459f1f`](evidence/m0-android/android-1fb8f4459f1f.json), failed before input after 202.521128 seconds; cleanup passed. A bounded eight-second post-boot command timed out after the LMKD-status stage. The exact failing command was not yet established from that receipt, so it is not labelled a confirmed `pidof` failure. The worker added bounded post-boot readiness retries and command-argument diagnostics; the final run above passed. This attempt provides no new visual input acceptance and does not erase the earlier automated persistence result or its visual limitation.
