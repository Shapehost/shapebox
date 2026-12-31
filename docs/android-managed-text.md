# Managed literal Android text input

The plan requires typing as a product operation. Android's ordinary `input text`
command translates `%s` and uses a virtual key map, so it cannot provide general
literal Unicode text. The source-owned managed IME in this change uses
`InputConnection.commitText` instead. The UI accepts a textarea and sends exactly
1–4096 UTF-8 bytes, including Unicode, emoji, percent signs, tabs and newlines.
NUL and malformed Unicode are rejected; no normalization or percent substitution
is performed. See the [AOSP Android 34 input implementation](https://android.googlesource.com/platform/prebuilts/fullsdk/sources/+/refs/heads/androidx-compose-integration-release/android-34/com/android/server/input/InputShellCommand.java)
for the key-map limitation that prompted this prerequisite.

## Authority and literal transport

`text` is a typed action on the existing Android action endpoint, with its literal
`text` field included in the durable command hash and execution grant. Control
permission, authenticated session, project/machine identity and the exact v2
boot/agent/container incarnation remain required. Existing actions omit the new
empty field, preserving their serialization. Older implementations reject the
unsupported action/field. No raw shell, ADB address, arbitrary keycode, package,
input method or executable is tenant-selectable.

Before and after injection the guest verifies the exact container incarnation,
root-owned protected client artifact, actual installed helper APK digest,
helper UID and current default input method. The container's configured user is
inherited from the pinned image and is not assumed to be root. Helper commands
explicitly use `docker exec --user 0`; the Android client independently checks its
actual UID is zero. Its only executable is the fixed `app_process` client class
from the pinned APK. Text travels over bounded stdin framing, never argv,
environment, stdout, stderr or diagnostic messages. The client has an eight-second
limit for one invocation. Verification after a timely reply uses the
remaining time under the original signed 30-second command deadline.
Output over 64 bytes, cancellation or any failed check leaves the
operation unconfirmed. The guest never resends text.

### Java runtime for the pinned image

The reviewed Android 14 image declares no Docker environment entries.
Android init exports the runtime directories and loads generated class
paths during boot. A separate `docker exec` process does not inherit
those exports. [AndroidRuntime](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-14.0.0_r1/core/jni/AndroidRuntime.cpp#1215)
checks the ART, internationalization and time zone roots before it starts
the VM. The package and settings probes in this image use the native
`cmd` utility, so their success cannot establish that Java can start.

The [guest launcher](../internal/androidtext/runtime_linux.go) supplies
fixed runtime paths and the verified APK to one `app_process` invocation.
It never sources a file under writable `/data` or imports another process's
environment. The profile and inspected image must both match the
[reviewed image](../internal/androidruntime/startup.go).

When reviewing a new image, verify its archive and image ID, inspect
`init.environ.rc` and derive the two boot paths from the image's
`etc/classpaths/bootclasspath.pb` fragments. Follow Android's
[derive_classpath order and SDK filters](https://android.googlesource.com/platform/packages/modules/SdkExtensions/+/refs/tags/android-14.0.0_r1/derive_classpath/derive_classpath.cpp#58).
Read ART first, then the system fragment and the other APEX fragments
in pathname order. Include each fragment once. Keep the order of its
eligible entries for each class path. Check that each jar exists in the
image, then hash the colon-separated paths without a trailing newline.

For SDK 34 the 21 fragments supply 35 boot jars. The first 12 also form
the dex compiler boot path. Compare the independent digests with
`TestPinnedAndroidRuntimePaths` and recheck the [disposable text
probe](runbooks/android-disposable-first-boot.md#optional-input-checks-on-disposable-clones)
before the managed pilot.

The IME exposes no text broadcast or receiver. Its service requires Android's
`BIND_INPUT_METHOD` permission. A single bounded Unix-socket worker accepts only
UID 0 peers; the client verifies the socket peer matches the freshly verified
helper UID before sending text. A typed acknowledgment must carry the exact
operation ID. On the main thread the helper checks for an active
[editor and input connection](https://developer.android.com/reference/android/inputmethodservice/InputMethodService#getCurrentInputConnection()).
It refuses the request before calling `commitText` if there is no editor,
no connection or only a [key-event input target](https://developer.android.com/reference/android/text/InputType#TYPE_NULL).
The helper never falls back to generating keys.

The fixed client recognizes two single-frame replies. Code 1 confirms a
commit and code 2 confirms refusal before dispatch. Both require the
original operation ID and end of stream. The guest rechecks the helper,
selected input method and container before reporting either outcome.
A refused text action or a rotation refused under the display lock for a
stale epoch produces a completed execution with exit code 1 and empty
output. A lost reply, deadline, changed identity or unsuccessful commit
leaves the outcome unconfirmed. The acceptance driver cannot credit an
unknown outcome as a refusal.

The Android panel matches an input admission to the selected machine,
project and current start operation. It compares the operation ID and
command digest again on the final read, including the nested result.
A verified text refusal lets the user focus a field and submit new text.
A verified stale rotation invalidates the display. Use **Connect** to
refresh it before rotating or typing. Neither path retries the action
or reports delivery. A conflicting admission, a missing runtime pin
or an uncertain result keeps the operation pending. **Check same
operation** reads that admitted ID again.

Each operation creates a private marker, syncs the file and containing directories,
and then attempts input. A repeated operation ID cannot inject again across IME
restart. The marker set is capped at 4096 operations per retained helper data
volume and fails closed at that limit. There is no automatic marker deletion or
unsafe replay reset. A retention/upgrade protocol is a separate future task.
The helper stores no text in those markers and emits no payload logs.

The UI clears its textarea when submitting and never echoes text in status, but
the literal payload remains in the existing private command/operation retention
store. An unknown result keeps the same operation identity. A successful result
means the protected input connection accepted the commit request, not that the
application displayed or persisted it; the UI explicitly asks the operator to
verify the focused Android field.

## Pinned image and startup prerequisite

Package `com.agentscloud.textime` is nondebuggable and has no requested app
permissions or launcher activity. Tenant APK install, uninstall and launch reject
that reserved name; ordinary package lists hide it. Startup installs only the
pinned helper, enables its fixed component for Android user 0 and verifies the
actual installed bytes and selected default IME. Every setup command is fenced to
one running container ID/PID/start-time/configuration. Existing foreign paths,
symlinks, hardlinks or content are refused rather than overwritten.

The [30 December test build](reports/evidence/android-text-ime-build-2026-12-30.json)
is 16,849 bytes, with SHA-256
`c2b9ade73ba122ad427d5f6d8daa78a1b0f71f3af9707590de651e9b2fd00cd1`.
The [offline builder](../scripts/lab/build_android_text_ime_apk.py) used
the same seven tools and five runtime inputs as the
[previous build](reports/evidence/android-text-ime-build.json). It generated a
new disposable signer, verified the package and signature, and removed
the signing key. Keep the APK matching the reviewed digest. Building
again creates a different signed artifact.

Use fresh app data with this candidate. Keep older images and their
matching IME, guest and validator together. Never replace an existing
IME with this differently signed helper. The artifact has no production
signing or in-place upgrade approval.

The rootfs builder now requires the pinned helper alongside the offline Android
archive for persistent Android:

```sh
bash scripts/lab/build-android-rootfs.sh --persistent-android GUEST_AGENT REDROID_TAR REDROID_SHA TEXT_IME_APK TEXT_IME_SHA
```

It embeds the helper at `/usr/local/share/agents-cloud/android-text-ime.apk` and
includes its exact digest in the candidate manifest. Current candidate validation
requires that file and pin. Earlier immutable source/binary bundles remain
unchanged and retain their own historical validators. A new composed bundle and
fresh candidate must be reviewed before testing this path.

## Validation and open gates

Native androidtext, androidops, androidruntime, guestexec, machines and httpapi
tests pass. Twelve Android UI tests and 31 Android Python tests pass. Java protocol
checks ran during the offline APK build: literal Unicode/percent round trips,
malformed UTF-8, every partial frame, byte bounds, peer UID rules, exact reply ID,
no focused connection, canceled dispatch and duplicate dispatch refusal.
Linux-only tests compile for ARM64 and cover fixed stdin/argv, bounded deadline,
helper replacement, changed default IME, foreign staging paths, cancellation and
unknown acknowledgments. PostgreSQL integration source includes text in the
viewer, foreign-project and foreign-session denial checks; compile-only selection
is not credited as execution.

The [Linux and PostgreSQL results](#reviewed-linux-and-postgresql-evidence)
below cover the earlier implementation. The current v5 test helper was
installed and selected on a [fresh isolated boot](reports/android-first-boot-2026-12-30.md#fresh-input-recheck).
The no-editor probe failed before the observer could verify a refusal.
Selection alone cannot establish that the IME has a listening socket.
Service binding, peer checks, focused text entry, browser verification
and replay protection still need live evidence.

The isolated probe also checks rotation and stale display epochs after
a verified refusal. It has yet to reach those checks. Managed orientation,
fork and repeated suspend and resume need their own evidence.

## Reviewed Linux and PostgreSQL evidence

The separate storage-identity reviewer inspected exact source `e2a11fd` and
reported no blocking findings. The coordinator executed six top-level native
Linux ARM64 tests at that revision: all four `internal/androidtext` tests,
`TestTextSetupRunnerFencesCurrentIncarnation`, and
`TestAndroidActionRejectsSameIDRestartBeforeMutation`. All passed without skips.
The exact test binary SHA-256 pins were:

- `androidtext.test`: `8a41810b207706f0a16a44f26e1b00d4fb29fe4bb86bdf3fdd19f25ca7ea02c9`.
- `androidruntime.test`: `4dc09f9816accc046a107fbde7bf1c871688373895d3aa52ec53fb3cae1ede63`.
- `guestprotocol.test`: `a9e9f897e98e4f54903704cd108dcc96cb6bcc0a1788a298a9258bd5723a8bfa`.

Both actual PostgreSQL integration tests also passed without skips, package time
5.035 seconds:

```sh
go test -tags=integration -count=1 -v ./internal/machines -run 'TestAndroidAuthorityRejectsRevokedCrossProjectAndViewer|TestAndroidQueueSessionBindingAndLateRevocation'
```

The documentation agent read and hashed these four retained logs under
`$HOME/.local/share/agents-cloud-text-ime-tests`:

| Log | SHA-256 |
| --- | --- |
| `androidtext-linux.log` | `da385008f466240760e2a2dd234e5fbfbf1009f28f74afdbf10c94207c8717bf` |
| `androidruntime-linux.log` | `caf6f169258e89cdae1b0f8655a7a4d3388125dfba3e25bf7728c35f5e504d8c` |
| `guestprotocol-linux.log` | `aa29862c300f21832a4151d69ff5d61dcf5fa24e8fe4eb73d63f6d24a5e8eef3` |
| `pg-review.log` | `a315644afee023264d9edff907edecca18337454fa99e87f8cf287b4c75956b0` |

These runs supersede the earlier test-execution-pending status. The prior
integration-tag compile-only invocation remains uncredited as execution.
Linux tests use controlled backends and do not establish real Android IME
installation/binding, SELinux socket behavior, focused-app delivery, browser
acceptance or durable device replay. Those gates remain open. This evidence
update changes no executable code or immutable helper APK and performs no runtime
mutation.

## Literal text in Chromium on 26 December

The [recovery test](../scripts/lab/android_recovery_browser_test.mjs)
loaded the shipped UI in Chromium 151.0.7922.34 with intercepted API calls.
A 4,097-byte draft stayed in the textarea without submission. A 4,096-byte
value starting with U+FEFF and containing literal percent sequences, Chinese
characters, an emoji and a newline arrived unchanged in one POST with the
current runtime binding and display epoch. The first status reply named
another container epoch. The UI kept the same operation pending and the
second status read completed it. None of the three status messages echoed
the probe marker.

With `SHAPEBOX_PLAYWRIGHT_MODULE` set to the Playwright entry point,
`node --test scripts/lab/android_recovery_browser_test.mjs internal/httpapi/android_ui_test.mjs`
passed 28 tests without skips. Without that setting the Chromium case skips.
The HTTP API and Android operation Go suites also passed.

The [version 2 browser receipt](../scripts/lab/android_api_fixture.py)
requires a focused Android package, matching submitted and observed hashes
of the prescribed text and one occurrence after replay. The browser test
does not exercise the server, IME or focused app. That receipt remains open.
