# M6-04 sample Android apps (proposed set)

Status: **source and offline builds only.** No app has been installed on any
Android runtime. **The supported sample-app set is an owner decision**: the set
below is a proposal for that decision. It does not decide it. The decision is the "Supported
sample apps" sign-off in the
[M6/M7 exit-gate audit](reports/m6-m7-exit-gate-audit-2026-11-30.md) (slice
M6-S2). The audit is in PR #835 and may not be merged yet.

## Proposed set

| Name | Fixture | Package | What it represents | Expected result on the x86_64 runtime |
|---|---|---|---|---|
| `kotlin-durable` | `fixtures/android-kotlin-durable` | `com.agentscloud.kotlindurable` | A Kotlin app (Kotlin 2.4 with the full, unminified stdlib) that keeps durable app data in a file and in SharedPreferences | Installs, launches, writes data, and keeps it across fork and clean stop/start |
| `jni-durable` | `fixtures/android-jni-durable` | `com.agentscloud.jnidurable` | A Java app whose durable record is written, read and checked by x86_64 native code (`lib/x86_64` only) | Same as `kotlin-durable`; every value on screen is computed natively |
| `arm-only` | `fixtures/android-arm-only` | `com.agentscloud.armonly` | An app with native code only for `arm64-v8a` and `armeabi-v7a` | Refused before installation with `apk_native_abi_unsupported`; never installed |
| (existing) probe | `fixtures/android-api-probe` | `com.agentscloud.apiprobe` | Plain Java launcher app used for input, RAM-continuity and graphics checks | Installs, launches, keeps RAM state across warm resume |

All four request no permissions, are not debuggable, disable backup and run no
services. None of them makes network requests. The guest has no NIC anyway.

Things the owner should consider when deciding the set:

- Whether one Kotlin and one JNI app are enough, or whether a third-party app
  (for example an open-source APK pinned by hash) is also wanted. A third-party
  app adds a supply-chain input and needs its own review.
- Whether the ARM-only refusal belongs in the supported set (it is a
  limitation check, not a supported app) or only in the limitations
  evidence.
- The refusal check depends on the typed pre-install ABI refusal (audit slice
  M6-S1). That code is in another PR. Until it lands, the product refuses an
  ARM-only APK only in the package manager, without the typed code, and the
  driver's `M6-04.app.arm-only.abi_refused` assertion fails. That failure is
  correct: the run is meant to show the typed refusal.

## AC durable screen v1

Both durable fixtures draw the same screen, so the driver
(`internal/androidacceptance/durable.go`) can read it from a native RFB frame
without OCR. The view is split into four bands of height `H/4`; the last band
also takes the remainder:

1. The app's identity colour: Kotlin RGB(150,110,210), JNI RGB(60,170,170).
   A tap that starts and ends in this band writes the next generation.
2. The record state: `none` RGB(120,140,160), `ok` RGB(60,180,75) or `bad`
   RGB(220,50,50).
3. Sixteen equal cells, most significant bit first. White RGB(250,250,250) is
   1 and black RGB(20,20,20) is 0. The high byte is the generation (1–255) and
   the low byte is the check.
4. The identity colour again, with a small label at the bottom.

The record is exactly `AC_DURABLE_V1 <package> <generation>\n`. The check is
the low byte of FNV-1a-32 over that record. The golden values are 32 and 231
for the Kotlin app at generations 1 and 2, and 220 and 115 for the JNI app.
The fixtures' JVM tests, the builder tests and the Go driver tests all assert
these values.

- `none` is shown only when no record exists: a fresh install, or reset app
  data.
- `ok` is shown only when the stored bytes are exactly the canonical record.
  For Kotlin, SharedPreferences must also hold the same generation.
- `bad` is shown for anything else: partial writes, mismatches, read errors or
  an oversized file. The app never writes over a `bad` record.

A write goes to a temporary file, then fsync, rename and a directory fsync. The
Kotlin app then commits SharedPreferences synchronously. The screen always
shows what was read back from storage after the write, never RAM state.
`onResume` reads storage again, so after a cold boot the screen shows only
what survived.

## Pinned offline builder

`scripts/lab/build_android_sample_apks.py` follows the pattern of the existing
probe, counter and IME builders. It uses installed tools only, hashes every
tool and input before and after the build, bounds each tool's time and output,
runs the fixture JVM tests, signs with a disposable key that is deleted with
the scratch directory, checks identity, permissions, debuggability, native
ABIs and size, and writes one build receipt per APK plus `sample-set.json`.
It never installs anything, contacts a device or uses Docker.

| Input | Pin |
|---|---|
| Android build-tools | 37.0.0 (aapt2, d8 9.2.4, zipalign, apksigner) |
| Android platform | android-34 (`targetSdkVersion` 34, `minSdkVersion` 26) |
| NDK | 27.1.12297006 (clang 18, `--target=*-linux-android26`) |
| Kotlin compiler | 2.4.21 (`kotlin-compiler-2.4.21.zip` from the JetBrains GitHub release, SHA-256 `7cc140e76daf416a0424a5557f99afd7ca89ebd463ea1101261e3e01c33e75cd`, matching the release's published digest) |
| JDK | Temurin 17.0.19+10 |

Why build-tools 37.0.0 when the older fixtures use 34.0.0: the d8 in 34.0.0
(R8 8.2) cannot read Kotlin 2.4 metadata. It prints about 1.6 MB of warnings,
which is more than the builder's 1 MiB tool-output bound. d8 9.2.4 in 37.0.0
reads it cleanly. The older fixtures are unchanged.

Container image: the existing fixtures pin local tool trees by hash, not a
container image. These builds ran the same way, on the Mac. `golang:1.27.3`
has no JDK, SDK or NDK. Building in a labci container would need a **different
image**, for example a pinned Temurin 17 image with the SDK, NDK and Kotlin
archives added and pinned by hash. That image is not part of this change.

```sh
python3 scripts/lab/build_android_sample_apks.py \
  --sdk /Users/cristian/Library/Android/sdk \
  --jdk /Users/cristian/.local/share/mise/installs/java/temurin-17.0.19+10 \
  --ndk /Users/cristian/Library/Android/sdk/ndk/27.1.12297006 \
  --kotlinc /Users/cristian/.local/share/kotlinc-2.4.21/kotlinc \
  --output <new-private-output-directory>
(cd scripts/lab && python3 -m unittest -v test_build_android_sample_apks.py)
```

### Reproducibility

The unsigned, aligned APK (the payload) is assembled deterministically: aapt2's
entries, the dex files and the stripped native libraries, in a fixed order with
fixed timestamps. Native code is built with `-ffile-prefix-map`,
`--build-id=none` and `llvm-strip --strip-all`. Two builds from the same
source and tools therefore give the same `payload_sha256`. As with the
earlier fixtures, each build signs with a new disposable key, so the signed
`apk_sha256` differs between builds. Pin the exact signed APK of one build.
A later build cannot update an earlier installation.

Two builds of builder `006f293c…` (`build-a` and `build-b`), retained under
`/Users/cristian/.local/share/agents-cloud-m6-samples/`, had identical
payloads. `build-a` is the pinned set:

| APK | Bytes | Signed APK SHA-256 (build-a, pinned) | Payload SHA-256 (both builds) |
|---|---|---|---|
| `kotlin-durable.apk` | 671,948 | `3d260da8657d9fece9c608301c8b3b0ce1e73dd8c60ddb0f355f90f9a859902d` | `65d0ee232d26b6126ece7715da52e52791a1696e2895d19f5cd251632b34c9aa` |
| `jni-durable.apk` | 12,565 | `0338f70e3a8f3e4d77faa9ca4d48b2853fcf94f04c5b07ef10fcf2809be1117e` | `b66e66425ef31d982eac08212320159d391332c5e6871b7e69442ab92e8d09e1` |
| `arm-only.apk` | 8,544 | `b8d5b2c5b4b23ea301ad25ce5297cef757dc5ceff76583e91ebde1b332e17056` | `3b5f3197565111b355ab4d30831e9930fb64ccf9606b52edf1c7233364b8a0fd` |

The receipts for `build-a`, `sample-set.json`, and a reproducibility record
comparing both builds are in
[evidence/android-sample-apks-2026-11-30](reports/evidence/android-sample-apks-2026-11-30/).
The receipts record the source, tool, runtime-input and native-library hashes,
the JVM test output and the signature verification.

## What this does not show

- No app has run on Android. The JVM tests cover the record rules and the
  screen model only. The native read/write path, the fsync behaviour and the
  screen rendering are checked first by the managed acceptance run (see
  [android managed acceptance](runbooks/android-managed-acceptance.md),
  M6-04 steps).
- The ARM-only refusal needs M6-S1 (see above).
- The durable checks show that data survives a clean stop/start and a fork
  taken while the machine is stopped. They do not show behaviour after a crash
  or power loss.
