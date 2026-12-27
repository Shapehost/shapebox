# M6-04 sample Android apps (proposed set)

Status: **offline builds and host tests only.** No app has been installed on any
Android runtime. **The supported sample-app set is an owner decision**: the set
below is a proposal for that decision. It does not decide it. The decision is the "Supported
sample apps" sign-off in the
[M6/M7 exit-gate audit](reports/m6-m7-exit-gate-audit-2026-11-30.md) (slice
M6-S2). The [managed acceptance runbook](runbooks/android-managed-acceptance.md) describes the installed checks.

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
- The [typed pre-install refusal](../internal/androidops/contract.go) is
  implemented. The managed driver requires the expected refusal code and
  package, then verifies that the package is absent from the installed list.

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

- `none` requires an absent durable directory and, for Kotlin, an absent
  preference. A directory without its record suggests an interrupted write.
- `ok` is shown only when the stored bytes are exactly the canonical record.
  For Kotlin, SharedPreferences must also hold the same generation.
- `bad` is shown for anything else: partial writes, mismatches, read errors or
  an oversized file. The app never writes over a `bad` record.

The first write must create the directory. Both apps refuse a leftover
`record.tmp` and create that name exclusively for each write. They sync
the temporary file, rename it and sync the directory. Read failures also
set the failure flag. These checks assume a single writer in private app
storage. The
Kotlin app then commits SharedPreferences synchronously. Both activities display a failed write as `bad`
even if a subsequent read succeeds. The failure survives activity recreation
within the process. Restoring saved activity state also restores a recorded
failure. Process death before state is saved can still lose the error.
After a cold boot the driver must check storage again.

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
  --sdk $HOME/Library/Android/sdk \
  --jdk $HOME/.local/share/mise/installs/java/temurin-17.0.19+10 \
  --ndk $HOME/Library/Android/sdk/ndk/27.1.12297006 \
  --kotlinc $HOME/.local/share/kotlinc-2.4.21/kotlinc \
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
`$HOME/.local/share/agents-cloud-m6-samples/`, had identical
payloads. The table records the historical `build-a` pins.

**Rebuild both durable apps before L15.** Both November builds predate
the [failed-write checks](reports/s31-android-fork-write-2026-12-14.md#fork-uninstall-and-failed-writes-on-26-december).
The managed driver refuses their four known signed durable APK hashes.
The ARM-only refusal fixture is unchanged. Signing an old payload again
changes its hash, so review the source, compiler inputs and new receipts
before selecting the exact signed files for the managed drill.

| APK | Bytes | Signed APK SHA-256 (historical build-a) | Payload SHA-256 (both builds) |
|---|---|---|---|
| `kotlin-durable.apk` | 671,948 | `3d260da8657d9fece9c608301c8b3b0ce1e73dd8c60ddb0f355f90f9a859902d` | `65d0ee232d26b6126ece7715da52e52791a1696e2895d19f5cd251632b34c9aa` |
| `jni-durable.apk` | 12,565 | `0338f70e3a8f3e4d77faa9ca4d48b2853fcf94f04c5b07ef10fcf2809be1117e` | `b66e66425ef31d982eac08212320159d391332c5e6871b7e69442ab92e8d09e1` |
| `arm-only.apk` | 8,544 | `b8d5b2c5b4b23ea301ad25ce5297cef757dc5ceff76583e91ebde1b332e17056` | `3b5f3197565111b355ab4d30831e9930fb64ccf9606b52edf1c7233364b8a0fd` |

The receipts for `build-a`, `sample-set.json`, and a reproducibility record
comparing both builds are in
[evidence/android-sample-apks-2026-11-30](reports/evidence/android-sample-apks-2026-11-30/).
The receipts record the source, tool, runtime-input and native-library hashes,
the JVM test output and the signature verification.

On 2026-12-14, all three retained build-a APK hashes and their packaged
native library hashes matched those receipts. The recorded source files,
builder, tools and runtime inputs also matched. A fresh offline build
reproduced all three payload hashes above and passed both JVM model tests.
The temporary rebuild was removed and build-a remains unchanged.

On 2026-12-16, the [builder](../scripts/lab/build_android_sample_apks.py)
with SHA-256 `c6c4e42badb555561f0bab93c1be1254f6fcf82f34185c26a94217668afd6e13`
reproduced all three payload hashes using the installed toolchain. Each APK
had the same ZIP entries as its pinned counterpart and every decompressed
entry matched byte for byte. All three original signed file hashes matched
the table and apksigner verified each original v2 signature. The temporary
rebuild was removed.

The builder now checks each stripped library's ELF class and machine against
its intended ABI before packaging. It also hashes each fixture's inputs
before compilation and compares them again before writing receipts. All 14
offline builder tests passed, including refusals for a different CPU, wrong
word size and source changes after compilation. Loading JNI code on Android,
checking the UI and measuring persistence through fork, restart and repeated
resume still require the installed drill.

## Offline native storage check

On 2026-12-14, the [host test](../fixtures/android-jni-durable/tests/NativeStoreTest.java)
passed on macOS arm64 with Temurin 17.0.19+10. It compiles the same
[`durable.c`](../fixtures/android-jni-durable/jni/durable.c) for the host.
One JVM writes generation 1 and exits. A new JVM reads the record,
copies it to another directory, advances the copy to generation 2 and
checks the original again. It checks both golden values, rejects writes
outside 1–255 and verifies that damaged records block the model's next write.
The test uses temporary files outside the APK build. The
[hosted job](../scripts/ci/android-durable-models.sh) also requires the
Linux test to finish both JVMs within one minute and print its success line.

```sh
JAVA_HOME="$HOME/.local/share/mise/installs/java/temurin-17.0.19+10" \
  sh scripts/lab/check_android_jni_store.sh
```

## What this does not show

- The host test exercises file and directory sync on the host filesystem. Android x86_64 JNI loading, guest storage,
  Kotlin SharedPreferences and rendering still require the
  [managed acceptance run](runbooks/android-managed-acceptance.md).
  The file copy does not exercise a machine fork.
- The installed run must still verify the ARM-only refusal and app persistence.
  [Local fork and viewer tests](reports/s31-android-fork-write-2026-12-14.md)
  simulate a write to each forked app and verify the stopped source keeps
  its original data on restart. Crash and power loss remain separate cases.
