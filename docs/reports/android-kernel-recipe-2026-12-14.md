# Android kernel build inputs, 14 December 2026

**The build recipe matches. The Android kernel has not been reproduced.**
For the [M0 candidate](../architecture/android-kernel-candidate.md), the
[recorded checksums](evidence/m0-android/candidate-inputs.json) identify
the following files.

| File | SHA-256 |
| --- | --- |
| Original builder at `f16f4b437` | `a6cc3e0af453a8ce305b2f424dcb8e0a153f2f6557698879db4167ad7078f975` |
| Firecracker v1.16.0 base configuration | `adbc70ab5e89213ba00594b12d25e09bdf8bb1ed3c252d7449326bb14c22963b` |
| Final kernel configuration | `c5bb71425e7ec8dbeccebb85aa8caf8f393966c528749307202fd380809ae2b9` |
| Linux 6.1.167 Android kernel | `19d685f5d909939b8ece6716b460847dff755c10bd1d70068169d4a54df56f5f` |

The subsequent [offline ELF review](android-kernel-readback-2026-12-14.md)
checks the recovered kernel against the M0 digest and compiler record.

## Source and build comparison

The Amazon Linux tag still resolved to commit
`b0247852c90459c6b671d5f8305e091a01896677`. An independent download
of the base configuration matched the table. These checks do not verify
a publisher signature.

```sh
git ls-remote --tags https://github.com/amazonlinux/linux.git 'refs/tags/microvm-kernel-6.1.167-27.319.amzn2023*'
curl -fsSL https://raw.githubusercontent.com/firecracker-microvm/firecracker/v1.16.0/resources/guest_configs/microvm-kernel-ci-x86_64-6.1.config | shasum -a 256
for rev in f16f4b437 572d0746b
do
  git show "$rev:scripts/lab/build-android-kernel.sh" | shasum -a 256
  git show "$rev:scripts/lab/build-android-kernel.sh" | sed -n '/^for tool/,$p' | shasum -a 256
done
```

At `572d0746b` the builder hash was
`4dcbb35effc48a7b5793e5b5704557417f50074a6d0df21a345775fb60722753`.
Only the host admission check changed. From the tool checks through
the end of the file, both scripts hashed to
`493fc080994b4ed71c8ef9c456c9e634ed54baf1408ee39d024f5a44153093f8`.
The original compiler was Ubuntu GCC `13.3.0-6ubuntu2~24.04.1`.
The [builder](../../scripts/lab/build-android-kernel.sh) sets a fixed
timestamp, build user, hostname and build version. The receipt does
not pin all build dependencies or a complete toolchain image.

The [offline checker](../../scripts/lab/android_producer_check.py) now
compares that block as well as the existing source and artifact pins.
Changes to the tool list, kernel build version, Binder filesystem option
and make job count all passed the previous check. All four failed the
new one. Seven producer checks and 31 Android release tests passed.

```sh
python3 -IB scripts/lab/android_producer_check.py --pins-only
python3 -IB scripts/lab/test_android_producer_check.py
python3 -IB scripts/lab/test_release_n_android.py
```

## Retained inputs and limits

The [Android baseline](m0-baseline-and-compatibility-2026-11-17.md) assigns
the original run to lab01. Under `/var/lib/agents-cloud` its historical
build path was `kernel-builds/candidate-2MYjkvxR/output/vmlinux`. The
[persistent startup review](../architecture/android-persistent-startup.md)
recorded `artifacts/vmlinux-6.1.167-android-nft-candidate` at 44,594,720
bytes and `android-imports/redroid14-xdD3tSBc/redroid14.tar` at
2,097,311,744 bytes. Retention was unknown during the initial search. Lab01 stayed off.

The [lab02 staging record](fresh-m0-lab-02-2026-11-16.md) identifies a
different kernel. Both local copies found in the reviewed build outputs
matched that Linux 6.1.155 digest, `e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2`.
There was no evidence of an Android delivery to lab02. No local copy of
either required artifact was found in the reviewed outputs and caches.

On an authorized builder, retain the original outputs or create a fresh
candidate and [compare the producer directories](../runbooks/release-n-lab02-install-tooling.md#check-the-android-kernel-and-redroid-outputs-offline).
Only the complete artifact comparison can establish the recorded bytes.
A different build needs review. No installation or managed cycle was run.

## Later recovery

The [offline recovery](m6-android-plan-2026-12-14.md#recovered-inputs-for-5319f8aec)
confirmed the complete original artifact digest. The owner authorized
only the two build inputs. Producer metadata remains unverified.
