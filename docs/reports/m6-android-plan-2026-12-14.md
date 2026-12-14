# Android build planning with format 4, 14 December 2026

The [Android planner](../../scripts/lab/release_n_android.py) at
`572d0746b` produced build commands from a copied format 4 record
after the guest agent hash was changed to 64 zeros. The copy held no
release artifacts. The historical `plan` command now refuses a record
that declares format 4. Use `plan-v4` for current releases.

## Reproduce the plan

Use the Mac and the protected output directory from the
[format 4 build](../runbooks/release-n-format4.md). Keep other writers
out. Supply the original reviewed source commit and build date and the
digest of the independently retained B.1 stdout. A digest calculated
from the record under review cannot establish the expected release.
The three artifact paths refer to their intended locations on the
build host. Planning does not contact that host.

```sh
python3 -IB scripts/lab/release_n_android.py plan-v4 \
  --rev "$REV" --day "$DAY" --tools "$TOOLS" \
  --key-mode disposable-lab --record-sha256 "$RECORD_SHA256" \
  --host "$BUILD_HOST" --guest-agent "$GUEST_AGENT" \
  --archive "$REDROID_ARCHIVE" --text-ime "$TEXT_IME"
```

The planner calls [the B.1 verifier](../../scripts/lab/release_n_build.py).
It checks the record and Mac verifier digests before running the verifier,
compares both builds and checks the signed manifest and archive. Planning
uses both agent hashes from the returned record. The result includes the
source commit, record digest, archive digest and the six build-host checks.
Only the two original builder hostnames are recognized. A plan confers no
permission to run those commands.

## Offline rehearsal

- The [absolute sysusers path build](format4-rebuild-2026-12-14.md#absolute-sysusers-path-build)
  at `1072f7adf` passed using record SHA-256
  `7ac1f22d64850881a87fcd3911c35bba66b93ef41e5d6b84fe2af9f84380bd94`.
  Guest agent SHA-256 was
  `7d3f8e199ec88a0e4747c773a1ff62269bfc0c35c0fd8ee10ecf21c3ed3580e2`.
  Node agent SHA-256 was
  `3a16bd435ad679e8c6e69f03084a8a563b07ec5bc152a478147eefba3a5b8823`.
- The [earlier CLI build](format4-rebuild-2026-12-14.md#cli-precision-build)
  at `38bc4f11f` failed the current sysusers file pin as expected.
- Python 3.9 and 3.12 passed all 38 planner and registration tests.
  The format 4 fixtures use simulated verifier commands. They checked
  changed record bytes, inconsistent hashes, the full source revision,
  the negative version check, host restrictions and key mode.

```sh
python3 -IB scripts/lab/test_release_n_android.py
python3 -IB scripts/lab/test_release_n_install_pins.py
```

This verifies planning only. No candidate was built, installed or
registered. The [input inventory and candidate checks](../runbooks/release-n-lab02-install-tooling.md#opt-in-android-steps-m6-s5)
and separate pin review still apply. The registration commands remain
held while pins are missing. M6-01 needs an installed managed guest.

## Input inventory for 1072f7adf

The offline inventory with `--sample-dir` matched eight of ten inputs.
The builder, BusyBox, release guest agent, text IME and API probe matched.
The three proposed M6-04 APKs also matched the signed APK hashes in the
[reviewed sample index](evidence/android-sample-apks-2026-11-30/sample-set.json).
The build receipts matched the index and all 16 source hashes matched
the checkout (five for Kotlin, eight for JNI and three for ARM).
The sample builder SHA-256 was
`006f293c0d98195a8a7f2e65b19ee78a9764576417b58f9d112ff4073e07d037`.

The [kernel](android-kernel-recipe-2026-12-14.md) and
[ReDroid archive](m6-redroid-archive-2026-12-14.md) were unavailable.
The inventory exited 1. No APK was installed or approved for acceptance.
Bash tests used stand-ins for the verifier and CLI to check argument
passing and template input without touching the control plane.
