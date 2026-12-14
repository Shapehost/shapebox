# Android disposable build, 14 December 2026

**B.3a passed for candidate `candidate-dG7fqSCk`.** The isolated build
guest produced and verified the persistent Android disks. The candidate
remains unqualified (`qualified: false`). No managed installation, enrollment,
policy registration, Android boot, managed cycles or promotion took place.

## Evidence

The [retained release](m6-android-plan-2026-12-14.md#recovered-inputs-for-5319f8aec)
came from commit `5319f8aec2103fbec79c2f614210c37f472aebf6`. The format 4
record, release archive and agent digests matched the published plan.
The [disposable guest check](../runbooks/release-n-lab02-install-tooling.md#check-the-staged-disposable-build-guest)
matched the reviewed plan and all six staged inputs. The guest had over
313 GiB free disk and 30 GiB available memory at admission.

At 21:09 UTC the private transfer contained 14 files plus `SHA256SUMS`.
The manifest covers seven base files, six profile files and BusyBox.
The compressed archive was 1,139,792,372 bytes. Both `gzip -t` and the
private transfer checker (`check_capture.py`) passed. A separate streaming
read recomputed the SHA-256 of every member, matched all 14 manifest rows
and compared the four candidate digests with the guest's `candidate-verify`
receipt. The transfer digest also matched the capture receipt.

| Artifact | SHA-256 |
| --- | --- |
| Guest agent | `7d3f8e199ec88a0e4747c773a1ff62269bfc0c35c0fd8ee10ecf21c3ed3580e2` |
| Android kernel | `19d685f5d909939b8ece6716b460847dff755c10bd1d70068169d4a54df56f5f` |
| `root.ext4` | `9b4b29d9a882c510a3537c1747574031ec7a8ed0faf4e28946a88330efb4d209` |
| `data.ext4` | `32f81bbdb4b960367d060d50e9b5e87b8ac218abf1a9a8c41bb6e9aca531fb71` |
| `SHA256SUMS` | `39e809338ee225d62377ee0c72699e50b2e4b0690a4587b1132cdc901960b1b2` |
| `android-profile.json` | `d983ed1d34365037e5f8ee959eb6bf253f4e38956e62e85bbed7047fb70f59e3` |
| Private transfer archive | `94b2429123dd82948ea9540c7fafa5693da148f67094f252a0fa245ee3291010` |

The [offline package inventory](rel12-android-2026-12-14.md) matched 136
Ubuntu guest package records to the manifest and checked the three explicit
Docker and containerd version pins.

After confirmed shutdown, the disposable guest was removed. At 21:11 UTC
the rented parent and temporary provider SSH key were confirmed absent.

## Remaining registration gates

Keep `ANDROID_AWAITING = True`. The candidate receipt does not identify
the bootstrap initrd used by a qualifying node. Obtain its SHA-256 or
explicit evidence that the node uses no initrd before filling
`ANDROID_INITRD_SHA` in the [Android pin PR](../runbooks/release-n-lab02-install-tooling.md#pins-of-the-release-n-android-files-m6-s5).
The separate release installation pins must also be filled before
`specs` and `template` can proceed. Managed Android acceptance still
requires an eligible runtime host and installed tests.
