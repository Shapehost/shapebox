# Android build and independent readback on 26 December 2026

**B.1 and B.3a passed offline replay. Installed qualification remains open.**
The builder and receiver used the published revision
`24de56d5d0fed054397fae3b65307479513939a6` from #1516.
This result covers that revision only. The disposable lab signing key
stayed inside the build container. Production signing and distribution
remain on hold.

## Build and retention

Two Linux amd64 builds matched. The builder checked the format 4 record,
extracted the signed guest agent and reconstructed the initrd. The fresh
guest verified six inputs and reported 32,565,760,000 bytes of available
memory and 336,775,262,208 bytes of free disk. These figures describe the
build guest only.

The builder compared the candidate receipt, manifest and profile, read the
agent back from the unmounted root image and ran `e2fsck -fn` on both
images. The archive audit covered the manifest and all 14 payloads.
A separate read-only credential verified the sizes and SHA-256 digests
of 38 private objects totaling 1,453,773,601 bytes before guest removal.
The compressed disk package accounts for 1,140,051,738 bytes.

| Item | SHA-256 |
| --- | --- |
| Build record | `a41c0cb54ae5c804b77c0368b1c91fba9278b0197dabee781a00a466a67bb51b` |
| Sender inventory | `c24b1704116a7932e45c1b1f65417b7975252fb446acb410cf4c87aa1d38d179` |
| Candidate receipt | `8052ab3e42d8b5b750081eb2e90962fa5171cc33ce87501b8d60d18e25bdce8a` |
| Retention manifest | `c9cb0c96fa4bdce6161194c895168234fbbf1b53c8236a80caf43838e79d63fb` |
| Release archive | `9f2f83c2a67804d3407ae3fea877f54e0b4eabedb4266947cbdb8b956f27dc03` |
| guest-agent | `1da9864b85f05b22dda09e26155f3e51969aeb0d41eb07595646ae3ad4f48930` |
| initrd | `b41a179769e89c77cc9a41e763720226f396f98899b5cefd169b79828b06cb7c` |
| plan/plan.json | `00b4ba8b80d1f85da82f3d674fdc821bb98cff5c015734b171f5619f7c7570fd` |
| candidate.tar.gz | `48a49462288e9a7c868269d3cae8c05248f82a464cf9cb6857122508b5622b79` |
| root.ext4 | `5ae9cd65931751ab604c1ccc39c882fe32aeb6451e5e023c311f4f93422c6cba` |
| data.ext4 | `7256c61a206c064748e57d642c375548e3d81ac07afe1a2402076b7588374f54` |
| SHA256SUMS | `5e74917f1e26a82ffce56b48a7f435127cdd6bf0126b6ff114205b524a01892d` |
| android-profile.json | `d983ed1d34365037e5f8ee959eb6bf253f4e38956e62e85bbed7047fb70f59e3` |

## Independent receiver

A fresh Amsterdam host matched all 38 files against the separately held
manifest. It compared the [19-file release inventory](../runbooks/release-n-format4.md)
byte for byte before running the received verifier. The original build
record matched. Extraction verified 17 files, refused the wrong version
and removed scratch. The guest agent, rebuilt initrd, cpio contents,
builder receipt and candidate replay matched. A second release inventory
comparison also passed.

The receiver rechecked the archive and all payloads before inspecting
the 4 GiB root and 8 GiB data files offline. Both filesystems passed
`e2fsck -fn`. Read-only inspection matched the guest agent, Android
profile, keyboard APK, BusyBox and ReDroid archive. The receiver removed
both expanded disks and returned `qualified=false`.

## Interrupted attempts and cleanup

An earlier builder failed before SSH was ready. Another reached replay
but the supervisor expected the manifest digest before the receipt digest.
The producer emits the receipt digest first. The corrected ordering matched
the saved response byte for byte. That attempt ended before disk capture.
A subsequent server request hit a model quota. The successful Paris build
used a fresh server and a new journal. A Paris receiver failed during OS
installation before transfer. The Amsterdam receiver completed the checks
above. All disposable servers and temporary keys were removed. The final
project inventory was empty across six zones and IAM.

## Remaining acceptance

Keep the [previous installation evidence](android-qualification-2026-12-26.md)
separate. These disks have no installed registration or workload results.
Recheck capacity and runtime pins before L15. Measure installed RFB frame
rate and interaction latency under the beta limits, including the minimum two-second
interval between captures and separate typing path. Audio, clipboard and multi-touch
remain unsupported. No retained lab records changed.

## Ubuntu package inventory

Select this transfer explicitly with the [inventory reader](../../scripts/release/android_guest_inventory.py).
The manifest comes first and the payloads follow in name order. The reader
checks the entire compressed digest before streaming past the data disk
to reach `packages.tsv`. It writes neither disk to storage.

```sh
python3 -IB scripts/release/android_guest_inventory.py --build-date 2026-12-26 "$transfer"
```

The unsigned SPDX document describes the build-time package table.
It does not establish final installation status or ReDroid contents.

The reader at `34e2f5d9d` passed eight synthetic cases on Linux and
produced 136 package records from the actual transfer. The package
table hash was `c97ae07e861c6532c3e31508b3ca887ebd48a5829245c1fe470d7276ae750fbf`.
The SPDX digest below includes the trailing newline.

## Offline runtime preparation

A fresh disposable Linux host repeated the release and disk checks
before [checking all seven inputs](../../scripts/lab/android_build_inputs.py).
The builder, kernel, ReDroid archive, IME, BusyBox, launcher probe and
guest agent matched together. Only the pinned launcher APK came from
the [earlier bundle](android-acceptance-bundle-feb90b5.md).

The host streamed the two verified disk members into a distinct six-file
runtime archive with Firecracker, jailer, kernel and initrd. The [v4 reviewer](../../scripts/lab/release_n_lab02_install_v4.py)
checked candidate metadata, all six sizes and digests, and the initrd
derived from the release bootstrap. Use this archive for offline artifact
review. Registration requires separately checked loose files.

The four tools below came from `24de56d5d` with Go 1.27.3 on Linux amd64,
cgo disabled, read-only module mode and trimmed paths. The two verifiers
use the release plan and Android qualification review commands. The
timing executable contains the hostruntime tests.

| Retained file | Bytes | SHA-256 |
| --- | ---: | --- |
| `guest.spdx.json` | 79,312 | `9e42b1bb8782afdf82250b9d27854b82b955858a2f062f30e1ea032f14b82517` |
| `runtime.tar.gz` | 1,163,776,514 | `7e1ef390833fc3c316e49239ec1cda762d2a109ce8ec74821cf9fcbcd8b80d7a` |
| `tools/android-acceptance` | 14,074,278 | `1bd51e2414d54cfe91a4cfa9b111911081461f4873a69a55f892bdd3fc7f23c1` |
| `tools/plan-verifier` | 12,221,770 | `03d4dba59472fc99e42d05ce5ecbb288eb78d4a22447e4eedbb9d593f497c885` |
| `tools/receipt-verifier` | 7,960,555 | `cc64c8eaf0e648fedb858a32ce3cd30aabc7fec86dc96e7f91604b96a790f968` |
| `tools/timing.test` | 50,502,691 | `63d00f30df572af03e20a0c7dddd1644ffabc10405af023c82dfb97af2a62842` |

Read-only verification matched all six staged files before host deletion.
The final inventory found no temporary servers or project SSH keys.
Building the tools did not exercise the installed timing tests, issue a
reservation or register a template. A fresh qualification and review of
the effective initrd are still required.

## Viewer measurement scope

The retained driver at `24de56d5d` predates the per-swipe
`graphics_windows` field. Keep it paired with the matching control plane.
It cannot provide the complete frame count and elapsed time per successful
solo swipe required by the [current measurement procedure](../runbooks/android-managed-acceptance.md#reading-the-m6-04-measurements).
Do not combine separate interval samples into a viewer rate. Collect the
windows with a later matching driver and control plane, recording the
candidate identity alongside the measurements. The build alone supplies
no installed cycles or graphics acceptance.

## Candidate identity and collection limits on 27 December

Readback of the candidate receipt matched the full SHA-256 above and
identified `candidate-hFGtv916`. Both receiver and staging release
summaries contain that name and have SHA-256
`1d67d4933fd70a1a869c76785184856adcdb62908052ed15963b0131a5465d80`.
This identifies the retained pair without rebuilding either disk.
The [registration pins](../runbooks/release-n-lab02-install-tooling.md#pins-of-the-release-n-android-files-m6-s5)
still describe a different build. Keep them unchanged until a fresh
qualification confirms the effective initrd and the plan is reviewed.

Before an installed pilot, review the driver, control plane and observer
together against the [current procedure](../runbooks/android-managed-acceptance.md).
The retained driver accepts any dial error for a configured ADB target.
It cannot distinguish a refusal from an unreachable route. Require
both address families on both ports, verified routes and ownership,
and an explicit refusal for each endpoint.

Do not collect host process evidence using the observer from `24de56d5d`.
It can skip unreadable processes and include command lines in results.
The [observer](../../scripts/lab/android_acceptance_observer.py) at
`947a585cb` limited the privilege scan to matching PIDs, but the
cleanup scan could still expose command lines. Revision `0a0814ac9`
corrected cleanup but still ignored guest socket warnings. The Python
observer at `148567300` has SHA-256
`da18fd0e18b9a76de39fb6294791774d2422e7578a4b37ef26e4173074edc2cf`.
Both scans now return PID evidence and reject incomplete reads of
live processes. Capture a successful numeric TCP listener inventory
without warnings. An explicit empty list represents no listeners.
Missing or malformed inventory invalidates the observation. Build
the driver and control plane from the same revision as the observer.
Verify the effective guest agent independently. A new observer cannot
supply the guest readiness checks missing from an older image.
Compatibility and installed checks remain outstanding. A prior build
or a redacted report cannot establish M6-05.
