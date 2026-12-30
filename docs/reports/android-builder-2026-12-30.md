# Android build and coordinator replay on 30 December 2026

A fresh release at `04cd67e3f8b6e96e9fef68e49ff807bff79e8c4d`
produced the candidate used for the [isolated first boot](android-first-boot-2026-12-30.md).
It carries `qualified: false`. Do not reuse the [previous transfer's](android-builder-2026-12-29.md)
installation, policy or template registration.

## Build and handoff

The coordinator checked the release record and all 19 transferred files,
then verified the guest executable in the release and the initramfs.
The first disposable guest failed during package installation before
candidate creation. A fresh plan and disk were used after the package
sources became reachable. The completed builder checked the six offline
inputs and the guest executable on the unmounted root disk. The coordinator
compared the candidate receipt and manifest against the reviewed plan.

| Record | SHA-256 |
| --- | --- |
| B.1 build record | `2661802e8d700341689738ec4105fedf72b7247b7648d1a349fcde33847cf810` |
| Candidate receipt | `c015dfb26e997078f9ef5942e5f33c9a043155c67d87b18d1fa0b9528fad5ea6` |
| Coordinator verification output | `e9b50c1b518b3c651be27f33814d12b92ac5dfef99ce4b7ae8c0b489244b5bd1` |
| Candidate manifest | `c52d0cac25ce33b66e420cc10e17c9d1622956bafc0446520e8cd0882bcc7642` |
| Root disk | `9ab566b107f2c7cd8cda7dcc2bf4d65fb09d90ee33c7e544ee24adc3877a4f60` |
| Data disk | `6ce61472337c8ef8026f0e812b5801c6e825799147df905b4b51a5f529abf234` |
| Compressed transfer, 1,183,977,148 bytes | `b227a7a4d04dc9f9f8ca09140c9523aa7df066a15c590edcd618db7d6ae7b787` |

## Ubuntu package inventory

Select this transfer explicitly with the [inventory reader](../../scripts/release/android_guest_inventory.py).

```sh
python3 -IB scripts/release/android_guest_inventory.py --build-date 2026-12-30 "$transfer"
```

The reader checked the compressed length and digest, manifest, recorded
root digest and package table. It streamed over the disk payloads without
extracting them. Selecting the default transfer or 29 December against
these bytes returned exit status 2 and empty standard output.

The unsigned SPDX 2.3 document lists 136 Ubuntu packages recorded by
`dpkg-query` during construction. It includes a separate record for the
root disk. Final installation status, package architectures and the
contents of ReDroid remain outside this inventory.

| Output | SHA-256 |
| --- | --- |
| `packages.tsv` | `5b13b94ae5453af9a22f34b5a8a31f67d4f59758b07c37d5e8f221b23fd51b5a` |
| SPDX JSON, 79,312 bytes including the trailing newline | `d2f055fa97337890b6817eed3968442b97dece090d3fddeda63e760fe6eecfb5` |

## Second transfer for the input checks

A separate B.1 build at `1a9d7f413cb66cf1d5099052e54180c2887c4306`
includes the [new test IME](evidence/android-text-ime-build-2026-12-30.json).
The coordinator compared all 19 transferred files, extracted the guest
agent and bootstrap from the release, and checked a fresh initramfs.
A new disposable builder verified the root before handing off the
candidate `candidate-nJkyAV0A`. A separate readback on the host
checked all 15 files, including both disk payloads, against the 14
manifest entries and the manifest pin.
The coordinator checked the receipt against this build's plan.
This transfer also carries `qualified: false`.

| Record | SHA-256 |
| --- | --- |
| B.1 build record | `6de92f2ca1ee58ac4593aef679eae5a75ce0069d2c3ff6d0321680bd05fbe1dc` |
| Release archive | `096e7aa5311f8eed62246d79e3befab037ef4ffba0f91eee0a8dc7610580f514` |
| Guest agent | `1430138a0651a4ada36c72646658eaf915d6e76adfde2eb4e6828a16b21fd7a2` |
| Guest bootstrap | `5fdbaad8e0ec400fe2b945ce97e62580b05d658fccbbc2d8aa09faba4b54c0ab` |
| Initramfs | `06c0a605bbadcc08345534bbf7a11af30a09f5bc5d5d07ae2e17aeec64d8eceb` |
| Test IME APK | `c2b9ade73ba122ad427d5f6d8daa78a1b0f71f3af9707590de651e9b2fd00cd1` |
| Candidate plan | `194fab5152fece4b2f18f58ec94ca0aa864345f691f0f69fa9a92f854abfccfb` |
| Candidate receipt | `960a9a1e9341181a028606e5502815dcbcc556e98d2ebc92d770893afce42368` |
| Coordinator verification output | `159a7bf46d88080de65d8968e6a3a8ebe17da27695f5725281fb876b67febe4d` |
| Candidate manifest | `e3300c1c19e4bc551792e6e09969a5a69dedfc68a9d2de2b48c34d5dd0689f96` |
| Android profile | `d983ed1d34365037e5f8ee959eb6bf253f4e38956e62e85bbed7047fb70f59e3` |
| Root disk | `d3ac27084d04774b1e1227c2c6dc84dfe526a9010c1543fa6498f307839d19df` |
| Data disk | `d4f6e5425b3c6f9a8073ba6076459cb16a590798bfc1be46087eb55fd26e36c2` |
| Compressed transfer, 1,183,981,570 bytes | `9dea6e412d41b1776c151211e0724aeff57816ddf080031e2d274ba73581cb20` |

Select the second transfer by **both** date and digest. A date alone
continues to select the first transfer documented above. Use the published
digest from the review record, never one computed from an unknown input.

```sh
python3 -IB scripts/release/android_guest_inventory.py \
  --build-date 2026-12-30 \
  --transfer-sha256 9dea6e412d41b1776c151211e0724aeff57816ddf080031e2d274ba73581cb20 \
  "$transfer"
```

The reader streamed the selected transfer without extracting its disks.
It found 136 Ubuntu packages plus the root disk record. The package table
matches the earlier build. The root and manifest pins, document namespace
and resulting unsigned SPDX 2.3 document differ. Four selections returned
exit status 2 with empty standard output when given the new bytes. Those
selections were the default, 29 December, 30 December without a digest
and 30 December with the first transfer's digest.

| Output | SHA-256 |
| --- | --- |
| `packages.tsv` | `5b13b94ae5453af9a22f34b5a8a31f67d4f59758b07c37d5e8f221b23fd51b5a` |
| SPDX JSON, 79,312 bytes including the trailing newline | `4971e9a9c773f302a6b85a999f4c1097893d47e8ebf4e54a1b8e314fe3b1cb6d` |

### Offline runtime archive review

The coordinator rechecked B.1 using `checked_release` with Python 3.12.3.
It built a separate six-file runtime archive in temporary memory. The two
disk payloads streamed directly from the authenticated 15-file transfer.
The other four files were the pinned Firecracker and jailer binaries, the
Android kernel and the initramfs derived from the release bootstrap.

A second process checked the compressed digest, all six payloads and the
loose controls using [the format 4 installer's](../../scripts/lab/release_n_lab02_install_v4.py)
`check_artifacts` and `check_android_candidate`. It re-derived the initramfs,
checked the IME and BusyBox entries and matched the release's guest agent.
Seven negative checks refused a substituted transfer digest, manifest,
canonical profile, root disk, data disk, guest agent or runtime binary.

| Input | SHA-256 |
| --- | --- |
| Runtime archive, 1,030,328,113 bytes | `a81cbf23e80c6c73df945f31906a31b432d6b998689681922571c10c1c9854bc` |
| Canonical Android profile, without the file's line ending | `1e93d09886ebf031f91b873678c937f5ee547319b6801e57d4d2e64c94cfcb93` |

For this archive, Python wrote a PAX tar stream with regular files in
order `firecracker`, `jailer`, `kernel`, `initrd`, `data_disk`, `rootfs`.
Each file had mode `0600`, UID, GID and mtime zero and empty owner and group
names. Gzip used level 6 with an empty filename and mtime zero. Retain the
actual compressed digest for every new transfer and review any difference.

This check used no target, service plan or enrollment. A managed run
requires a fresh installation review, a loose disk replay and a
qualification on the same node, generation and boot.
