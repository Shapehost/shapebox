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
