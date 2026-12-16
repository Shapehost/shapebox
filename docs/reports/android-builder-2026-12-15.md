# Android disposable build, 15 December 2026

**B.3a build, transfer and offline disk checks passed.** The new pair
contains the guest agent from public main at
`eb0a239a34bf68aa49b7323e48e8b283794d97f8`. The [earlier disks](android-builder-2026-12-14.md)
remain tied to their original release. The new candidate remains
`qualified: false`. There was no managed installation, Android boot,
enrollment, registration, runtime acceptance or promotion.

## Build and cleanup

The [reproduced release](android-initrd-2026-12-15.md#comparison-with-public-main-on-15-december)
and its separate bootstrap were verified before ordering one disposable
Paris EM-B112X-SSD at €0.263 per hour. This machine supplied a Xeon
E5-2620 v2 with microcode `0x42e` and Ubuntu kernel `6.8.0-146-generic`.
SSH became available several minutes after the provider reported
installation complete. KVM API 12, disposable VM creation, nested VMX
and cgroup v2 passed. The two RAID members were present and resynchronizing.
No performance or independent NVMe claim follows.

The parent verified the signed Ubuntu 24.04 image and SHA-256
`8b30889c4dd7210ebb9a875fb57ea0a678064afcbeea2c73fc921352dacf8757`.
The isolated builder used eight vCPUs, 32 GiB RAM, a 48 GiB OS disk and
a 320 GiB XFS data disk. Guest reboot, DNS fallback verification,
project quota checks and an independent writable clone passed. The guest
ran kernel `6.8.0-155-generic`. Admission verified all six staged inputs
with 32,856,117,248 bytes of available memory and 336,775,262,208 bytes
of free data space.

The [builder](../../scripts/lab/android_disposable_builder.py) produced
the pair and the guest verified its 14 manifest entries. The compressed
transfer measured 1,139,803,709 bytes. The local checker verified gzip
integrity, disk geometry, the complete manifest against streamed member
hashes, the builder digest and the four guest receipt pins.

| Artifact | SHA-256 |
| --- | --- |
| Guest agent | `3ef8ab89a22bc9bb6f79c70878422afb021351fdc603ca3b26d16cef19942567` |
| Android kernel | `19d685f5d909939b8ece6716b460847dff755c10bd1d70068169d4a54df56f5f` |
| Root disk | `8fffe318415c34ef342085b8204461074588f040b403915ae50c3d3da0c2ae15` |
| Data disk | `293cd6ebed6cf9364a2ff06f479578f3df306b61a9bf37909972c6a390f0743a` |
| SHA256SUMS | `eae6b8bcf8de5e6fea65ee1a3221fe8b83859015e52b7d8c6488175892788580` |
| Android profile file | `d983ed1d34365037e5f8ee959eb6bf253f4e38956e62e85bbed7047fb70f59e3` |
| Private transfer | `221413a88f38f790939ed77c7a8e7b0534c170f037afd87facf00560c77df0dc` |

After guest shutdown the parent had no remaining QEMU process or build
listener. Guest removal restored 883 GiB free on the parent. Server and
key absence was confirmed 39 minutes 29 seconds after the cleanup clock
started. A separate inventory showed no servers in six zones and no project
SSH keys. The matching local key pair was removed. The invoice was not
checked. The shared lab and its archives were untouched.

## Offline readback

A disposable Debian container without networking, host mounts or added
capabilities read copies of the 4 GiB root and 8 GiB data files. Both
disk hashes matched again. Both passed `e2fsck -fn`. Read-only
`debugfs` output matched the guest agent, raw profile, managed IME APK
and BusyBox on the root filesystem and the pinned ReDroid archive on
the data filesystem. No filesystem was mounted or guest code executed.

For the private transfer, run the [inventory reader](../../scripts/release/android_guest_inventory.py)
with an explicit date. The default continues to select 14 December.

```sh
set -o pipefail
python3 -IB scripts/release/android_guest_inventory.py --build-date 2026-12-15 "$TRANSFER" | shasum -a 256
```

Python 3.9.6 and 3.12.13 reproduced unsigned SPDX JSON SHA-256
`d801fa6fc6cca1d67a720213128f7f7a4fadfaa04d81b1f1ac91544f5d46abed`.
The 136 Ubuntu package records matched the [earlier package table](rel12-android-2026-12-14.md)
byte for byte. Its limits on package status, architecture and ReDroid
coverage still apply.

## Remaining acceptance

For this exact release, compare the effective initrd on the qualifying
node to the independently reproduced value. Use the [receipt review](../runbooks/android-qualification-review.md)
and separate pin review before registration. A different build requires
fresh artifact comparisons. Keep the two-cycle and 100-cycle runs
separate. No signing custody, release gate or installed status changed.

## Offline service plan rehearsal

The [format 4 review](../runbooks/release-n-format4.md#managed-android-service-inputs)
at `80f5eb7c6` passed twice on the actual disk bytes after a separate
check of the compressed transfer digest. Both runs used the pinned
Android kernel, Firecracker and jailer, the verified disposable release
at `eb0a239a3` and its [rebuilt initrd](android-initrd-2026-12-15.md).
The review checked the two-cycle resource configuration and smoke
profile. The second review reproduced the first digest.

A further rehearsal included a synthetic Go service plan and the
[plan verifier](../../scripts/lab/release-plan-review/main.go), both built
from `eb0a239a3`. The review and replay returned the same digest
`e4e98e81244a4f8772086eedfdca8cc9548a663a46151e68effd67310e01a404`.
The plan, approval, preflight observation, target, node reservation and
trust inputs were synthetic. No installer ran. Discard these values for
any real installation. A fresh approved plan and a current
[qualification capture](../runbooks/android-qualification-review.md)
are still required before the independent pin review.

## Disposable control plane rehearsal

The generated Android service inputs also passed a two-stage offline
review with the rebuilt artifacts and a synthetic service plan including
managed IPv4 forwarding. Only the review ran. No forwarding change or
service apply took place during this check.

Two network-isolated Linux ARM64 containers ran the control plane and
CLI compiled from `eb0a239a3` with PostgreSQL 16.16 over a private Unix
socket. Each used a fresh database and disposable issuer, execution key,
local TLS and administrator. The control plane used the database owner
role. A separate local peer role had read-only access to the three
qualification relations.

The first run issued and cancelled an unused one-hour ticket in the
Android pool. The second issued a fresh ticket, enrolled the node agent
from the same source with the generated configuration and verified
revocation through the control plane inventory. Both containers were
removed. The fixture launched processes directly. It did not test
systemd, the AMD64 binaries, the helper, KVM or a guest. These results
cover the reservation and cleanup paths only.

## Readback against the updated guest

On 16 December, a disposable Docker volume received a copy of the
retained 4 GiB root image over standard input. A second container opened
the volume read-only with no network or capabilities. The complete image
matched the root digest in the table above. The [runbook readback](../runbooks/release-n-lab02-install-tooling.md#check-the-staged-disposable-build-guest)
using debugfs 1.47.0 matched the original guest pin and refused the
[16 December agent](offline-release-2e0940f22-2026-12-16.md).
The temporary volume was removed. Neither container mounted the ext4
filesystem or executed the embedded program.

Fresh Linux AMD64 guest builds from public main at `099cfea86` and the
local upgrade candidate at `630bfd1a7` both compared byte for byte with
the 16 December release agent, SHA-256
`5214cae0ba696b202422da2e9e34975384a8b8d9f57d165defe4036bf96beb7c`.
This establishes a mismatch for the retained root disk. The updated
release still needs a fresh paired build, independent checks and installed
qualification.
