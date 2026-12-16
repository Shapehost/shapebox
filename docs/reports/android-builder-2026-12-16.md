# Replacement Android build on 16 December 2026

## Release and inputs

The [earlier image](android-builder-2026-12-15.md#readback-against-the-updated-guest)
contains the previous guest agent. This run selected public main at
`099cfea86a52a515d07a9c2e60eaacddbbc9894c`, whose tree matched the
reviewed head of #1185. The release helper compared two builds and
rechecked the retained format 4 record. It used a disposable lab key.
No production signing key or release approval was involved.

| Input | SHA-256 |
| --- | --- |
| B.1 build record | `5a4468875c5c97ef511b2991895f3c0a981606b9cd1983c45be8cfe8704e4d25` |
| Release archive | `a0d3596f40858b3aa12c26033bad0fba0a73458e9649ed35453768eec35fdb84` |
| Guest agent | `5214cae0ba696b202422da2e9e34975384a8b8d9f57d165defe4036bf96beb7c` |
| Guest bootstrap | `c7acfcda6bed8f2972e239fb65a5c07f29d8537b599ebf3a2218b40aacd72b45` |
| Rendered initrd | `71b522414d1369a259860456606aee27ee91369fc67d0e4640d7d2ebe6a1ea36` |
| Android kernel | `19d685f5d909939b8ece6716b460847dff755c10bd1d70068169d4a54df56f5f` |

A clean Go 1.27.3 rebuild from the retained source produced the same
6,440,546-byte guest bootstrap. Both initrd renders contained 6,441,472
bytes. Readback found only dev, proc, newroot and executable init. The
init bytes matched the bootstrap. The qualifying node must independently
report the effective digest before any registration.

## Paris builder

Scaleway supplied one hourly EM-B112X-SSD in Paris. The first Ubuntu
24.04 installation returned an error before SSH. The second request
used the same server and temporary key, with the original cleanup deadline.

The offline input check matched all ten pins for the release agent,
builder, kernel, ReDroid archive, BusyBox, text IME, API probe and three
sample APKs. This comparison checks file contents only. It cannot
establish whether Android starts or persists application data.

## Installation failure and cleanup

Both installations ended with the server marked ready and the installation
marked error. The provider recorded an install completion event in each
case. That event alone cannot establish a successful installation. The
provider supplied no cause in the event list. The harness stopped before
SSH and never created a nested guest. There is no new disk manifest,
image, package inventory or installed qualification result.

The cleanup watchdog was armed before allocation. From 06:28:03 UTC to
verified absence at 06:49:01 UTC, the lease lasted 1,258 seconds. The
watchdog requested deletion of the bound server and temporary key.
An independent check found zero project servers across six zones and
zero project SSH keys. The local keypair matched the recorded public key
digest and was removed.

A fresh build still requires a disposable KVM guest and a fresh UUID.
Use a new [builder plan](../runbooks/release-n-lab02-install-tooling.md#prepare-a-disposable-android-build-guest-offline).
Keep the previous candidate tied to its original B.1 release. Node
qualification, registration and all 100 managed cycles remain open.

## Replay of the retained 15 December receipt

At `a5c99d848`, the offline comparison accepted the unmodified B.3a
receipt for the [15 December build](android-builder-2026-12-15.md).
The retained B.1 record matched its plan pin, and regenerating the
disposable script and plan reproduced the builder receipt. The compressed
archive matched the published transfer digest. A streaming read checked
all 14 payload hashes against the separately pinned manifest without
extracting the disks. The candidate name came from the completed build
record. The verification output matched the reconstructed bytes including
the final newline, with SHA-256
`d5148c4096950929789294dc44e49316e4bed4b78dc0b35a7dfd9641056a1ad8`.

This replay used the retained record and the comparison functions.
It did not repeat signing, boot, filesystem readback or installation.
The disks still contain the agent from `eb0a239a3`. They cannot qualify
the new release.

## Second Paris builder

A separate hourly EM-B111X-SATA in Paris zone 1 used the same price and
four-hour limit as the zone 2 attempt. The two hard disks are for the
disposable build only. This machine cannot satisfy the independent NVMe
host requirement. The cleanup watchdog was armed before allocation at
11:15:16 UTC. The project had no servers in the six checked zones and no
SSH keys before the request.

The replacement plan used a fresh guest UUID. All 41 rental and cleanup
tests and 14 packaging tests passed. The coordinator checked the release
record, both transfer archives and all 816 staged checksums. A separate
Linux AMD64 build of the guest agent at `853faf747` with Go 1.27.3 and
the [release flags](../../internal/releasebuild/build.go) matched the B.1
agent byte for byte. This comparison covers the agent only.

| Replacement input | SHA-256 |
| --- | --- |
| Builder plan | `2269bf16501fbe6c6d6ac10fac017698a2481672392b5c2d2f95733f7f987ddf` |
| Build script | `6c8c55509f4bd58d229a5a388d86bf1ce8dd2ada17c59441148b6499a17bb873` |
| Parent archive | `86a1efb2a700c21579b33ab048526a698bc691217f52bfebd86db5cfe2cd6444` |
| Guest archive | `6aaabb81d6a514b3935adf0798ae6ce110eac3a105104d4144e4a69faca028c8` |

### Zone 1 host checks

Scaleway reported the Ubuntu 24.04 installation complete at 11:30:48 UTC.
After twelve timeouts and one refused connection, SSH succeeded at 11:36:37 UTC, without
a reboot request. The host ran kernel `6.8.0-146-generic` on Intel Xeon
E5-2620 v2 processors with microcode `0x42e` and 24 logical CPUs.
The initial reading showed 196,088,568 KiB available memory and 7,012 GiB
available on the root filesystem. Both drives reported rotational SATA.
The parent passed the nested VMX check, KVM API version 12 check and
creation of a disposable VM handle. These checks cover builder capacity
only. A second release-mode build of the guest agent at `5cafc5c77`
still matched the staged B.1 bytes.
