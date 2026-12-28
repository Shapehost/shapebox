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
SSH and never created a nested guest. This first host yielded no new disk
manifest, image, package inventory or installed qualification result.

The cleanup watchdog was armed before allocation. From 06:28:03 UTC to
verified absence at 06:49:01 UTC, the lease lasted 1,258 seconds. The
watchdog requested deletion of the bound server and temporary key.
An independent check found zero project servers across six zones and
zero project SSH keys. The local keypair matched the recorded public key
digest and was removed.

The [replacement build](#replacement-disk-verification) required a
disposable KVM guest, a fresh UUID and a new [builder plan](../runbooks/release-n-lab02-install-tooling.md#prepare-a-disposable-android-build-guest-offline).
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

### Replacement disk verification

The parent verified the signed Ubuntu image. The nested builder rebooted
on `6.8.0-155-generic` with eight CPUs, 32,275,272 KiB available RAM
and 314 GiB free on the 320 GiB data volume. XFS reported reflink
support, project accounting and enforcement. A writable clone passed
the isolation check. Setup finished at 11:44:37 UTC. The builder staged
2,161,940,480 bytes and admitted the six build inputs at 11:46:49.

The build finished at 11:51:51. APT reported downloads as root because
`_apt` could not access some paths and a terminal logging error involving
`/dev/pts`. Candidate verification passed at 11:52:59. Capture completed
at 11:55:23. The first local receipt lookup used a relative path after
the verifier changed directories. Supplying the absolute receipt path
verified the same transfer at 11:55:47 without repeating capture.
The coordinator checked gzip integrity, both disk sizes, all 14 payload
hashes, the admission history and the pins below.

| Replacement output | SHA-256 |
| --- | --- |
| Root disk | `1c955a2fd4e889035250a9bb95f1de2a690ddc5370d783d339a8cd3331e8943b` |
| Data disk | `cce707ca0be84db4556559a1781ca30554d058c37334399fb01f771c4746c928` |
| Profile | `d983ed1d34365037e5f8ee959eb6bf253f4e38956e62e85bbed7047fb70f59e3` |
| Candidate manifest | `9d6601bd892520b4359da4e318da49b00b47753cd7e8d1d9100714d660e1ae22` |
| Compressed transfer | `068ea01982e270285348f2da9719723c4ab464b4f72d013e896dc377727db3d4` |

The compressed transfer measured 1,139,781,408 bytes on 26 December.
The full SHA-256 matched the published digest above.

The builder rehashed the unmounted root disk. Reading the guest agent
with debugfs 1.47.0 reproduced the B.1 digest. The manifest review
matched the builder and B.1 agent and returned `qualified=false`.

### Builder cleanup

After nested guest shutdown and removal, the provider reported the
server and temporary key absent at 11:57:34 UTC, 42 minutes 18 seconds
after allocation began. An independent query found no servers across
six zones and no project SSH keys. The matching local keypair was
removed. The Amsterdam EPYC 8124P offer had no stock at the separate
11:56 UTC check. No qualification host was ordered.

### Independent offline disk review

After cleanup, an isolated Linux container with networking disabled
extracted just the two disks into a temporary volume. The same receipt
lookup needed the absolute path before extraction. A second container
read the volume read-only. The 4 GiB root and 8 GiB data disk sizes and
digests matched. Both passed `e2fsck -fn`. Debugfs reproduced the pinned
digests for the guest agent, Android profile, text IME, BusyBox and the
ReDroid archive. The temporary volume was removed.

This completes the replacement build and disk checks for `099cfea86`.
Node qualification, registration and all 100 installed cycles remain open.

### Offline qualification package

Both retained Linux AMD64 archives for `099cfea86` matched the
[Linux image build input](desktop-rebuild-2026-12-16.md) at SHA-256
`a0d3596f40858b3aa12c26033bad0fba0a73458e9649ed35453768eec35fdb84`.
The [release build command](m2-image-review-2026-12-16.md#source-checks)
with Go 1.27.3 and GOAMD64 v1 produced the same guest agent as the archive
at each of `63835c163`, `9488160c5` and `519be2393`. Each byte comparison
passed. This comparison says nothing about changes to the node or control plane.

An independent reader checked all 19 package digests against the retained
bundle manifest and streamed the three archives without extracting them.
It required exact inventories with no duplicate entries. The nested builder
had three files. The service payload had 15 files and one directory.
The three release programs matched B.1. The six runtime artifacts matched
the kernel, initrd, Firecracker, jailer and both transferred disk pins.
The reader also checked the two disk sizes and matched the Android profile
and manifest to the builder receipt. The timing profile digest was
`4314a5d2733f1a801eda3b8356bf84228360f8d731cfaa6c6d3905840c80211e`.

The Amsterdam offer still had no stock at 12:00 UTC. No installed timing
sample or qualification receipt was produced. Registration and lifecycle
runs are outside this qualification attempt.

### Compressed artifact review on 16 December

At `5231058b8`, the [offline archive reader](../runbooks/release-n-lab02-install-tooling.md#review-android-disks-without-expanding-them)
checked a retained qualification package against its independent compressed
digest and all six artifact pins. It streamed 4,294,967,296 root bytes and
8,589,934,592 data bytes without writing either disk. The format 4 suite
passed 55 tests and the Android qualification reviewer passed seven.
The replay test used small synthetic disks. The local file limit required
a simulated size for the first byte over 512 MiB in the runtime limit test.

The reader and qualification verifier in `d3dca817a` match the files
tested at `5231058b8` byte for byte. At `08f911601` the format 4 suite
passed all 56 tests, including the added malformed metadata case. All
seven qualification reviewer tests passed again. The Go reviewer passed
under the race detector, including three separate PostgreSQL capture
runs with synthetic records. These checks cover offline review. Installed
qualification and the 100 Android cycles remain open.

### Private review integration

A separate private driver now supplies the independently retained archive
digest to the input, service plan and capture reviews. It preserves the
original package and uses the updated receipt verifier for the preflight
kernel comparison. All 19 original files and seven review files matched
their manifests. The real release and archived candidate passed the
offline comparison. Seventeen wrapper tests and two driver tests passed.
They exercised synthetic input, plan and capture replay, including refusal
of changed pins and ambiguous loose disks. The simulated capture used
substitute verifier responses. The Go receipt verifier passed its own
package tests. No host was booked and no installed receipt was accepted.

### Replacement package inventory on 26 December

Following the [earlier inventory review](rel12-android-2026-12-14.md),
run the [reader](../../scripts/release/android_guest_inventory.py) against
the retained replacement transfer with the build date selected explicitly.

```sh
python3 -IB scripts/release/android_guest_inventory.py --build-date 2026-12-16 "$transfer" | sha256sum
```

Python 3.9.6 and 3.12.13 each passed seven synthetic tests and produced
the same 79,312 bytes of unsigned SPDX JSON from the verified transfer.
The 136 Ubuntu package records came from the build-time package table.

| Input or output | SHA-256 |
| --- | --- |
| `packages.tsv` | `c97ae07e861c6532c3e31508b3ca887ebd48a5829245c1fe470d7276ae750fbf` |
| SPDX JSON including trailing newline | `dbec0fca4701aea42f8461541f7d2a4289f7c62ea3b26eb9a54b5f5045304759` |

This read left both disks compressed. The table cannot establish package
architecture, final installation status or the ReDroid inventory. Disk
verification, installed qualification and production signing are separate.
