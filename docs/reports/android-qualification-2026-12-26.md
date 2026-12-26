# Amsterdam Android qualification drill on 26 December 2026

## Scope and preflight

The drill covers a single disposable nested Ubuntu guest and a comparison
of the qualifying node's effective initrd with the [replacement build](android-builder-2026-12-16.md#replacement-disk-verification)
at `099cfea86`. It excludes template registration, workload creation and
the 100 Android cycles. No shared lab storage is involved.

The retained release checkout was clean. The original 19 package inputs,
seven stream inputs and eight relocated scripts matched their pins.
The offline preflight checked the release, manifest, guest, profile,
initrd and both disk images by streaming the retained archive.
The published Ubuntu Noble AMD64 image checksum matched the expected
`8b30889c4dd7210ebb9a875fb57ea0a678064afcbeea2c73fc921352dacf8757`.

Scaleway showed no EM-I220E-NVME stock in the first Amsterdam zone and
low stock in the second. The second zone offered the same EPYC 8124P,
128 GB memory and two 960 GB NVMe devices for €0.630 per hour with
no setup fee or enabled extras. The four-hour limit includes cleanup.
Before ordering, inventory showed no servers across six zones and no
project SSH keys. The zone-specific cleanup and rental checks passed
36 and 14 cases respectively. Three driver tests checked routing and
refusal, including use of the same lease for the capture window.

## Host preparation

The provider began billing at 08:54:32 UTC. The installer reported
completion 647 seconds after the lease began. SSH succeeded after seven
timeouts. The host reported an AMD EPYC 8124P, microcode `0xaa00215`
and kernel `6.8.0-146-generic`. KVM API 12, disposable VM creation
and nested AMD SVM passed. The driver verified the signed Ubuntu image
and allocated the 48 GiB OS disk and 320 GiB data disk before starting
the guest with eight vCPUs and 32 GiB memory.

## Guest and staged artifacts

After reboot the guest ran kernel `6.8.0-163-generic`. The checks verified
nested KVM, XFS project quota accounting and enforcement, and an independent
writable reflink. The Firecracker, jailer, kernel, initrd, root and data
hashes matched. The serial timing was 10.081530672 seconds and the paired
timing was 6.648537162 seconds. Each mode returned exactly one success.
Diagnostics were empty. The account creation warning about UID 61002
being above the normal user range matched the fixed service account.
The account check passed.

The service plan reported 33,653,813,248 bytes of memory, 32,881,795,072
available memory bytes and 323,878,170,624 available disk bytes. The
qualification reserve was two vCPUs, 6,144 MiB memory and 24,576 MiB disk.
Time was synchronized and no reboot was pending. Both CA files matched
the independent issuer digests. The generated inputs, verifier, plan file
and plan digest matched the offline review. The private control plane
issued one reservation. Service apply completed with both services active.

## Accepted Linux smoke receipt

**The effective initrd matched the staged and independently derived
initrd.** The receipt for `lab-android` recorded `linux_smoke_only`,
`success=true` and `ready=false`. The [offline comparison](../runbooks/android-qualification-review.md)
returned `applicable=false`. The runtime kernel field includes a build
description. Its release component matched preflight. All six runtime
artifact digests, the machine and boot identity, XFS UUID, resource policy,
fleet capacity, qualification reserve and host memory total matched.
The resource envelope included seven cgroups.

| Event | UTC on 26 December |
| --- | --- |
| Challenge issued | 09:16:42.324969 |
| Smoke started | 09:16:49.571657466 |
| Smoke completed | 09:17:24.252166206 |
| Receipt accepted | 09:17:24.612600 |
| Current qualification captured | 09:17:27.222624 |

Smoke took 34.681 seconds. Acceptance followed issuance by 42.288 seconds
within the five-minute challenge. Capture followed acceptance by 2.610
seconds within the 15-minute validity window. The heartbeat was 44.918
seconds old. The current qualification and challenge matched the node,
generation and positive epoch. No second qualification was needed.

The receipt recorded guest readiness, runtime UID 61001, seccomp mode 2,
cgroup, chroot, network namespace, block probe and cleanup verification.
It reported both disks cloned, independent writes, reopen and unchanged
sources. Restricted IPv4 egress checks passed for DNS, HTTP and TCP 443.
The receipt confirmed denial of IPv6, gateway, private, metadata and
other-port traffic and IP and MAC spoofing.

| Evidence | SHA-256 |
| --- | --- |
| Candidate manifest | `9d6601bd892520b4359da4e318da49b00b47753cd7e8d1d9100714d660e1ae22` |
| Effective initrd | `71b522414d1369a259860456606aee27ee91369fc67d0e4640d7d2ebe6a1ea36` |
| Service plan file | `75e5501f5288ab7d891358b7a55b2d977bcdfde19d1b44fef68651f825a52fab` |
| Service plan digest | `c8715bccb6716fefb2e9556bcf9bd49e1d1b68c117c9ac839820bcae70b4a3e3` |
| Offline plan review | `02522a04240a3645e03fd338e2db2b1e5ea18b67df8b82d224ed6848476712aa` |
| Capture | `f9c064afce71dd8826dd38707b3f619646f50bd1e2503b0509f1eb0a3c12eecf` |
| Qualification receipt | `df95239026edb0f0debc8c796d192747bf8b0ece42150d498542f11b7d7c07d7` |

## Cleanup and limits

The control plane confirmed revocation. The node and helper were inactive
with no main PID. The control plane and PostgreSQL stopped. After guest
shutdown, the parent confirmed the VM process and forwarded SSH listener
were absent and removed the guest files. The watchdog confirmed server
and temporary key absence at 09:19:49 UTC, 25 minutes 22 seconds after
the lease began. A separate inventory query confirmed no servers across
six zones and no project SSH keys. The matching temporary local keypair
was removed.

The receipt applies only to this installation and boot. It cannot grant
readiness or authorize a later registration. The two-cycle configuration
was reviewed only. No Android template, APK, workload, viewer or lifecycle
cycle was exercised. L15 and M0-10 remain open.
