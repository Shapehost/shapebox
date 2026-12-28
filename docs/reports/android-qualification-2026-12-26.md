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

## Composition review for the next two cycles

**Keep the installed run on hold.** The 16 December build can reproduce
its own evidence. It cannot supply the product for the updated
[managed acceptance procedure](../runbooks/android-managed-acceptance.md#preconditions-all-required-stop-if-any-is-missing).
The two control planes advertise eight and nine limitation statements
respectively. The later one adds the RFB capture delay and interaction
limits. The driver requires the exact statements from its own revision.
The observer also changed. Stage it from the same revision as the driver.

The retained B.1 record passed `release_n_build.py check` at `099cfea86`.
At `e4d81d215` the same check returned `release differs from build record`.
A field comparison after rerunning the output checks found one difference
in `release_verify.bootstrap_sha256`. The current bootstrap verifier checks
the publisher PEM more strictly. Keep the original record unchanged.

| Input | 16 December source | 26 December comparison |
| --- | --- | --- |
| Revision | `099cfea86a52a515d07a9c2e60eaacddbbc9894c` | `e4d81d2150f9ca63f8de366a379dde5205e1c0bc` |
| Bootstrap verifier | `5244d91cc4ec9e217e85646d88bb3c8ac92c6a14b63507225e68b6e7febd2534` | `b9becd891b92f013af7ccdf62166df51e76794a23bf0da54f8f889422901f734` |
| Guest agent | `5214cae0ba696b202422da2e9e34975384a8b8d9f57d165defe4036bf96beb7c` | `1da9864b85f05b22dda09e26155f3e51969aeb0d41eb07595646ae3ad4f48930` |
| Guest bootstrap | `c7acfcda6bed8f2972e239fb65a5c07f29d8537b599ebf3a2218b40aacd72b45` | `01795e40158830e86b70658097fe19c50408b8418a7455e3630349334f175be5` |

Both clean checkouts used Go 1.27.3 targeting Linux AMD64 with cgo off,
read-only modules and trimmed paths. The guest agent used the release
flags `-buildvcs=false -ldflags=-buildid=`. The guest bootstrap retained
the clean revision as in the B.1 build. The historical binaries reproduced
the retained hashes. The newer comparison covers only these two programs.
It is insufficient to select or sign a replacement release.

The [probe bundle](android-acceptance-bundle-feb90b5.md) matched the
63,061,738-byte receipt and all five member digests. The 12,689-byte
launcher APK staged with mode 0600 and independently matched
`9f7b65df0bb61c78a4a0a6891d5670e1a6d56c2565e6a870bd3d8e3170a17f2b`.
No APK ran. Use only this probe from the old bundle.

### Two-cycle trial scope

1. Select one reviewed revision and verify the full B.1 release twice.
   Build new B.3a disks with its guest agent. Derive and qualify the new
   initrd. Record fresh pins for that build, qualification and plan.
2. Before allocation record the dedicated node, control plane, separate
   driver host, time window, cost and cleanup deadline. Check capacity
   again on the running host. Use a fresh project with separate operator
   and foreign identities. Preserve the existing lab holds.
3. Review the loose disks and registration files. Verify a fresh node
   qualification, the registered policy, template, quota and capacity.
   Check the cold boot and the signed probe through the typed API.
4. Run two managed cycles only after the cold check passes. Retain the
   observer identities, fork and resume results, browser interaction
   evidence and cleanup checks. Stop on any mismatch. Review the result
   before planning 100 cycles. The separate M6-04 app run and beta
   viewer measurements remain required.

This scope grants no lease, registration, promotion or distribution approval.

### Linux release and plan replay

The [hosted rehearsal](https://github.com/Shapehost/shapebox/actions/runs/51949300601/job/160617377004)
used revision `0e29ea8f1a3fc9d21a8ca3eff697ce2a52a24fd5`. It compared
the two B.1 outputs, rechecked the build record and verified 17 extracted
files. The wrong version was refused, the Linux release companion stayed
unexecuted and the extractor removed scratch. The disposable planner
reproduced the prepare receipt on verify.

| Output | SHA-256 |
| --- | --- |
| Archive | `aa3c3dc086d8daa746a0f7a022d79d61ddde489fbad5e0ba51095a2c883b5973` |
| Manifest | `a011292a64d97c246e01f9f225e6b6af96e2b2c2fb41d500525252b90d94be27` |
| B.1 record | `0057b1c3f8ecc882d5760061aa41d0236873dc83090f16473a1591a82d2fd495` |
| Disposable plan | `c7c688b6c5fe7e35e53ac5f85c46980cf36aad07d8ce692bbd4bd35d2be777ae` |

These hashes identify one ephemeral run. No artifacts were retained for
a disk build. A fresh run will generate a new disposable publisher and
guest identity. No guest boot, registration or managed cycle took place.

### Input inventory before a new allocation

At 5fd0c8141 the [offline checker](../../scripts/lab/android_build_inputs.py)
matched six of the seven required inputs. The upstream builder, kernel,
[ReDroid archive](m6-redroid-archive-2026-12-14.md), text IME, BusyBox
and launcher probe matched together. The check used the raw BusyBox
binary streamed from the verified Ubuntu `6ubuntu3.1` package and the
12,689-byte probe from the verified acceptance bundle. The Debian
package itself has a different hash from the binary.

The inventory returned 1 with `missing_release_record` for the guest
agent. The previous Linux rehearsal retained no release. Recheck a
fresh B.1 build against its separate record digest and supply that
release directory to the same inventory before building new disks.
This review ran no guest and incurred no allocation.

### Linux guest export and restore readback

The [Linux rehearsal](https://github.com/Shapehost/shapebox/actions/runs/51957933451/job/160644429798)
at `f7559a1018272a3aff92ea4b59d4226af63239dd` rechecked a 19-file
release copy, verified all 17 extracted files and exported the guest agent.
Its digest matched the signed inventory and disposable plan. GNU cpio
listed dev, proc, newroot and init in the 6,441,472-byte initrd. The init
program matched the release bootstrap byte for byte.

| Output | SHA-256 |
| --- | --- |
| Record | `b0d06e9c6e38e3888d0155dec6d00a666a3b9fdf11dc8d5d762172bc8b7ffa92` |
| Plan | `2d59723329f6e665e8a991bc41a3fbdfcc1baf851646006d939bf64b4e95f14e` |
| Guest agent | `1da9864b85f05b22dda09e26155f3e51969aeb0d41eb07595646ae3ad4f48930` |
| Bootstrap | `0d38301479e20e57a701c0881e78c8203ddc30775996e13fb1689ca79265f6dd` |
| Initrd | `045fa0c3d4440c74f36f99b96ecfdc48896b0cf4930a451c19b20ac4e67b7b7c` |

This ephemeral rehearsal retained no release. The agent matches the
earlier 26 December comparison. The bootstrap includes revision metadata.
Derive a fresh initrd for the selected build and verify it on the node.
