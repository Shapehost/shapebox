# Android first boot on 30 December 2026

**The first isolated build passed in 427.698 seconds. The second failed
during readiness and later at the text check on a fresh boot.** The first guest
advanced past the storage step that had blocked the
[AMD pilot](android-qualification-amd-2026-12-29.md). This run started
no managed cycles. It supplied no production qualification or template
promotion credit.

## Reviewed inputs

The coordinator verified a fresh B.1 build at
`04cd67e3f8b6e96e9fef68e49ff807bff79e8c4d`. The disposable builder
and the first-boot machine had separate boot identities and distinct
data disks. The builder verified the guest agent on the unmounted root
disk and returned six receipts. The coordinator compared the plan,
build record and candidate manifest independently. Before boot, the
archive check verified the two disk sizes, the size limits on the
other 13 files and all 15 digests.
See the [builder records and package inventory](android-builder-2026-12-30.md)
for the transfer digest and the build-time package list.

| Item | SHA-256 |
| --- | --- |
| B.1 record | `2661802e8d700341689738ec4105fedf72b7247b7648d1a349fcde33847cf810` |
| Guest agent | `e31c0526bb98e2c7b2711a2125903e8fea57db0ca56aedcfe033f4cc44cabff2` |
| Initrd | `4a84e8cc8842971ee660c03bf925c4b16a6f53fff2635d1f1a975c54016330e8` |
| Candidate manifest | `c52d0cac25ce33b66e420cc10e17c9d1622956bafc0446520e8cd0882bcc7642` |
| Root disk | `9ab566b107f2c7cd8cda7dcc2bf4d65fb09d90ee33c7e544ee24adc3877a4f60` |
| Data disk | `6ce61472337c8ef8026f0e812b5801c6e825799147df905b4b51a5f529abf234` |
| Cold plan | `a5b4127f1a2cec2176ce39f396fc90f3a42c6ddf77eae683b0f3b82d299ae379` |
| Startup observation | `72bd87127ee8a92ed3168e09b459b85dd82bbd40672a49e430965095e51ff4ba` |
| Result | `27324425d4bf42d6446f4f1338794802cd8be7ebedcce9763fe0de3e54393e4c` |

## Observations

The [one-use first-boot procedure](../runbooks/android-disposable-first-boot.md)
ran on a CPU-only KVM guest with 4 vCPUs, 12 GiB of RAM and a 40 GiB
XFS data volume. Both admissions checked the same boot, the input
digests and the available capacity. The Firecracker guest ran without
a network interface. The observer checked the executable, jail,
network namespace, thread credentials and resource limits twice.

The retained stage samples were `storage`, `adb` and `ready`. A second
readiness check returned the same startup observation. The VMM accepted
shutdown, drained and synced, then exited with status zero. The result
recorded `cleanup_verified: true`, `work_retained: false`,
`managed_cycles: 0` and `qualified: false`. Both disposable outer guests
powered off and their temporary storage was retired.

## Second build and input checks

**Readiness failed before the input probes ran.** The
[second transfer](android-builder-2026-12-30.md#second-transfer-for-the-input-checks)
was built from `1a9d7f413cb66cf1d5099052e54180c2887c4306` with the new IME.
Both disks passed independent readback. A fresh CPU-only 4-vCPU, 12 GiB
guest with a 40 GiB XFS volume checked both admissions. The runtime
passed launch and initial jail checks. The disposable observer then
reported `RuntimeError` in `readiness` with no accepted stage samples.
The recorded 782.879 seconds include staging and teardown. That number
alone cannot identify a service timeout. There was no successful text,
orientation, stale epoch or shutdown assertion.

| Record | SHA-256 |
| --- | --- |
| Cold plan with `--check-inputs` | `ddb21e9de7441f5c174a7f827b545bd2dc0591150b73cde13325dad73d9cba5d` |
| Failed result | `567e953354dabec436a6099fcef8112eb27406605015047b2ba3d7f48948f2c6` |

The runner recorded `passed: false`, `work_retained: true`,
`cleanup_verified: false`, `qualified: false` and `managed_cycles: 0`.
The outer guest powered off. Keep this transfer on hold pending diagnosis
and a fresh isolated pass. A successful offline archive review is
insufficient for installation or template promotion.

### What survived the failed boot

An isolated reader checked the powered-off disk and verified the same
digest before and after the read. The guest agent, IME APK, Android
profile, import archive and expected Docker image were present. The
serial log had no out-of-memory, no-space or ext4 error markers. The
unrecovered filesystem showed one container directory without a readable
configuration.

A separate reader replayed the ext4 journal on a byte-verified copy in
memory. The recovered configuration named the expected container and
image. It recorded no start or finish, no out-of-memory kill and no
restart. The Android data directory was empty. These observations narrow
the investigation to container creation, inspection and startup. They
cannot establish whether Docker returned a reply before teardown, or
whether a later state remained in memory. They give no evidence of an
IME failure.

The runner reported that the runtime stopped. After both inspections
the operator verified shutdown and released the disposable disks and
inspection scratch. The pinned inputs, compressed transfer and
redacted receipts remain available. This separate cleanup leaves the
failed result unchanged.

## Fresh input recheck

**The second build reached ready on fresh disks. Its text check failed.**
Another isolated 4-vCPU, 12 GiB guest verified the same transfer under a
new plan, boot identity and 40 GiB XFS volume. Both readiness samples
and startup observations agreed. The guest reported storage, ADB and
ready, then confirmed a 720 × 1280 portrait display. The next operation
raised `RuntimeError` in `text without editor`. The 698.382 seconds
cover the entire run including cleanup. There is no confirmed refusal,
text delivery, rotation, stale-epoch rejection or shutdown acknowledgment.
The observer stopped after the failed request.

| Record | SHA-256 |
| --- | --- |
| New plan with `--check-inputs` | `57bc6875ff6e984514077ad24a19976ecc757e8f4bed6fad1aa1e1f0ec934fbf` |
| Failed result | `612eacb0a67485f18837206e59b44a6dcdaa80ce8b7c902c559b06ebd8df3c0b` |
| Passive cgroup sample record | `43e802fbd30189ddba432202338000150cc0494a93f94fa790c0f37acd96884b` |

The isolated VMM used two vCPUs and 4096 MiB of guest memory. Across
136 passive samples, the cgroup recorded 3,418 throttled CPU periods
out of 6,880 and a 6 GiB memory peak. It recorded no out-of-memory
kills. These counters do not identify the cause of the failed action.

The runtime stopped and the outer guest powered off. Two readers
verified that the source disk remained unchanged, replaying the ext4
journal only on separate memory-backed copies. The recovered state
showed a running container and the selected IME. It contained no
operation marker. The recovered APK contents were incomplete despite
successful live startup checks. Missing data on these copies cannot
establish whether the service bound its socket or handled the request.

Both readers unmounted the source and powered off. The operator checked
the receipts and released their scratch space and the disposable guest
disks. The failed run still records `cleanup_verified: false`,
`work_retained: true`, `qualified: false` and `managed_cycles: 0`.
Keep this build on hold. Any change to the guest or observer requires
fresh inputs and a new review. Never resend an uncertain text operation.

## Remaining checks

Repeat the installation and policy reviews on an adequately sized host
before running the two managed checkpoint and restore cycles. Preserve
the new machine's own receipts and check for leaks after teardown.
The full endurance run requires separate evidence.
