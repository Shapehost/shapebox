# Android first boot on 30 December 2026

**The first isolated build passed in 427.698 seconds. The second and
third builds failed their input checks.** The second build had also
failed readiness on an earlier run. The first guest advanced past the
storage step that had blocked the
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

## Third build with the managed IME

**The first boot reached ready and failed the no-editor check.** The
coordinator and disposable builder used revision
`e65580d7a24c66e486808a98270577a800778a4f`. The guest reported
storage, ADB, ready and a 720 × 1280 portrait display. The single text
request returned `android_action_unconfirmed` in 908 ms. One matching
listener was visible afterward. The probe stopped there. The run lasted
634.9 seconds and completed zero managed cycles.

| Record | SHA-256 |
| --- | --- |
| B.1 record | `7db5bc0c2b0b4dc6173ade8ba5c524ff3722c631d6b8f49299e266ca91b405ba` |
| Guest agent | `6879ab73741cb378b638e430fa8308c7e73caf849d90559fd094aab4d9ecf3a3` |
| Candidate manifest | `3bfc8cfa2a6828480b0fe482044d3f4bb17ee2dd26804be2ba5a67b417f9278c` |
| Candidate receipt | `b737c3cb0b9bc2b45d608d0977e8c0d1f1ee1b0f2cb6f89fc24292357d16045d` |
| Input plan | `de9600a92c0e9ea9acdbc17b075e875bd69134d7628d4fe97ebee3f6219999e6` |
| Failed result | `b11e820c7e872eeef4fc3882a5927006f784a2437b6fee485bc0969ea836ee4a` |
| Passive cgroup sample | `8c9b3602383e576fbbdd3927076aa17479c9442f8a9e0f00e31f94b1ca7427a3` |

A separate offline reader found the selected IME. It replayed the journal
on a memory-backed copy and verified the source stayed unchanged.
The recovered app files were incomplete. The absence of an operation
marker on that copy cannot determine delivery. The readers and test
guest powered off and the disposable disks were released separately.
The original failed receipt still records retained work.

The verified Docker image has no environment entries. The old launcher
supplied only the client APK class path. The [runtime path review](../android-managed-text.md#java-runtime-for-the-pinned-image)
identified missing Android init exports, but this run did not capture
the precise point of failure. Keep this candidate on hold.

## Landscape check on 31 December

**The first no-editor refusal was confirmed. Rotation remained
unconfirmed.** The coordinator, builder and offline reader used artifacts
from `f0eeff1fd06b1e43be8a81cd0a2ad86da81b98bd`. The guest
reached storage, ADB and ready on a fresh pair of disks. It described
the portrait display and returned the expected error for a text request
without a focused editor. The first request to rotate to landscape
returned `android_action_unconfirmed` after 10,624 ms. The run lasted
690.026 seconds and completed zero managed cycles. It stopped before
the stale-epoch check and the return to portrait.

| Record | SHA-256 |
| --- | --- |
| B.1 record | `07ec3fe0cbb5f8d1077f49ca30368b61feb2054249a14da1b05167e184b09976` |
| Guest agent | `4bb6ea84f96a7a1fd13d05e1307921aae3b3e189c70abff87fd44e2c1dee8a9d` |
| Candidate manifest | `00e7e78e0d850e1ccfbe3864fbf29a6b643f3ab02d4db597c6b32df8c095fc5f` |
| Candidate receipt | `6b2c1b6cac0d63e7d919ae08496d257bbe2397a497ff2196ff87fcc061ce6efe` |
| Input plan | `0af8f838edb605738d7e0ce4afbb2588fd58eb57945f14f6cd840b00e864745a` |
| Cold result | `5ca6782100ce48c1e6f5a62ead50c2b1c324d19bb1e411477792cafd149d6339` |
| Passive cgroup sample | `4423df90e62a3c3879cdd60c0563af807e32da12d0fae6e82c3d32deef1b7339` |

A separate offline VM mounted the failed run read-only. Its first
inspection was discarded because a saved reference named an older
disk digest. A fresh reader verified the disk digest before and after
inspection and replayed the journal only on a memory-backed copy.
The saved Android settings recorded `user_rotation=1`,
`accelerometer_rotation=0` and `ignoreOrientationRequest=true`.
Those values cannot establish the native frame dimensions or when
the display applied the change. The failed run still reports retained
work. The outer VMs powered off and their temporary disks were
released after the independent inspection.

The [next build](android-builder-2026-12-31.md#isolated-input-result)
used [fixed rotation mode](../android-signed-orientation.md#rotation-and-frame-fencing).
It passed all seven input requests on a fresh pair of disks. The earlier
unconfirmed operation remains a failed result.

## Remaining checks

Repeat the installation and policy reviews on an adequately sized host
before running the two managed checkpoint and restore cycles. Preserve
the new machine's own receipts and check for leaks after teardown.
The full endurance run requires separate evidence.
