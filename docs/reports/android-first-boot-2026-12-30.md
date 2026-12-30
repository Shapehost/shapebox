# Android first boot on 30 December 2026

**The isolated first boot passed in 427.698 seconds.** The new guest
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

## Remaining checks

Repeat the installation and policy reviews on an adequately sized host
before running the two managed checkpoint and restore cycles. Preserve
the new machine's own receipts and check for leaks after teardown.
The full endurance run requires separate evidence.
