# Installed rollback after a reboot at the swapped boundary

On 2 January 2027 the installed reboot test at `0e2953c85e83917df98b10eb9b9424051fde2f03`
passed. Both original services ran with zero restarts. The stopped disks
contained one `rolled_back` receipt matching the independent observation.

The [same-boot rehearsal](upgrade-installed-crash-recovery-2027-01-01.md)
retained the original supervisor. This test powered down the installed
guest after a witnessed interruption, then launched a new virtual machine
process with the **original OS and DATA disks**. It used the same
test-signed ci.4 source and ci.5 candidate. The owner and operator ran
in separate disposable guests on the first boot. Only the installed
guest returned for recovery.

## Boundary under test

1. Install ci.4 with both systemd units disabled at boot. Enroll the node,
   confirm its Linux qualification, drain the empty installation and issue
   the reviewed class II grant. The issuer, installer and independent
   operator retain their separate roles.
2. Interrupt the installer after it synchronizes `swapped`. The surviving
   observer verifies the exit and saves a bounded checkpoint. Preserve
   the occupied owner slot, independent operator intent and seven journal
   links. Stop the control plane and request an actual guest reboot.
3. With both guests stopped, read the original installation, XFS journal
   and operator archive without mounting the disks. Verify the signed
   grant, original file identities, stage chain and checkpoint. Require a
   different kernel boot ID on the same virtual hardware and verify both
   units are unused. A fresh rollback decision binds both boots, the
   checkpoint, the plan and the operator's original commitment.
4. Acquire new locks, verify both possible file forms and write one
   `rollback_intent` before restoring the originals. Reload the units,
   start the source helper first and confirm its process, executable,
   fleet lease and generation. Only then start the source node. Require
   the first new authenticated heartbeat and a fresh accepted qualification
   before writing a receipt.

## Results from the installed guest

| Observation | Result |
| --- | --- |
| Source | Linux microVM qualification accepted. All eight grant checks passed in 11,780 ms. |
| Interruption | Seven stages, no terminal receipt, no running services. The checkpoint occupied 34,510 bytes. |
| Second boot | The kernel boot ID changed. The virtual machine identity, XFS UUID, original owner slot and signed history matched. Both units were unused. |
| Source service files | The preflight configuration and both unit files matched the originals. The staged candidate executable remained in its versioned directory. The offline reader checked all four files against the receipt by content, device, inode, owner and mode. |
| Service health | Two new service invocations and zero restarts. The heartbeat sequence advanced from 6 to 7, and the qualification epoch from 1 to 2. A new accepted qualification matched a node mTLS audit event. Maintenance remained active. |
| Final journal | The seven original links were unchanged. One `rollback_intent` and one 2,659-byte receipt followed. Both the supervisor and the stopped-disk reader agreed on the decision, last link, qualification and receipt. |
| Shutdown | The second boot finished in 40.43 seconds with exit status 0. Both virtual machine processes and the probe exited. |

The independent reader verified the class II authorization signature,
reconstructed every journal link from the plan and validated the original
owner and intent commitment against the operator archive. It compared two
reads of the stopped XFS journal, checked the original OS files and
reconstructed the exact receipt bytes. A separate local test passed those
bytes through `ParseRebootRollbackReceipt` using a temporary Go test overlay.
The selected records and hashes were saved before the disposable disks
were retired.

## What failed during rehearsal

- The checkpoint exceeded the 16 KiB journal limit. A separate bounded
  checkpoint reader accepts up to 384 KiB and bounds the embedded history
  separately. Journal receipts retain the original limit.
- A systemd reload can populate initially unset timestamps. The reload
  check permits this specific transition and checks the other unit fields.
- Boot-time memory availability and mount IDs can change. The new boot
  must satisfy the installed memory budget twice with a stable reading.
  The expected policy is reconstructed from the signed source and the
  observed DATA mount through the pinned helper's root. The historical
  generation stays unchanged.
- A systemd `Type=simple` start can return while the node still has its
  launch credentials. An early UID check rejected that transition. The
  observer now holds both process descriptors and checks unit continuity
  through the first authenticated heartbeat and accepted qualification.
  It then checks the running credentials, executables, cgroups, fleet
  lease and generation before allowing publication.

## Focused checks

The installed test executable passed 111 checks. The Linux amd64 race
run passed 480 tests and subtests with no skips or race reports. The
owner-lock coverage checks also passed.

```sh
tags='integration ins01vm ins01cycle ins01eligible ins01launch ins01interrupt ins01reboot'
go vet -buildvcs=false -tags "$tags" ./cmd/shapebox ./internal/serviceinstall
go test -buildvcs=false -race -v -count=1 -tags "$tags" \
  -run '^Test(CompareRebootGeneration.*|RunningUpgradeUnits|RunningUpgradeGroups|RunningUpgradeProcessLifetime|UpgradeHelperStart|UpgradeNodeStart|PairedUpgradeReads|ActiveHelperPin|UpgradeSwappedRollbackHistory|INS01(Interrupt.*|Reboot.*))$' \
  ./internal/serviceinstall
go test -buildvcs=false -race -v -count=1 -tags "$tags" \
  -run '^TestINS01Peer(Interrupt.*|Reboot.*)$' ./cmd/shapebox
go test -buildvcs=false -race -v -count=1 -tags "$tags" \
  -run '^Test.*RebootRollbackReceipt.*' ./internal/upgradegrant
go test -count=1 -run '^TestOwnerLock(sApplyRebootRecoveryFence|Guard.*)$' ./internal/hostruntime
```

## Evidence pins

| Record | SHA-256 |
| --- | --- |
| Installed test executable | `0c7806055f365384d819e393b14f37ce008d372110770c74a005478827b73ef9` |
| Test control plane | `1fca959a0471257aaa79804bb34c2f57d713c6a8b55486bc4001f75286b6c2c9` |
| Plan | `ba9e4e4b3b64e26f0babe022ee67bcdb2dbf54b95169069cf533cae36835406b` |
| Authorization | `4a0103c765505a1c28c76c69d0b23cccd81fd48d4923314f6ff1a87f93b86f24` |
| Checkpoint | `a8c295839ea23bac7036c440a094d603d02219eddc0fee7a1ea541772c1e2a7f` |
| Operator intent commitment | `5088a6e918ad0d8da4e18acc2c54c9e244cec62b92d52800517b320c3cf299bd` |
| Recovery decision | `328e20219fe8052d2e1d868e3777903ad9593d79e39cd954eb341117a329ed29` |
| Rollback intent | `34441fb39b64b72d470ffdfcd186a671814dfbba7b05c76dc1c42513e8480c46` |
| Accepted qualification | `8f3c1f97b510387cf333be3791addda57c07486e429b44a2b48cc183d2127723` |
| Rolled-back receipt | `43ead6790d8f876be88eee259127f021cc90dfc915b9905004aedf35874d92a2` |
| Independent disk verification | `0b1ffc8694e66e81308b0e9ba9513d0337dfaebd84b2981ec89b0bf4a6686359` |
| Selected records and metadata | `e7cd5d7ab7c87aeb36f1fab49ec015a0d82612f66de98ec5dec875453b4f6c4b` |

## Remaining INS-01 scope

This proves one witnessed interruption followed by a controlled reboot
with autostart disabled. The observer had time to persist the checkpoint.
Abrupt power loss, automatic startup and interrupted recovery at other
stages require separate evidence. The test uses an isolated issuer, a
test-only entry point and direct read-only control-plane observations.
The node's qualification succeeded under maintenance. Under the
[reporting contract](../design/node-service-upgrade.md#37-receipt-cp-report-and-chain),
an interruption before stage 11 publishes no pending marker. This receipt
records a local rollback. It does not prove grant expiry or final reporting
for an upgrade that reaches the reporting stage.

[INS-01](../security/findings-register.md#ins-01) remains open for
supported operator commands and general recovery. Control-plane upgrades
and uninstall have their own remaining steps.
