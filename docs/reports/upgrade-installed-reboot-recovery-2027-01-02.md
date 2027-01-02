# Installed rollback after a reboot at the swapped boundary

On 2 January 2027 the installed reboot test at `05f12db64a728a9cbaac66366cb9557835fe6ae6`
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
| Source | Linux microVM qualification accepted. All eight grant checks passed in 11,745 ms. |
| Interruption | Seven stages, no terminal receipt, no running services. The checkpoint occupied 34,510 bytes. |
| Second boot | The kernel boot ID changed. The virtual machine identity, XFS UUID, original owner slot and signed history matched. Both units were unused. |
| Source service files | The preflight configuration and both unit files matched the originals. The staged candidate executable remained in its versioned directory. The offline reader checked all four files against the receipt by content, device, inode, owner and mode. |
| Service health | Two new service invocations and zero restarts. The heartbeat sequence advanced from 6 to 7, and the qualification epoch from 1 to 2. A new accepted qualification matched a node mTLS audit event. Maintenance remained active. |
| Final journal | The seven original links were unchanged. One `rollback_intent` and one 2,660-byte receipt followed. Both the supervisor and the stopped-disk reader agreed on the decision, last link, qualification and receipt. |
| Shutdown | The second boot finished in 39.83 seconds with exit status 0. Both virtual machine processes and the probe exited. |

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

A first installed run at `0e2953c85` also passed. CI then detected a direct
audit-table reference in the test. The identical read-only query now lives
in the audit package. The results and evidence pins here come from a fresh
installation on the corrected build. The audit ownership guard passed.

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
go test -count=1 -run '^TestChainIsWrittenOnlyByRecordAndCommit$' ./internal/audit
go test -count=1 -run '^TestOwnerLock(sApplyRebootRecoveryFence|Guard.*)$' ./internal/hostruntime
```

## Evidence pins

| Record | SHA-256 |
| --- | --- |
| Installed test executable | `5f93087716df340604563256c876a7c7c89c8a514acca6027f6292b3100b5c40` |
| Test control plane | `b43273a66f3dcdbda10185bf2d8e9dd365c47cf05c99a38670940a0cec72d63b` |
| Plan | `b46aba21587089f5d2ee4ca0d14fef73780e70f0e89be6a6a31fe1b5d603d99a` |
| Authorization | `03ba050cc5ec6243002250d5aa97b570d03c5eb8928944f77fbe879e96020299` |
| Checkpoint | `a31f1e8a96b68bc85261b8fa7dd1fb6fade1a278be5465bc51ecffe4139fbe4d` |
| Operator intent commitment | `5aef3a78eedce516241ba9a4217fee1be8c163bf1e0940918b7862fe9500f626` |
| Recovery decision | `e83ebf9f7e6c67f28374142ae05d6ee74c221dec2a34acbe00da7a449975b6f3` |
| Rollback intent | `af515c8aec4d0bdc837fc3c679851389563b1b8a28df91ba3244090243aa02df` |
| Accepted qualification | `69d9f404ae7eea7dfc13d085b702983f43be75dd531baeed528df7ec5c0ff031` |
| Rolled-back receipt | `0fe7a0460d238c5c1d5343256f472522a5c686cc136b1b7bedb591df3f46a26d` |
| Independent disk verification | `eeb0ef6a13655d4075aea560fe2ae4052b91baeae6a6326587822dee67e8dd4b` |
| Selected records and metadata | `c6673cfe6b2cc287a43937a3476144a8e9a5527c487071ea55b1143064b368cd` |

## Remaining INS-01 scope

This proves one witnessed interruption followed by a controlled reboot
with autostart disabled. The observer had time to persist the checkpoint.
A [later test](upgrade-installed-abrupt-reset-2027-01-02.md) reset the
guest without a clean shutdown after that checkpoint. Host power loss,
enabled startup and recovery at other stages still require evidence.
The controlled reboot used an isolated issuer, a
test-only entry point and direct read-only control-plane observations.
The node's qualification succeeded under maintenance. Under the
[reporting contract](../design/node-service-upgrade.md#37-receipt-cp-report-and-chain),
an interruption before stage 11 publishes no pending marker. This receipt
records a local rollback. It does not prove grant expiry or final reporting
for an upgrade that reaches the reporting stage.

[INS-01](../security/findings-register.md#ins-01) remains open for
supported operator commands and general recovery. Control-plane upgrades
and uninstall have their own remaining steps.
