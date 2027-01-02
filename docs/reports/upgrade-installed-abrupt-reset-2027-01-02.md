# Installed upgrade recovery after an abrupt guest reset on 2 January 2027

**The original installation recovered on the same disks.** At the
`swapped` boundary of a test-signed ci.4 to ci.5 class II upgrade, the
installer stopped with signal 9. A separate observer retained the owner
reservation and wrote a checkpoint. The disposable KVM guest then reset
without a shutdown or final filesystem sync. The next boot restored the
source services, qualified the node and wrote a `rolled_back` receipt.

This extends the [controlled reboot](upgrade-installed-reboot-recovery-2027-01-02.md).
The test executable and isolated control plane came from
`6fa3d172908b237fcc3f61f28829aa5cc6d5e2b2`. Neither the physical lab host nor
a production installation was rebooted. Both services had startup disabled
in the reviewed installation plan.

## Before the reset

The installed inspection passed, refused a temporary
`multi-user.target.wants/shapebox-node.service` link added without a
manager reload and passed again after removal. Each clean inspection
matched the expected 18 manager properties for each service. The refusal
left the installation receipt unchanged, created neither an attempt nor
an upgrade journal and caused zero restarts.

The source passed Linux microVM qualification. The grant checks passed
in 11,825 ms. The two guests agreed on the proposed operation.
The first boot stopped at heartbeat 6, qualification epoch 1, with seven
journal links, a 34,500-byte checkpoint and no terminal receipt. Both
services were stopped. XFS remained mounted and PostgreSQL was active
at reset. The temporary input filesystem was unmounted separately.

## Second boot and independent verification

| Observation | Result |
| --- | --- |
| Identity | A new boot ID on the original OS and DATA disks. Neither unit had run. The separate operator record still matched the reserved intent. |
| Recovery | The boot log recorded ext4 recovery and both the start and end of XFS replay. PostgreSQL 16 logged an interrupted shutdown or recovery and subsequently served the health checks. |
| Before authorizing rollback | All 18 file identities and hashes matched. These covered two installation records, the plan and seven journal entries, the checkpoint, owner and intent, preflight, two units and both executables. |
| Installed services | Both restored services had new invocation IDs and zero restarts. The heartbeat advanced from 6 to 7 and the qualification epoch from 1 to 2. A new accepted qualification matched the node audit event. The node stayed in maintenance. |
| Journal | The original links remained unchanged. A single `rollback_intent` completed the eight-stage chain. The final receipt contained 2,661 bytes. No pending marker or acknowledgement was present. |
| Exit | The second boot finished with status 0 in 39.83 seconds. |

After shutdown, a separate reader verified the class II signature,
the original owner and intent against the operator record, all eight
journal links and four installed file identities. Two reads of the
stopped XFS journal matched. The reader reconstructed the exact receipt
bytes and compared them with the supervisor's result.

A temporary Go test overlay passed the saved bytes to
[`ParseRebootRollbackReceipt`](../../internal/upgradegrant/reboot_receipt.go).
It accepted the original and rejected a different final link, a reused
boot ID, a shared service invocation, a changed outcome, a changed stage,
trailing data and truncation. The selected records were retained privately
before retiring the disposable disks.

## Focused checks

The installed executable passed 111 checks. The Linux race run passed
1,141 tests and subtests with no skips, including ten repeats of the disk
tests. The 52 installed transport checks also passed in a separate
read-only container with temporary service directories.

```sh
tags='integration ins01vm ins01cycle ins01eligible ins01launch ins01interrupt ins01reboot'
go vet -buildvcs=false -tags "$tags" ./cmd/shapebox ./internal/serviceinstall
go test -buildvcs=false -race -count=1 -tags "$tags" \
  -run '^Test(UpgradeStartup.*|InstalledLaunch.*|WriterReviewDoesNotAllowInstalledLaunch|UpgradeUnitJob.*|UpgradeActivatingHelper|UpgradeActivatingStartJob|HelperStop|HelperStoppedRecord|UpgradeSwapFiles|UpgradeSwapReload|RollbackUnits|CompareRebootGeneration.*|RunningUpgradeUnits|RunningUpgradeGroups|RunningUpgradeProcessLifetime|UpgradeHelperStart|UpgradeNodeStart|PairedUpgradeReads|ActiveHelperPin|UpgradeSwappedRollbackHistory|INS01(Interrupt.*|Reboot.*))$' ./internal/serviceinstall
go test -buildvcs=false -race -count=1 -tags "$tags" \
  -run '^TestINS01Peer(Interrupt.*|Reboot.*)$' ./cmd/shapebox
go test -buildvcs=false -race -count=1 -tags "$tags" \
  -run '^Test.*RebootRollbackReceipt.*' ./internal/upgradegrant
go test -buildvcs=false -race -count=10 -tags "$tags" \
  -run '^TestUpgradeStartupDisk$' ./internal/serviceinstall
```

## Evidence pins

| Record | SHA-256 |
| --- | --- |
| Installed test executable | `b937b7390a99ab1d9663676ad9cbaec4266fcab5fcaf11566ede973502f3bda3` |
| Test control plane | `fb332eee43ead10493d8383e27bb68dfcf2c6fedab704892dbd33d445e514dee` |
| Plan | `4c9b6721e407eceeeea8f6072e072f0b4abb638f594f063164b1cc3b91cfbd31` |
| Authorization | `9f9d9090db49ecb82b6245d3828e36332ba7d240ae193a9b14175a8fa3cbd575` |
| Checkpoint | `984f4341ba35c7a972f5479bc9f3f5df9be06d80c5d24dfc446765480504be83` |
| Operator intent commitment | `02d9f175c78d1527451efafbb99d0a75bf79ac9b6812f848cd12ab51a2e8bbde` |
| 18 file records across reset | `926d8ae472fdcb50e735b8631bdf5feb1ddc7d130a1ea5785495619f98a600ea` |
| Recovery decision | `10a457867b18bb6364b1edebb48b984292fba15c1a3bcd70eef76b42b38cf934` |
| Rollback intent | `f43b73b7eceeb5795f166e6ffb520fd7fb34c3a9ef5ba3d66171a6452dd58556` |
| Accepted qualification | `7a33ef90c701644f17587e0a7087cc21e6815be22a8085c821c8a7033cce493a` |
| Rolled-back receipt | `85720d6b8581dc573d27e18422cfb17590ddd2f47e7b3f38313ea00d266ad28e` |
| Independent disk verification | `3b744cfb8650cd51c1e00860d499c701779d869a9c31918bdf03b4b35f303659` |
| Selected records and metadata | `a53b93d9bf9c79daebb83c062db855304ae1f9cde93ecfb5491e457b0edc9166` |

## Limits

The interruption preceded admission reopening and the pending heartbeat.
The [reporting contract](../design/node-service-upgrade.md#37-receipt-cp-report-and-chain)
keeps this rollback local. The [completed upgrade](upgrade-installed-marker-retirement-2027-01-02.md)
exercised reporting and marker retirement separately.

This test covers one witnessed interruption after the checkpoint was
available. It does not simulate loss of host power or storage caches,
loss of the checkpoint, or failures at other stages. The startup checks
require disabled units and independent exclusion of competing changes.
[INS-01](../security/findings-register.md#ins-01) remains open for supported
operator commands and wider recovery coverage.
