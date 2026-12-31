# Android builder and input checks on 31 December 2026

**The second transfer passed an isolated cold boot and all seven input
requests in 744.963 seconds.** The first transfer reached Android but
failed to confirm landscape rotation. Both results report zero managed
cycles and `qualified: false`.

## Selecting the transfer

Use the [inventory reader](../../scripts/release/android_guest_inventory.py)
with the date and the published transfer digest. The date alone selects
the first transfer. To inspect the second transfer, run

```sh
python3 -IB scripts/release/android_guest_inventory.py \
  --build-date 2026-12-31 \
  --transfer-sha256 62067b6a8624dd021b52f4d93c0ac0751f13a495da81057caef6a9d4e79cc410 \
  "$transfer"
```

Each build had a separate B.1 record and coordinator comparison. Before
boot, a second reader streamed all 15 files and checked the manifest
and the 14 payload digests, including the 4 GiB root and 8 GiB data
disks. Both candidates used the same
[test IME](evidence/android-text-ime-build-2026-12-30.json) and profile.

| Shared input | SHA-256 |
| --- | --- |
| Test IME APK | `c2b9ade73ba122ad427d5f6d8daa78a1b0f71f3af9707590de651e9b2fd00cd1` |
| Android profile | `d983ed1d34365037e5f8ee959eb6bf253f4e38956e62e85bbed7047fb70f59e3` |
| Package table | `5b13b94ae5453af9a22f34b5a8a31f67d4f59758b07c37d5e8f221b23fd51b5a` |

## First transfer

Source `f0eeff1fd06b1e43be8a81cd0a2ad86da81b98bd` produced the
[unconfirmed landscape result](android-first-boot-2026-12-30.md#landscape-check-on-31-december).
Keep this transfer for comparison only.

| Record | SHA-256 |
| --- | --- |
| B.1 record | `07ec3fe0cbb5f8d1077f49ca30368b61feb2054249a14da1b05167e184b09976` |
| Release archive | `11637d8002c50ddb37d1a5876842b09e925cd00362d2b3c7fd33d8490b46c04c` |
| Guest agent | `4bb6ea84f96a7a1fd13d05e1307921aae3b3e189c70abff87fd44e2c1dee8a9d` |
| Initramfs | `232d0a8c477b5ea50e5c2df9bf9b92dc724f395c8ad1a053f2780020e1bd6879` |
| Candidate plan | `5512b37019d51d6251e8b8fa9ba9e1518b13c688ffbc928bf7317dc28ed5dc2d` |
| Candidate receipt | `6b2c1b6cac0d63e7d919ae08496d257bbe2397a497ff2196ff87fcc061ce6efe` |
| Coordinator verification output | `8c6e7dd8979446e860e4710936e6fd790ee3cc2e87af133cb86178131bf5963e` |
| Candidate manifest | `00e7e78e0d850e1ccfbe3864fbf29a6b643f3ab02d4db597c6b32df8c095fc5f` |
| Root disk | `1618d9e583bf3c190787309780628751ae74c5a52548b2e7272b4356db8919da` |
| Data disk | `09dcf43b0bc5ff15d0eb4c410a4b9bdfaf08ab9b53d8ead5ff89f26363f07eb3` |
| Compressed transfer, 1,184,120,399 bytes | `e3e8c31452c98058cebb10f3f9d3f7b1ee0524117316064a78d01f7c0d24e3bc` |
| Unsigned SPDX document | `ae3be2603a0d03f5dabc609723e479c45fc2c58d31cdd2921600846ed0f2bd21` |
| Cold boot plan | `0af8f838edb605738d7e0ce4afbb2588fd58eb57945f14f6cd840b00e864745a` |
| Cold boot result | `5ca6782100ce48c1e6f5a62ead50c2b1c324d19bb1e411477792cafd149d6339` |

## Second transfer

Source `0602527be90a935aa1d7e139f8adb1ee631da740` includes
[fixed rotation](../android-signed-orientation.md#rotation-and-frame-fencing).
One builder ran out of space while staging the image, before build
approval. A new builder used a fresh plan, a larger system disk and
the same reviewed B.1 release. The coordinator verified the receipt
against that plan. A separate VM booted the candidate once.

| Record | SHA-256 |
| --- | --- |
| B.1 record | `36697146fa7d67fc5ed4c020fcfbdeebb4f841b8c0c8129a3271c268614945f4` |
| Release archive | `6ae77e5ce1439e417d02b1d4142ea2112979e8b8d77d68f015a98f6324ba82d3` |
| Guest agent | `ce3f25c69cd4258fbda0517a46a0d3097a98c5fcbfbe83395f1c6ed2796af647` |
| Initramfs | `0146fd2877fe2a86708b1f21f4dacbe6c085d53f26eb350be1dff888c4cd1f08` |
| Candidate plan | `df8b394986b886bf02c7239da59ba78bb91bc0ff305ffc4f11b95ddfdc3f5cf1` |
| Candidate receipt | `622325ea1e5153d95728293fa73fb3580f77d86646741f756944be06067633af` |
| Coordinator verification output | `7950e7bda274916d1ff236f25f1ddd02572816733e3e0381d3c1bd6eb3057425` |
| Candidate manifest | `c48b06cad770723c4371da9501b1c4c55701235f64022aa133abedbb20aee086` |
| Root disk | `475c9e39b02e153680dec3a871fa631369f6b8af3a23055f4fbc1884f2996450` |
| Data disk | `9fe87f2870039e8131093f5098669240bdb201ed8c38190511fe0a6e816ce317` |
| Compressed transfer, 1,184,119,526 bytes | `62067b6a8624dd021b52f4d93c0ac0751f13a495da81057caef6a9d4e79cc410` |
| Unsigned SPDX document | `b6e96ab61c17cda2fd20cbd69d763f027db59ff4ec0ea0cdae2260700bad436e` |
| Cold boot plan | `b56204133bd73e2b9d7309f6af9623bd6c3bf23f6d38676a3184ae67c8ca9d95` |
| Cold boot result | `20c0a3f270ab7218d54a26e40d6ae7f6cb90f54f404010a99c88e5b6364f056c` |

## Isolated input result

The outer VM had 4 vCPUs, 12 GiB of RAM and a 40 GiB XFS data disk.
Two admissions verified its boot identity, inputs and capacity. The
Firecracker guest had no network interface. Before startup checks and
again before shutdown the observer verified a two-CPU quota, 6 GiB
memory limit, zero swap allowance and a 2,048-task limit.

The observer recorded `storage`, `adb` and `ready`. The
[input procedure](../runbooks/android-disposable-first-boot.md#optional-input-checks-on-disposable-clones)
then made these requests, in order.

1. Describe the original portrait display.
2. Submit text with no focused editor and confirm refusal.
3. Rotate to landscape and confirm a new display epoch.
4. Request portrait with the original epoch and confirm refusal.
5. Describe the display again and confirm that the landscape epoch survived.
6. Return to portrait with the current epoch and confirm a third distinct epoch.
7. Describe the final display and confirm the same portrait epoch.

Readiness and the startup observation remained consistent after the
requests. The VMM acknowledged shutdown, drained, synced and exited
with status zero. The result records `cleanup_verified: true` and
`work_retained: false`. Both disposable outer machines powered off.
The verification checked all six retained receipts for each machine
and confirmed removal of the temporary disks.

| Observation | SHA-256 |
| --- | --- |
| Startup observation | `42ef20a456613a7c07dff15b8910559fb37ebe3bbe42c45452f26e9e969074c4` |
| Runtime configuration | `40ad329f9321d6eafa46a8afadfa22097cc0b8fb0d19258c9a0f3217dd50fd0e` |
| Passive resource sample | `9b133add8ee9484032dda3093ef62b74d5965a1c513c805c2b967dd6ae29f09b` |

## Package inventory and limits

Both transfers produced unsigned SPDX 2.3 documents with 136 Ubuntu
package entries and one root record. The package names and versions
matched. The two root checksums and document namespaces differed.
The reader rejected each transfer with the other's digest. It also
rejected the second transfer with only the date, with the default
selection and with the preceding date. All five refusals returned
status 2 and empty standard output.

These inventories describe the build-time package tables. They do
not enumerate ReDroid components or prove the contents of a running
installation. The [managed pilot](../runbooks/android-managed-acceptance.md)
still needs its own installation, enrollment, review and two checkpoint
and restore cycles. Focused text delivery, browser input, fork behavior,
the 100-cycle run and template promotion remain open.
