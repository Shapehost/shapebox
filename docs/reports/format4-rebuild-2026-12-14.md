# Format 4 rebuild and offline verification, 14 December 2026

**Two Linux amd64 builds agreed on every release file.** The private lab
candidate was `4d0fc649d2cbc02b36ab3a70bc34d9f191d07b07`, version
`v0.0.0-lab+m5.4d0fc649`. It used one disposable Ed25519 key in the
offline build container. No production key, signing approval, deployment
or public distribution was involved.

## Reproduction and digests

Follow the [format 4 build and check](../runbooks/release-n-format4.md)
with this revision and day `20261214`. The two macOS arm64 verifier
builds agreed. The Linux builds used Go 1.27.3. Network access was
available for module preparation. Signing ran without network access.
The recorded migration list contained 100 entries ending at
100. The unit pins matched and the archive contained five
binary SPDX documents. A fresh key changes the signed output on a new run.

| Item | SHA-256 |
|---|---|
| Archive | `6f81dabf76a8c956701a00f8917eb471462fab472c3248f7ed0fa3e3dac8dd38` |
| Manifest | `63ba1e6dce3043bca62c3786383769eb5a05ed0597ada39e31a237684fc86ebf` |
| Signature | `86baf17a14d358effa7e96992476ffe93f2e98f70e8e132143fde2f714e41760` |
| Companion | `97456c6da3beba3cc9827b0754e502d5a1f6478e5f090cdf0f70e49354d679b8` |
| Build record | `78a0ea7d75d20b421f7ff4e730328a668fe7af8883da84b9677b53e55e637990` |

The build stdout, saved build record and reconstructed offline result
were identical. The build directory and retained digest were separate
private directories under the same account. This does not establish
independent custody. The verifier refused a wrong version. The dry
upgrade step refused to proceed without a configuration.

## Bootstrap and inventory tests

The pinned bootstrap verifier authenticated the companion without executing
it. A separate [real output test](../../scripts/release/test_verify_bootstrap_v4.py)
first refused a copy under the default macOS temporary directory. Repeating
with the same bytes under a private home cache directory passed. The v1
and v3 helpers refused the format 4 build. The initial Python selection
passed 34 tests and skipped the two opt-in build cases. The above build
and real output check were run separately.

Both Go release packages passed three race runs. Seven malformed but signed
[SPDX fixtures](../../internal/release/sbom_test.go) had passed verification
before this revision. After the change verification and extraction refused
all seven. This covers the shipped binary descriptions. It leaves external
images, kernels and operator software outside the archive. Later commits
are outside this build, and the installed lab evidence retains its original
candidate.

## Integrated rebuild and local staging

A second pair at `d7c595d4f24265ec8e6928d26133e9d038c84107`,
version `v0.0.0-lab+m5.d7c595d4`, used a fresh disposable key.
It includes `aff3661d1`, which rejects three more contradictory subject
declarations in signed SPDX documents. The Linux outputs agreed, both
macOS verifier builds agreed, five SPDX files were present and all 100
migration entries were recorded. The independently saved record digest
matched the offline check. Wrong version and older helper checks refused
the release. Both Go vet configurations, 24 runtime source guards and the
host path inventory test passed for this revision on macOS.

| File | Bytes | SHA-256 |
|---|---:|---|
| Archive | 57799287 | `747953f37455e8193de3096f6efa280bf3eaae0a24ecbbf791015a4997e6fd85` |
| Manifest | 2783 | `72db001149c8649087d47df33c3bd5a0cb39a8c4701c67027f674dedadefcc5b` |
| Signature | 64 | `92462e373b731a0dd8471388f137cbf2eac11dd6ded28249f4df87e07e71c139` |
| Companion | 25576416 | `f6d0953083ad902defa3a696f5ce7d31afa42d250ee20b9b37f2e696fdb6eb29` |
| Public key | 113 | `40863725ae2c4f7c4e9ed5bd66dd4117884c61e20df2da77cdadeb9e7a5c918c` |
| Bootstrap verifier | 5691 | `5244d91cc4ec9e217e85646d88bb3c8ac92c6a14b63507225e68b6e7febd2534` |

Build record SHA-256 was `f20a0422d7468eb4dc63c2a0dee958f6f7d21896fe39ca1895950709d7a50793`.

For both revisions the [local pipe procedure](../runbooks/release-n-staging.md#send-through-a-local-pipe)
used build A as input, sizes from build B and digests from the checked
record for the four distribution files. The public key matched the
record and the verifier matched its source pin. Each of the six files
arrived with mode `0600`, one link and the expected digest. Repeating each
transfer failed without replacing the inode. An all-zero archive digest
left a separate stage empty. The pinned checkout verifier authenticated
the staged companion without executing it. The macOS CLI verified the
staged archive and returned the exact manifest. Temporary stages were
removed. No ticket, remote transport, installation or activation was tested.

## Schema 101

Revision `4ebb89c37adbb97678f37c9ebf8b6c0136960fd9` includes the
[optional retention loop](outbox-retention-2026-12-14.md). Two Linux builds
agreed with a new disposable key. The offline check reproduced the saved
record, the six-file local staging checks passed again and the wrong
version and older helpers were refused. Both vet configurations, 24
runtime guards and the host path guard passed. Disposable PostgreSQL
16.16 ran the full integration suites under the race detector. All 102
top-level migration tests and all 96 recovery tests passed without skips.

| Item | SHA-256 |
|---|---|
| Archive | `5ecfbe82396778ca2a885fff491113dbbb227d1cb345114b465deba9f6321d59` |
| Manifest | `61ee7b6aceb10ad6b6f29ab71866cbed9f0fc0561430b2802672e2a54186c7b5` |
| Signature | `cea39de66afa598854bfb3f652d784886b9af9b9eb785e85f67f1f569c17bb36` |
| Companion | `1c53af4292416c4463410b3311d29840fa1228d16879c966f0f8116249c266db` |
| Build record | `5b30b0dbbc2057dfb6dd364d658ea09aa6d69971d0a65214341333d9bd87308e` |
| Ordered migration list | `d05818dca0d37d170b91d3f6ac4912fe4c287e7bddadb6a2dc892a5c6c249985` |

A separate disposable cluster used the migration package at `b92267117`
to generate upgrade reports before and after applying the schema. The old
[lab verifier](../../scripts/lab/release_n_migrations.py) refused the fresh
report because it expected only migration 80. The updated verifier checked
both 80 and 101 in order against the above release list. The second report
showed 101 applied migrations and no pending work. All 20 verifier tests
passed on Python 3.9 and 3.12. This exercise used local reports and does
not authorize an installed upgrade.

## Source ownership build

Revision `3e782bfd7a000f08968255f4b01cebcad408233f` produced
`v0.0.0-lab+m5.3e782bfd` with a fresh disposable lab key and 101
migrations. Both Linux amd64 builds agreed. The offline check reproduced
the saved record, and the real build passed the format 4 bootstrap
test. Six files passed local staging and overwrite refusal. The staging
check rejected an incorrect archive digest without leaving a file.
This was a private rehearsal. No installed release or public key changed.

| Item | SHA-256 |
| --- | --- |
| Archive | `e00d4fb030a2801c6e294889bfc2d337c6bfb2b41a52b26ac1e1014e1fb65295` |
| Manifest | `01a65715facf4aadea43e0ea719eed5f73021d89032afcc484cb84a4bc2d5d8d` |
| Signature | `0b000649b1b4944c4d05852f5fee9483b9b3a1599c4814ebcd0e9a55bc84658a` |
| Companion | `90585f9e470182c9b75760d6c6341e2f0e256a102af542db09ff0583e3eacc3c` |
| Build record | `7dfafefcc94ecbbbbf0fe6f9a13870d877e22d04dd9bc9a1ceb29e5294ead40e` |

A subsequent clean export at `4bc593324` passed default and integration
vet, 24 host runtime guards and the host path guard. All 105 top-level
migration tests passed with the race detector on PostgreSQL 16.16 in
65.477 seconds, with no skips.

## Schema 102 build

Revision `d863726170351561f5208ee6cffba21fe5cc95cb` produced
`v0.0.0-lab+m5.d8637261` with a fresh disposable lab signing key.
Two Linux amd64 builds agreed. The offline check reproduced the saved
record, the real bootstrap test passed and the six local staging files
matched their pins. Repeated staging and an incorrect digest were refused.

| Item | SHA-256 |
| --- | --- |
| Archive | `30628aedcb2ae866dd0b4981557f811aee5dc41efd3d628c45008b53b6ba7491` |
| Manifest | `9e6f76429b99f60aefe745bce768f586147fb3d199dafd13b39351cd4ef566f4` |
| Signature | `c449263346a508a8e27bd29f7adabe57f47aa21f5b46957686e92d605cde047b` |
| Companion | `f6db5f2801818889dcbe3b6697abab92e42ee5a95fb470fea821ccc1cda9af99` |
| Build record | `9c61e5aeee6a8aeaca6375a66b2529efcaec1c24838c5bd3c76fc91b15687e0d` |
| Ordered migration list | `d6dc45aed93ed87848e6796faa408b464c6e2e1b7f6899d2c81a84087469f5d2` |

A separate source export produced the same ordered migration list.
The [lab verifier](../../scripts/lab/release_n_migrations.py) accepted
the reports from a fresh PostgreSQL 16.16 cluster before applying all
102 migrations and afterward with zero pending. The last migration is
[write-once machine placement](checkpoint-machine-placement-2026-12-14.md).
No release was published, approved or installed. Subsequent commits,
including the publication restore prerequisite and teardown refresh,
are outside this build.

### Offline build receipt recheck

The [checker](../../scripts/lab/release_n_build.py) now verifies the two
[release-build](../../cmd/release-build/main.go) results against the expected
container paths before using the Mac verifier. The retained schema 102
candidate passed the [offline procedure](../runbooks/release-n-format4.md#recheck-offline)
with the build record digest above. Both receipts named their own four
outputs for `v0.0.0-lab+m5.d8637261`. Both output directories matched by
name and SHA-256. The checker reproduced the original record digest and
all 17 manifest file entries. The migration list at `2e4cd76aa` still
matched the candidate, which only covers source revision `d86372617`.

The [fixture tests](../../scripts/lab/test_release_n_build.py) refused
empty, swapped, stale, incomplete and ambiguous receipts before verification.
On Python 3.12, 79 tests passed across the builder, migrations, format 4
installer review and installation pins. This recheck used the existing
candidate and skipped the optional Docker rebuild. No signing or deployment
took place.

## Collection status build

The next disposable build used `d7b606a485de03b808a6c307f9f847548f24395d`
and version `v0.0.0-lab+m5.d7b606a4`. Two Linux amd64 builds agreed.
The offline check reproduced the build record. The real bootstrap test,
wrong-version refusal, unit pins, five SBOM entries and six local staging
files passed. Staging refused a bad archive digest and repeated delivery.
The last of 102 migrations remained 102.

| Item | SHA-256 |
| --- | --- |
| Archive | `e2ca5c3fdccb651898c96d3f04f75a5d353a6a06c4ed763ea5eb1816481ee868` |
| Companion | `4d5461da18167bbeffa9b0bc5d62ab315d7bbbf3feb3d371c379a6af9ad30798` |
| Manifest | `e5d0323f3341ba52382346bf404f959faf8ceaa11c350f1224c6034325dc7915` |
| Signature | `86cfbd05e920f570cdcaa545c8ce31a55ebeee6578b6ef53e06997204f051da5` |
| Build record | `67c5594de33bde375f9f754f44f1cc6e9690223c509542d6bfe49cc19c9c0bf2` |

This revision includes project reboot collection status and the file
rehash. Later signed history reads and soak inventory changes are outside
the build. The disposable signature provides no release authorization.
No publication, installation or machine change took place.

## Import observation build

Revision `8ce2aafa6f08bb4e7879e62af859b82ddf808aba` includes the first
import observation recheck and standalone login fix. The later journal
buffer check and collection deadline change are outside this build.
Two Linux amd64 builds agreed. The offline record check, bootstrap
verification, wrong-version refusal, unit pins, five SBOMs and all six
local staging files passed. The staging test refused an incorrect digest
and repeated delivery. Migration count and last migration were both 102.

| Item | SHA-256 |
| --- | --- |
| Archive | `2310d841bb70fa2605c0464834f9cd6b48107789b361203120099cc7a60df776` |
| Companion | `be0161ce8a85e44514ecde1a358addbbfca1bc15d349884e67a9c6a88a4faf72` |
| Manifest | `8ff3f7671e231b962466cfbd35e9a6ff4ca9e262a0ca69a8f8606462e54f175f` |
| Signature | `61a1e185b610f5b889c495267b72a98ed42503938964f9ffd582bd489b74ca44` |
| Build record | `e52296ca1bfa67a85396942609c653002115704c528046afb531e85c0c3ba04f` |

Signing used a disposable key. No artifact was published or installed.

## Independent refusal cases

The [real reproducibility test](../../scripts/lab/test_release_n_build.py)
at `1828b3dab` now changes the product, Go toolchain and format individually
in both manifest copies. Each case must fail the corresponding manifest
check. Both archives then receive the same one-byte change. The build
checker and CLI refuse them. The test restores the archives before
substituting another public key. Both the independently pinned record
check and bootstrap verification refuse that substitution. Restoring
all files must reproduce the original verification result.

With `RELEASE_N_REAL_REPRO=1`, all 19 tests passed in 133.216 seconds.
The disposable test resolved HEAD to
`75edd69e8239635c3e5ccfb6a72a064d106ad0ab` before building. Both builds
produced archive SHA-256
`10a2075de9b2330631b2e5c91368b54b7440a04821a5cf46eb000ccd1f56361a`.
The fixture removed its private output and detached checkout afterward.

## Recovery and soak build

The local build at `1adce8ce679c4e0fc1b4d90b590b1a562a477b82`
includes [restore reconciliation](s32-restored-publications-2026-12-14.md),
[drain accounting](s35-soak-evidence-2026-12-14.md#interruption-and-drain-accounting)
and the [node capacity counter](../runbooks/alerts.md#object-store-capacity-during-publication).
Two Linux amd64 builds agreed. The offline check reproduced the original
record. The real bootstrap check, wrong-version refusal, systemd unit pins,
five SPDX files and six staging files passed. The staging receiver refused
a bad archive digest and duplicate deliveries. Migration count and last
migration were both 102.

| Item | SHA-256 |
| --- | --- |
| Archive | `ecb5db16abd3b851da58772a62fade57d7ce54a1d392f8df38fb40dc4a64c255` |
| Companion | `896d564b303f54dbe0978a6a575ba84d0f868cf0b877b8242d73cdb3a1db51ee` |
| Manifest | `37511b37f8e9ae34fb15ecc84e3d3189d3b818a7a63fe162df8636f6dc1634a4` |
| Signature | `90a3a62db0affeb4161e80a02efd75dd83e907bac63d42a38d9cdc29a6a70e41` |
| Build record | `78ca33abf9b30d0f45fd8a82cd88c188ea47e7918cb974789a01a0b560560e0b` |

This used a separate disposable signing key. The later terminal fixture
and host-path inventory corrections are outside the build. No publication,
installation or production signing took place.

## Active index repair build

The local Linux amd64 build at `bee0c09b4a8a3ddba99cf9a2d14d93bbed7fc06d` includes
[active index maintenance checks](s36-active-prebuild-2026-12-14.md) and
[enrollment persistence](s12-enrollment-local-save-2026-12-14.md).
Both builds agreed. Offline verification and the real v4 bootstrap test
passed, including wrong-version refusal. The record confirmed the unit
pins, five SBOMs and 102 migrations ending at 102. Local staging verified
all six files with a disposable signing key. The installed candidate did
not change. This build predates the S24 holder snapshot fix.

| Item | SHA-256 |
| --- | --- |
| Archive | `56db8d41e0045a3dd6882a70c157b383c2c39778ed5fdf386df9e9ccec72ea35` |
| Companion | `6baefa37f7280a0d44d2e0f7ef3eebe8453fdb6a2ccf3bda4e6cd2b449f615a0` |
| Manifest | `6539bdf002e1414bde628bb767c00164658e46d72380e3574a336551ad97c28b` |
| Signature | `7a96ffd244e3dfdfbd246982cb87ee1cbba8140ac073373535b32095f5eb7554` |
| Build record | `e8a9a26760958b916ce3fdac7abcdf0e54132d9273ca3ac9d4cbcc9c93505562` |

## Snapshot delivery and idle policy build

At `7b36f8723638956605e4d67d396e07b068c0797f` both Linux amd64 builds agreed.
This revision includes [snapshot delivery](s22-snapshot-delivery-2026-12-14.md)
and [idle policy confirmation](s28-idle-lifecycle-confirmation-2026-12-14.md).
The offline record check reproduced the original bytes. Bootstrap v4,
wrong-version refusal, systemd pins, five SBOMs and local verification
of all six staging files passed. Migration count and last migration were
both 102. Signing used another disposable key.

| Item | SHA-256 |
| --- | --- |
| Archive | `e0ab9ec2f107e62ed5fa5d9bd3a68a56fe9bd69b23a7fd78a6c1edfb578b2547` |
| Companion | `8b08b2444170d344b730906d1d3d7dc2e07f0f7ac1b86017d296844d062ad8ec` |
| Manifest | `24095399a601197c2d9395221534d2dd2d36047f4cd456d963f76a9409987d4c` |
| Signature | `7604ee5b8dcb20f72e3a7fe0bfbdab480c1385f4b27ddad7f916cdb7f762c683` |
| Build record | `02899d4403dffbecaea79d2376518b1eb12cfcdc47434562ed554573462e08a1` |

This build predates the collector confirmation, operation event ordering
and checkpoint delivery fixes. No public release or installed change
followed from this test.

## Lifecycle read and terminal build

The two Linux amd64 builds agreed at `0c53ba078037a9384afe097502ac55338ee26d87`.
This revision includes lifecycle reads and [terminal commit handling](s18-terminal-commit-2026-12-14.md).
The offline record check produced identical bytes. Bootstrap v4 accepted
the build and earlier verifier versions refused it. Local verification of
all six staging files passed. Migration count and last migration were 102.

| Item | SHA-256 |
| --- | --- |
| Archive | `acec869abd9928d6c011ce6a1e03676c20ca90366b43e2a386e8875eb075ee44` |
| Companion | `399b9673272db227e48372bbb7a09db8e544861e0605c6863c931e5c985f894b` |
| Manifest | `1afd221ee7a02744f92b298f772c260d4e92ebb56299541d03b51f028bc9b40f` |
| Signature | `41f10fa95e92b319da80b236b4099f2b3eae20d19d968e6508e4126762979b42` |
| Build record | `d248d268dc44de8fb731c147cfe473d8bdc4ce9aede7a6dd073a9184dd0ab3b8` |

This disposable-key rehearsal predates deferred desktop loading and
subsequent recovery and repair changes. It did not publish or install
the candidate.

## Publication and attachment build

The two Linux amd64 builds agreed at `0300ebfba418e8a99461b6a789181419f9d1cae1`.
This revision includes [publication confirmation](s23-publication-confirmation-2026-12-14.md),
deferred desktop loading and [unsent attachment cleanup](s17-s18-unsent-attachments-2026-12-14.md).
The offline record check reproduced the original bytes. Bootstrap v4
verified the build and refused an incorrect version. The v1 and v3
verifiers refused it. Local verification of all six staging files passed.

| Item | SHA-256 |
| --- | --- |
| Archive | `fe7053820ba099b4715f7f6261e366cafe186927e4079e5cabab8d06ab266ded` |
| Companion | `878579157180e3f9f2e510c4bdc8f52e1a3fefdafa46aebf788df600afb22333` |
| Manifest | `82ba02aed8e1ea0729cb37cb8c96bd127ac1b921336e5e4be2ab2d6e06debba1` |
| Signature | `778bbb6ff558765399346a54034435f8c2c221b7eaf7a05d4dddd111506c2680` |
| Build record | `c908c3cfb9748d9e6f455a46bf94c070cfa07b00a4eb46ad18197358ed47843e` |

The disposable key grants no release authority. This build predates
the latest journal retirement and guest execution changes. No files
were deployed.

## Recovery and cleanup build

Both Linux amd64 builds agreed at `6630b9f62c77ddabc776ea8004a7460a69964776`.
This revision includes [store confirmation](../plans/completion/execution.md#machine-results-and-consumer-evidence),
[restore eligibility](x11-snapshot-verification-2026-12-14.md)
and [server-side cleanup timeouts](s36-outbox-server-timeout-2026-12-14.md).
The checked build record matched byte for byte. Bootstrap v4 accepted
the intended version and rejected a different version. The v1 and v3
verifiers refused the build. All six local staging files passed verification.

| Item | SHA-256 |
| --- | --- |
| Archive | `3588211d164b43422539836abef4957dd5c424b941d96004573cbac5b413a680` |
| Companion | `8f6df63688fcfa28a2279b743402c942690a93fe84d7e06c66e284f15399d2d3` |
| Manifest | `e930c5b0c814bedd0a8f22fb540abefece47ed48a1c2dfc64d2106862942a5b3` |
| Signature | `287175c3e423aafa8fb927258e112934b9ab27353ae7bc68393827e679df1035` |
| Build Record | `37892689a78ada44cf40c7b89694d5c8fda4b20e6b1f020065036786f7765942` |

This disposable-key rehearsal predates the new snapshot replay checks.
No publication, installation or approval occurred.

## Stopped disk history and snapshot deletion

At `b65b3d56d7037a529d8970c00710def3bef60ef8`, two Linux amd64 builds agreed.
This includes the [snapshot source checks](s22-snapshot-source-review-2026-12-14.md)
and [restart history checks](s28-ancestry-review-2026-12-14.md).
The independently checked record matched the original bytes and SHA-256.
Bootstrap v4 passed its real build test. All six local staging files
verified. Signing used a disposable key. This rehearsal predates
`707ea4047` and grants no installation or publication approval.

| Item | SHA-256 |
| --- | --- |
| Archive | `fd0da4c6098abb0af0fa4311b8ef319e2a4b7afb0ab02a1d06f3ab2ec80fd6d2` |
| Companion | `c60e27a9e12c79a3831731417b14a3f3341fdb689b88608c69cbabfa1111cf1f` |
| Manifest | `6d9e6e2a58976a298be5d6234e35392ce87106ed8bce95ad049a38fc878ad991` |
| Signature | `b9306953332bcfd4e621d0482c1a8ba1c4125fc2fa7b3bb3636d0d7340b139fc` |
| Build record | `c2598eaa10d6e9d78c6e8e6426e37468fdf190376f8b3d6ff40ae843b7e4eced` |

## Retained manifest replay build

Both amd64 builds agreed at `df127ec991a6092aa9e81771286872eea2076e75` with
102 migrations. This includes [the retained manifest fix](s22-deletion-confirmation-2026-12-14.md).
The checked record matched the original bytes and independently
calculated digest. The real bootstrap test passed with v4 only. Six
public files passed local staging. The wrong archive digest was refused.
The signing key was disposable. No installation or publication occurred.

| Item | SHA-256 |
| --- | --- |
| Archive | `67e37b905b205ca1e776b9602d8e250f21002ad65f5e97041e5557b54f6fbf1d` |
| Companion | `c60e27a9e12c79a3831731417b14a3f3341fdb689b88608c69cbabfa1111cf1f` |
| Manifest | `787c2bedf1c141d2b9ad480c57f08a181ee0f71a26ba479b7c8c542a95dfb323` |
| Signature | `c5055eac503834dcfa375a865793d7ca4a2799a0fbc7b11c84ccb3e0f6e023f9` |
| Build record | `fc8c52d666189b44323d64e6e741ddf4155fc3af57da08d8f65d282c02917787` |

## Joint network rehearsal build

Two Linux amd64 builds agreed at `47b436e89deabb29a7b5ac0644dd54fe339e2035`.
The checked record matched the original bytes and independent digest.
The v4 bootstrap test and six public file transfers passed locally. The
wrong archive digest was refused. This disposable signature grants no
release authority. See the [launcher rehearsal](s29-joint-flow-2026-12-14.md#six-binary-rehearsal).

| Item | SHA-256 |
| --- | --- |
| Archive | `b6b980448255c658eb5ddb9929b0329484a99f5e1f3c69d0bfc4a7103ff7d5b3` |
| Companion | `c60e27a9e12c79a3831731417b14a3f3341fdb689b88608c69cbabfa1111cf1f` |
| Manifest | `a08d482b52ab872710fe0671ac0a397184e6a423e968d69f0bde147b2f5ae0c3` |
| Signature | `a941af321aaf755c115ac3356fffe682dfedf99e942a6fc1a082fdec842e1f8c` |
| Build record | `789b979a02cf3981781aaa11b6565a36e9dbe4a4f24aa62a95def8d6f14617ee` |

## Independent real build and bootstrap checks

At `47b436e89`, all 19 [release build tests](../../scripts/lab/test_release_n_build.py)
passed in 102.568 seconds with Python 3.12.13 and `RELEASE_N_REAL_REPRO=1`.
The opt-in test used a private clone and a fresh disposable key. Two
fresh Linux amd64 builds agreed on all four release files. The archive
also matched the [earlier rehearsal](#joint-network-rehearsal-build)
digest. The signature and signing identity belong to their own run.

The test changed both copies together to check verification independently
of build agreement. It rejected a changed product, Go version, format
and archive byte. Both the pinned record check and the bootstrap verifier
rejected a substituted public key. Restoring the originals reproduced
the checked record.

A local Docker wrapper disabled networking and image pulls for every
container, including module preparation. It seeded a temporary volume
with 24 cached modules. The first attempt lacked the transitive
`github.com/stretchr/testify` v1.3.0 module metadata and stopped before
signing. Adding the cached module metadata listed in `go.sum` allowed
the unchanged suite to run. Go verified the modules. The temporary
checkout, volume and containers were removed.

The separate [bootstrap RealBuild test](../../scripts/release/test_verify_bootstrap_v4.py)
passed in 0.215 seconds against private copies of the earlier rehearsal
outputs. Only the v4 verifier accepted the format 4 build. Neither
test grants release approval or publishes artifacts.

## Retirement refusal build

At `2eade2ab7943e4bdfd46b04c99a5596268eb16e9` both Linux amd64 builds agreed.
This version includes the provenance refusal and the four control-plane
packaging pins in the offline installation review. All 102 migrations
and five SBOMs were present. The independently hashed build record
matched both retained copies. The v4 bootstrap and local six-file staging
passed with a disposable signing key. An incorrect archive digest failed.
No installation, external publication or production signing occurred.

| Item | SHA-256 |
| --- | --- |
| Archive | `30b6b556ba448386aed7c8e612af83c3e406d4a752d29c9267d4216c215c7bc3` |
| Companion | `f5de2a324dd207a7d38f1045cdbdef9a3d08b6c62530425b2a3d21e8e6cb006e` |
| Manifest | `241a7764e86031c96705472962c9d78bb9c7010a8f714076fe788a0b515e88a0` |
| Signature | `84cb56532dd02a124d010e6cb1de453edeeaf49b34006b3b2c50bc533adabcd7` |
| Build record | `197e7e82ad332965de9cb44ccc34ef609bbe1044db982c3f699017bd426e1eb2` |

The [six-binary rehearsal](s29-joint-flow-2026-12-14.md#six-binary-rehearsal)
was repeated against these exact bytes. Independent checking matched all
8,091 files totaling 213,464,210 bytes. The inventory used 1,040,952 bytes
and left 7,624 bytes under the limit. Its SHA-256 was
`5df4cc81f018805e282b9e75a1478e3dbb4883669670bf7054b20ead4fe8532b`. The observer now has SHA-256
`8591347362e7201329e2c558a62cf41e8df95efcaccbfa1e45a92dd125b8024c`.
The writer and separate gate resolver matched the previous pins.
The native resolver and network-disabled Linux configuration checks
passed. Inventory and configuration checks both rejected a changed
observer. This evidence does not authorize an installed network run.

## Recovery view build

The [recovery changes](s22-snapshot-browser-2026-12-14.md#source-disk-size-and-retention)
at `5c2bfd537db82e5d2554375c400da01ce4756824` passed the format 4 double build.
Both Linux amd64 archives and the two macOS verifier builds agreed.
All 102 migration entries and five binary SBOMs were present. The
disposable key was used in the network-disabled build container.
Dependency preparation was separate. No production key, publication
or installation was involved.

| Item | SHA-256 |
| --- | --- |
| Archive | `3489696b20c852ad4b48f612ce4cd33c0c62b4db9359351f58a063c6f4810ed9` |
| Companion | `bda88420792b1b84be7cca67cfa95f0120f13be769bc70e48e6c386c5788d802` |
| Manifest | `6002dd552273c773fc32b44a049c5fd239e482358e8876789cebc38ae808922b` |
| Signature | `69ba6ed02ebb651da25f0fe1f5d207049d672e3c376fae7029a30bde66723766` |
| Build record | `51d5f457ff97d27c35cdf1d01cb488ab8e0a4eaf38911a2a9cac74168ba5735c` |

Bootstrap v4, local staging of all six files, verification of the
archive and companion, refusal of a wrong archive digest and refusal
to replace existing files passed. The rehearsal removed its temporary
transfer directory, detached checkout, dependency volume and containers.

The [network rehearsal](s29-joint-flow-2026-12-14.md#six-binary-rehearsal)
matched all 8,099 files totaling 213,544,427 bytes. The compact inventory
occupied 1,041,856 bytes, leaving 6,720 bytes below 1 MiB. Its SHA-256 was
`49f56a7dc57b4c21846ec766cd4f0fb6833a9bb3a559a3fad6803b9c8e3b8c8b`. The native resolver and
network-disabled Linux configuration checks passed. Both checks of a
changed observer refused it. The receiving tar ignored macOS provenance
attributes. All file contents matched their pins.

The guest agent SHA-256 was `7d3f8e199ec88a0e4747c773a1ff62269bfc0c35c0fd8ee10ecf21c3ed3580e2`.
This matches the preceding local build. The [14 December image builds](desktop-rebuild-2026-12-14.md)
replaced the earlier mismatch with two verified disk pairs for that agent.

## Inventory and preflight build

At `9d1808855263eced67b9fe3450de78bb44dccfd4`, the
[host inventory correction](m1-inventory-2026-12-14.md#dashboard-correction)
and [installer preflight changes](m1-recheck-2026-12-14.md#reboot-marker-and-plan-review)
passed the format 4 double build. Both Linux AMD64 archives agreed.
The build verified 17 manifest files, 102 migrations, five binary SPDX
documents, unit pins, both macOS verifiers and refusal of a wrong
release version. The signing key was disposable. The container prepared
dependencies before the isolated signing step.

| Item | SHA-256 |
| --- | --- |
| Archive | `37513e4fbe3a34ed2865485a60a57293faa04a9a3df6bdbb2c5622e459d10658` |
| Companion | `51f9a899b83ca354a904d940853f1a3eaf2f13b6f4d3913de4a2e7a4d7fa8d5a` |
| Manifest | `be9e8ec8402c7cf4dad3b5277c8de27db4b6d9ac7eb6e743bfddb7a08d6350cb` |
| Signature | `fc54a3a9c6360eb53a1d74b5f251983d95f71ddfcac950191fccfa450adb81ec` |
| Build record | `cb8e1d0be68f5bc16efb4403134cc09ad3803c50ca96603f60f574becb583a4c` |

The real-build bootstrap test and six-file local transfer passed.
The receiver rejected a wrong archive digest and replacement attempts.
The companion verified without execution. The detached checkout and
temporary transfer directory were removed.

The full [network rehearsal](s29-joint-flow-2026-12-14.md#six-binary-rehearsal)
verified 8,134 files totaling 213,950,793 bytes. The inventory SHA-256
was `91d6bd2bfdfe0c770e3458e27be793457c279650ab058b40428b1b456d1f97a0`.
It occupied 1,046,254 bytes with **2,322 bytes remaining** under 1 MiB.
The native resolver and network-disabled Linux configuration checks
passed. Inventory and configuration verification refused a changed
observer. Tar ignored macOS provenance attributes. All file bytes matched.

The guest agent still matched
`7d3f8e199ec88a0e4747c773a1ff62269bfc0c35c0fd8ee10ecf21c3ed3580e2`.
The [minimal inventory](rel12-minimal-2026-12-14.md#retained-package-records)
and [desktop inventory](rel12-desktop-2026-12-14.md#rebuild-at-5c2bfd537)
remain separate unsigned evidence. No installation, production signing
or release publication occurred.

## CLI precision build

The format 4 build at `38bc4f11faf3d505049a786b4e65d2d5b40be036`
includes the [CLI precision correction](s42-machine-replay-2026-12-14.md#local-control-plane-restart-and-cli-precision).
Both Linux AMD64 builds and both macOS verifiers matched. The builder
used 24 cached modules, disabled container networking and a disposable
signing key. The 102 migrations and guest agent digest matched the
preceding build. The three build record copies were byte identical.

| Item | SHA-256 |
| --- | --- |
| Archive | `697403b16987841972745ec29020de4549720d804322a51d72d608f3e377f043` |
| Companion | `0f79e63c2be63ccd8e517a1d84dc31359550ff38648eb151bca00152d7b3e50f` |
| Manifest | `a06989908675b79ffdd3d2c871f30bbdd5441568c304e5b168ce41eb0bf50712` |
| Signature | `503170a9d73b546b005e7f872e71e013163106b5b44f31fadc18f1f8f14f6ba6` |
| Build record | `523d9fb3a23447a27e9066d9ccc11720ef5419916646756f8c812d7768a80171` |

The real-build bootstrap test and six local transfers passed, including
refusal of a wrong digest and replacement attempts. The temporary
checkout, transfer directory, build caches, container and module volume
were removed. The [full network inventory](s29-joint-flow-2026-12-14.md#full-inventory-at-38bc4f11f)
also passed local verification. Build files and proofs share local custody
in `output/b4`. Independent off-host custody remains open. This build
remains unpublished and uninstalled.

## Absolute sysusers path build

The local release at `1072f7adf75ac980cd520bde93936a5533e9ee8e`
includes the [absolute sysusers path](../runbooks/release-n-format4.md)
and CLI operation validation. The former relative example failed the
new packaging regression. Both archives now carry the 813-byte example
with digest `ff03752b084d2429d50d6370b0df5f37000b6c2920e10a0e580f160a96d7d124`.
The user declaration and three systemd units are unchanged. The earlier
verifier and manifest stay paired with the earlier artifacts.

| Item | SHA-256 |
| --- | --- |
| Archive | `1eb07d9f90185a1d0ffbce1f17a2dfc1cb9417a64e2653e562404632d45fe7ff` |
| Companion | `f3c82b9e7480b724fe1619deee07e319c0c3702ced42d3a2fb15307a28582f27` |
| Manifest | `067bf6039e4796e1bf89600fb91ceb34282dbbd2b7b6b68d651af36d339c9a66` |
| Signature | `077a65dbdf85c808fdd2931cf3452fae3af3d82b0b8edffb945fba8547dab2df` |
| Build record | `7ac1f22d64850881a87fcd3911c35bba66b93ef41e5d6b84fe2af9f84380bd94` |

Both Linux AMD64 builds and both macOS verifiers matched offline.
All 17 manifest files, five binary SPDXs, 102 migrations, bootstrap
checks and six local transfers passed. The guest agent digest stayed
unchanged. Three build record copies matched under local custody.
Signing was disposable. No publication or installation occurred.

The full network rehearsal verified 8,137 files totaling 214,055,438
bytes. The inventory occupied 1,046,621 bytes with 1,955 bytes left.
Its SHA-256 was `07437784b83e7098494b49557a202b97e0c12dcfa31dfd204efeb19ff44707ca`.
The native resolver and isolated Linux checks passed and both checks
rejected a modified observer. Tar ignored macOS provenance attributes.

## Offline extraction rehearsal

On 14 December the [Mac rehearsal](../runbooks/release-n-format4.md#rehearse-extraction-on-the-mac)
rechecked the retained signed archive from `1072f7adf` against the build
record above. The [receipt](evidence/s09-extract-2026-12-14.json) covers
the Mac CLI. A wrong version left the scratch directory empty. All 17
file names, sizes, modes and hashes matched. The signed manifest and the
packaged service files, license and notice passed the legacy name checks.
The temporary extraction was removed.

A separate run used the pinned Linux AMD64 companion under emulation
in an isolated Linux ARM64 container with networking disabled and temporary
storage. The verification receipt SHA-256 was
`796b3706083d7822b91bd8eeea3bfa9ee4207e7a6da28ed19ad4571a35239bb0`.
The wrong version was refused without a destination. Both extractors
produced receipt SHA-256
`fc804122c080b2793f4f156addcaa5a189f630b6d5cd969627d5a23c504337d2`.
All 17 extracted files and their directories matched. Tar ignored macOS
provenance attributes during transfer. The container was removed on exit.
This checks the earlier disposable build only. Native installation,
qualification and production signing remain open.

## Received release copy

The [R8 transfer check](../runbooks/r8-fresh-install-drill.md#compare-the-transfer-before-installation)
ran on a separate copy of the extraction from public PR #1080 at
`6b365654c683db8bfaf646ee1d9b37fcc8930f54`. The disposable signing
key's build record had SHA-256
`c0730634fa23be2cacb7e738d4347a53b11b63e564f06ff2704453cef2eb2c20`.
The Linux AMD64 companion ran under emulation in a network-disabled Linux
ARM64 container. It verified the archive, refused extraction for the
wrong version without leaving a destination, then extracted the requested
version. Its extraction receipt matched the Mac result. All 17 files and
their directories matched the expected inventory.

The [offline checker](../../scripts/lab/release_n_received.py) accepted
the separate copy. It refused a one-byte change in the sysusers file,
a mode change on the guest agent, an external hard link and an extra file.
Restoring the copy reproduced the original receipt. The GNU tar comparison
also detected the changed bytes and mode, and its metadata check refused
the extra link. The reference and restored copies had equal digests.

| Evidence | SHA-256 |
| --- | --- |
| Authenticated manifest | `3aae9939a41b31108ec4089a3837317fa52cee35612b0e568e2c718f128c3fb7` |
| Extraction receipt | `30d5ecfe7f1b883d1934d80e34e68bd005a095589e80aec868ca96800ff73cef` |
| Received copy receipt | `0d946c91759d88335fdf9384777ce0c0454f3da1284b54eee0be89739fbfea64` |
| Normalized transfer | `8991c34a71cec44d60f6405a5acafbc5265b9e9064ad09a288bff41657f7a3a6` |

Both directories were on disposable temporary storage in one container.
No transfer to a separate host, native AMD64 installation or qualification
was attempted. The copy checker itself ran no release binaries.
