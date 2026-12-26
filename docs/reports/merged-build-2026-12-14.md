# M7-05 merged build and extraction, 14 December 2026

**Offline rehearsal passed. Distribution remains on hold.** The
[PR #1080](https://github.com/Shapehost/shapebox/pull/1080) merge at
[5319f8aec2103fbec79c2f614210c37f472aebf6](https://github.com/Shapehost/shapebox/commit/5319f8aec2103fbec79c2f614210c37f472aebf6)
produced two identical format-4 builds of `v0.0.0-lab+m5.5319f8ae`.
This result applies to that commit, toolchain and disposable key.

## Method and results

The [build procedure](../../scripts/lab/release_n_build.py) ran from a
clean detached checkout with Go 1.27.3. Both container stages used the
cached Go image with networking disabled. The first populated the module
volume from a local cache. The signing stage mounted it read-only and
built twice from separate clean checkouts with fresh build caches. The
Linux AMD64 archives, manifests, signatures and companions matched byte
for byte. The two macOS ARM64 verifier builds also matched. The migration
inventory contained 102 entries.

The bootstrap check authenticated the companion without executing it.
OpenSSL verified the signed manifest with the new disposable public key
and rejected the key from the earlier PR rehearsal. The native verifier
accepted the archive. Direct extraction and the [extraction rehearsal](../../scripts/lab/release_n_extract.py)
produced the same receipt. All 17 files matched the manifest by path,
mode, size and digest. Verification and extraction both refused the wrong
version, leaving no extracted tree for that attempt.

The archive's `LICENSE` and `NOTICE` matched the source. All 63 vendor
file hashes in the control-plane SPDX document matched Git. The notices
contained the xterm.js, addon-fit, noVNC and pako licence texts verbatim
and linked once to the [patched noVNC file](https://github.com/Shapehost/shapebox/blob/5319f8aec2103fbec79c2f614210c37f472aebf6/internal/httpapi/vendor/novnc/core/rfb.js).
Its hash matched the sole local patch in provenance and the SPDX entry.
Compared with the PR build at `6b365654c`, only the five SPDX documents
and `THIRD_PARTY_NOTICES` changed among the 17 archive entries.

## Rehearsal digests

| Artifact | SHA-256 |
| --- | --- |
| Linux AMD64 archive | `6a1bf907dabfb0f1eec9e5660194f840f7bc2373698e4efc398ac7d66231f686` |
| Manifest | `4cbee524883e0f858c131fc4edaecefdf997f0be7b18fc2535fffa04a52aad65` |
| Detached signature | `ed2296544341d24be0b041004303603db476819538107db89f4a1f521462e84c` |
| Companion and bin/shapebox | `a095b2197910c8065eae23a68bfd7a44f24a18619ad210d1682cee332e887119` |
| Build record | `841823d19506f55ad69a3123e311b40d47bf8b22da9d5b7a0cc3d0d065df4a04` |
| Verification receipt | `0091127068ffe0cb331e7ff74e38ca9abf212e7418933293d1d1190322b05f56` |
| Extraction receipt | `9f160ea6c30631dc867ec53e319b7abf4e5c2214d4a5fbafe1bc3143a80ada37` |
| Bootstrap verifier | `5244d91cc4ec9e217e85646d88bb3c8ac92c6a14b63507225e68b6e7febd2534` |
| macOS ARM64 verifier | `5379dfcc7367d8a254e4e1f2b72637c9db05b473bd3920d3fec1ce47f3e64474` |
| Cached golang:1.27.3 image ID | `e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e` |
| Migration list | `d6dc45aed93ed87848e6796faa408b464c6e2e1b7f6899d2c81a84087469f5d2` |
| Guest bootstrap | `5dd6742e98510cb304ec8f2102f50d39a079d50074bf6360459ea7745278f615` |
| Reboot inventory inspector | `6d70f02f9179bd48bc4637213e223c3876a169ea87dc3cf9fe31a6c047f9f69e` |
| `LICENSE` | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |
| `NOTICE` | `bdc30fadc1e3648ef428339ce4d723196d34ef0ff1beea8daad29e069e6e033f` |
| `THIRD_PARTY_NOTICES` | `c09082308c1d7b63e0e3d45dfe45cc968d0ed226cb7573aa7c620419b1b879bb` |
| `bin/control-plane` | `d198830c103bd6fe8b1f88b35daec157e7db1311268eba7e0e03735e8cce5e48` |
| `bin/control-plane-recovery` | `4da8cafa2ea08c4f2bd2bb8b45618e15c752af919bab4d3f9a829c46dc666bef` |
| `bin/guest-agent` | `7d3f8e199ec88a0e4747c773a1ff62269bfc0c35c0fd8ee10ecf21c3ed3580e2` |
| `bin/node-agent` | `41dd4e354087fcab605678f918c153ad005a0a18ab6e3d19e40d4cb4b6772250` |
| Patched noVNC `core/rfb.js` | `350b0ab402e1158bd8204b20335be13cc617b0aaf3f87c154adb15bc86ba1d0e` |

## Follow-up checks

Anonymous requests to the commit-specific raw URLs returned HTTP 200
and byte-identical copies of LICENSE, NOTICE and the vendored noVNC
LICENSE.txt, provenance.json and core/rfb.js. This checks availability
at the time of the rehearsal only.

In an isolated Linux ARM64 container with networking disabled, the
emulated AMD64 companion verified the archive and refused a wrong
version. The first extraction aborted with a Go runtime allocator error
(`s.allocCount`). The cause remains unknown. With `GOMAXPROCS=1` and
`GODEBUG=asyncpreemptoff=1`, the retry matched both native receipts.
All 17 files passed. A separate copy check using the proposed tool
from PR #1088 rejected modified sysusers content, a wrong guest-agent
mode, an extra hard link and an unexpected file. The repaired copy
passed with the same normalized tree SHA-256 as the extraction
(`95f2bb9124a6ea2a3bc6fada9cb4b9db1ebc20e8e927e39620c722414135353f`).

## Native Linux AMD64 validation

On 14 December the retained archive passed without emulation in a
network-disabled Linux x86_64 container on the lab parent. The cached
Python 3.11.13 image had ID
`86adf8dbadc3d6e82ee5dd2c74bec2e1c2467cdad47886280501df722372d2e1`.
The root filesystem was read-only with a private executable tmpfs for
the test. No build or signing step ran.

The independently recorded build record digest matched. Its public key
and all four artifact digests matched before bootstrap verification with
OpenSSL. The original AMD64 companion rejected the wrong version for both
operations without a success receipt or extraction. Both successful
receipt hashes matched the table above. The
[tree and receipt checker](../../scripts/ci/check_release_extract.py)
at `3bda96d8e` verified the exact manifest bytes in both receipts and
all 17 files, including ownership, modes, sizes and digests.
The independent copy matched the normalized tree digest above.
Modified sysusers content, a changed guest-agent mode, an extra hard
link and an unexpected file each failed comparison. The repaired copy
passed again.

The container was removed. Both lab nodes stayed off and the CI guest
retained its running identity. Parent free space after cleanup was
124,473,798,656 bytes with 70,468,694,016 bytes projected after reserving
lab02 growth. This closes native archive verification for this build.
The earlier emulation fault remains unexplained.

## Cleanup and limits

The disposable Ed25519 private key stayed in container tmpfs and was
discarded. The build containers, module volume, temporary worktrees,
scratch caches and extraction copies were removed. The unsigned source
inputs, signed test artifacts and nonsecret verification records remain
in restricted storage for comparison.

No release was published or installed. Repeat the
[source publication checklist](../signed-release-archives.md#source-publication-checklist)
for the exact distribution candidate. Production signing and installed
qualification remain separate release requirements.

## Anonymous source replay

At 17:29 UTC on 14 December the [automated comparison](../signed-release-archives.md#automated-comparison-for-a-release-on-main)
at `a6fafc330` reproduced the [eight public file digests](evidence/public-source-5319f8aec-2026-12-14.json).
The retained test archive was verified and extracted again. Both receipts
matched the SHA-256 values above. Public main at `0df30501e` contained
the signed source commit `5319f8aec`. All eight anonymous downloads matched
that commit. The patched file matched the single reviewed noVNC patch and
the control-plane SPDX entry. The four browser licence texts matched their
attributions. The two comparisons at 17:28 and 17:29 agreed apart from time.

The first Python 3.9 run found that three existing extraction tests used
a Python 3.11 test helper. Using an exit stack kept fixture cleanup on both
versions. Python 3.9 and 3.12 each passed 44 checks across the source,
build and extraction suites. The opt-in rebuild was skipped on each.
This replay used existing disposable-key artifacts. Release review and
production signing remain open.

## Offline comparison of browser versions

At `b515e35f0`, changing a component version to `99.99.99` in both the
SPDX package and the corresponding licence heading passed the offline
check for pako, xterm.js and addon-fit. The
[updated checker](../signed-release-archives.md#automated-comparison-for-a-release-on-main)
refused all three substitutions. It also rejected inconsistent xterm
manifest rows and an ambiguous pako README even when the test recomputed
the README digests in provenance and SPDX.

From a clean export on macOS ARM64, Python 3.9.6, 3.11.15, 3.12.13 and
3.13.13 each passed all 26 offline checks.

```sh
python3 -IB -W error -m unittest discover -s scripts/lab -p 'test_release_source*.py'
```

A separate disposable test called the Go 1.27.3 builder's
`vendoredComponents`, `buildSBOM` and `buildNotices` with the repository's
browser files and synthetic binary metadata. All 63 SPDX vendor digests
matched the exported files. The Python check accepted the four licence
blocks and versions using ten local files. No binary, key or public
download was involved. The ten-file public check still needs to run
against the authenticated distribution candidate.

## Public browser version comparison

On 14 December at 19:24 UTC the CLI built from `4fc0e2b0d` verified
and extracted the retained lab archive from `5319f8aec` with its
disposable public key and the manifest digest above. All 17 extracted
files matched their signed lengths and SHA-256 values on readback.

The [ten anonymous downloads](evidence/browser-versions-5319f8aec-2026-12-14.json)
matched the source commit, an ancestor of public main at `2bc99aaba`.
All eight earlier file digests matched. The additional xterm manifest
and pako README let the checker compare the four browser versions with
source records independently of the notice headings and SPDX versions.
This covers the earlier lab archive only. Repeat for the distribution
candidate with independently authenticated signing material.

## Offline follow-up on duplicate browser attributions

At `8191f63f8` the checker accepted a conflicting licence heading before
or after the correct block for each of the four browser components.
It also accepted a second pako heading in a group shared with another
package. The checker now rejects all nine cases. A different package
named `pako-helper` remains distinct.

The source test command above passed all 28 checks on macOS ARM64 with
Python 3.9.6, 3.11.15, 3.12.13 and 3.13.13. A separate offline replay
matched the retained archive and manifest digests, checked the notices
and control-plane SPDX file against the manifest, and compared the ten
local Git blobs with the earlier public digests. The notice result
matched the earlier comparison. This replay made no public requests
and did not repeat signature verification.

## Paired observation candidate on 15 December

The public [#1145 merge](https://github.com/Shapehost/shapebox/pull/1145)
`4b4fd2469c6d896c8b33319b070bdc7647214b33` passed the source checks
and two offline Linux AMD64 builds of `v0.0.0-drill.1` with Go 1.27.3.
The format-4 outputs matched. The disposable public key, wrong-version
refusal, 102 migrations and all 17 extracted files were checked. The Mac
verifier and emulated Linux AMD64 companion agreed on the signed release.
The scan of installed names and text under share and the licence files
found no legacy naming.

| Item | SHA-256 |
| --- | --- |
| Archive | `d48294c1db98447b25729aefb9d5b08e966a4238e1b534fdc2cbd59d1e0132a2` |
| Manifest | `d25b0a2dc310a7d209d82370dac028d3c3c11eb6314bf99cce75e796e7614578` |
| Build record | `66fa78543d384ff982ef3883665b4ab6f9458485e60cc28a5c8b23b34d128fd2` |
| Disposable public key file | `96b1c746a17d0b3b2d2759ba88151bbd0950109466ec6f83eca69b33cc6b31e5` |

At 04:08 UTC, [ten anonymous downloads](evidence/public-source-4b4fd2469-2026-12-15.json)
matched the source commit while it was the tip of public main. The
comparison checked four browser licences and the reviewed RFB patch.
The [offline checker](../../scripts/lab/release_n_build.py) at
`c9719fcdf` reproduced the pinned build stdout byte for byte for this
candidate and the earlier `d80d31278` rehearsal. The new tests refuse
ambiguous records even when their supplied digest matches.

This build used disposable credentials. No distribution or production
signing was authorized. The result does not establish bare-metal
performance or heartbeat freshness through an installed renewal.

## Candidate review on 25 December

The [first build](https://github.com/Shapehost/shapebox/actions/runs/51770136995/job/160045267585)
and [second build](https://github.com/Shapehost/shapebox/actions/runs/51770136995/job/160045267045)
checked out the same test merge
`b7135ae9d79e343191b6d2fda1a9174911063abc` for `27be35ae1`.
Both verified and extracted the Linux AMD64 test release.
The [comparison](https://github.com/Shapehost/shapebox/actions/runs/51770136995/job/160046478981)
required distinct disposable publisher IDs and matching payloads.
Both build logs also recorded these digests.

| Payload | SHA-256 |
| --- | --- |
| Archive | `bdf40db27892f8b18e5f8f44a30119bc62f04f4a00bdbc80e1cf872d08200fea` |
| Companion | `1377431ecd0ce0bac8a236240d0d9c64cb09123c0a7f0d87ba0238aa2f8c9c38` |

Separately, at `867406891` the local release producer and CLI race
tests passed. The [producer fixture](../../internal/releasebuild/build_test.go)
used simulated binaries and verified a signature with all three reviewed
inputs. It rejected a different commit, an archive mismatch before opening
the key and a different valid publisher. No rejected output directory
remained. The opt-in offline binary build test skipped locally.

Use [reviewed candidate signing](../signed-release-archives.md#signing-a-reviewed-candidate)
with the actual candidate and an independently authenticated publisher ID.
The CI digests above apply only to the test merge. Production signing,
sealed backup custody and independent key distribution remain open.

### Reviewed signing rehearsal

The [hosted Linux AMD64 job](https://github.com/Shapehost/shapebox/actions/runs/51771028895/job/160048183899)
checked out `86740689147835cc65bd18a2dae8789ee53ba691` on 25 December.
With `SHAPEBOX_REPEAT_RELEASE=true`, the [round trip](../../scripts/ci/release-roundtrip.sh)
built format 4 version `v0.0.0-ci` twice with fresh Go caches. The second
build required the checked-out commit, the first archive's digest and the
public key ID of the disposable publisher. The companion, archive, manifest
and signature matched byte for byte. The job supplied its own review inputs,
so independent publisher approval remains untested.

| Output | SHA-256 |
| --- | --- |
| Companion | `1377431ecd0ce0bac8a236240d0d9c64cb09123c0a7f0d87ba0238aa2f8c9c38` |
| Archive | `53ab813bf5327262d6f906f826f6c5b53af66ca39406e142b8a6d1f92de6672a` |
| Manifest | `574dc9e2e14941a842f74a5d54c1d7c52872326a51462ce18fcfcd5a5cb7139b` |
| Signature | `3a3d3465c7fa68ed141e2b2cb206afc87fc4d629a6ba4812125caef8ccfd2ad5` |
| Verify receipt | `66dc647dbb325b0d96ab7c406b7f2f4fb1c4132b7bb11cabe2af2f1a9c2d630d` |
| Extract receipt | `b1d37f711d74781f43a77c320633ab46b3265ad44ff6a07c399869829b577c20` |
| Verify-metadata receipt | `523ec44530b097a6bedf698f2f1bf5b5a20cffcc261153ce53e4baf37014b78c` |

Both bootstrap tests passed. The job rejected the wrong version, an
unmet security floor and a same-size NOTICE substitution. The
[extraction check](../../scripts/ci/check_release_extract.py) verified
all 18 files in the 58,651,648-byte archive and all three receipts.
The source comparison checked five binaries and 24 Go modules. It
matched 28 attributions and 12 distinct notice texts against 24 module
archives. These digests belong to this rehearsal only.

### Integrated candidate on 25 December

The [first runner](https://github.com/Shapehost/shapebox/actions/runs/51775667170/job/160063096832)
and [second runner](https://github.com/Shapehost/shapebox/actions/runs/51775667170/job/160063097203)
both checked out the test merge `71da1f7cd31b114c9d3d2a0b240a188565b6e92a`
of `0292c7c3f` into `ae09040eb`. The two Linux AMD64 build logs agree on
the following SHA-256 digests for `v0.0.0-ci`.

| Payload | SHA-256 |
| --- | --- |
| Archive | `5708bfa5bef89438177b1b17811e1a645ca0811af5f94a739494fc19e9c072e1` |
| Companion | `f9a7e8b951e3f29acebb87fbf402a0c4b5bbcc2daf1dc359ad9bd84f9f191a4a` |

The [comparison job](https://github.com/Shapehost/shapebox/actions/runs/51775667170/job/160067429237)
confirmed matching payloads with distinct disposable publisher IDs.
These values identify the test merge only. A release from a different
commit requires its own build and review.

### Reviewed verifier inputs on 25 December

The [first build](https://github.com/Shapehost/shapebox/actions/runs/51783765515/job/160089025757)
and [second build](https://github.com/Shapehost/shapebox/actions/runs/51783765515/job/160089025521)
used the Linux AMD64 test merge `7ef2d3710661b7ee012fa368bf3a4fef669d33b9`
for #1284. Both exercised the reviewed commit and archive arguments
during verification, metadata review and extraction. The
[comparison](https://github.com/Shapehost/shapebox/actions/runs/51783765515/job/160089940641)
confirmed these SHA-256 values for `v0.0.0-ci`.

| Payload | SHA-256 |
| --- | --- |
| Archive | `857444fbe2b4d66b3d10feea45cbf5411e5a6780c6ab95e7dfa87245d644d696` |
| Companion | `c613e68705afe47924ed7877a3745f8632fe39758a7f99414ef715c9e70c5fc4` |

Each build used its own test inputs and disposable publisher. Independent
approval and production signing custody remain open.

### Linux test merge on 26 December

The [first build](https://github.com/Shapehost/shapebox/actions/runs/51905752213/job/160479339409)
and [second build](https://github.com/Shapehost/shapebox/actions/runs/51905752213/job/160479339067)
checked out `7118757a49f3c1981d05eeb519629b1f0652fe3a`, the CI merge of
#1434 at `0e3667a7877528384d0c61e907c35750d126ee06` into
`5840dc0618a33cb554c3b9dcf515222c0e845f3e`. The
[comparison](https://github.com/Shapehost/shapebox/actions/runs/51905752213/job/160481523931)
verified distinct disposable publishers and matching SHA-256 values.

| Payload | SHA-256 |
| --- | --- |
| Archive | `1d6d4b9b97bc51e6fc64731297de3ce423b3a9b02530057c15c76c47340e5fb1` |
| Companion | `78436cbd2b8c4ed232f1897bab2b2f863546ba16e80627260a492a16314c09a2` |

This comparison applies only to the test merge. Production custody,
independent approval and distribution remain open.

### Cleanup and teardown test merge on 26 December

The [first build](https://github.com/Shapehost/shapebox/actions/runs/51908175220/job/160487051342)
and [second build](https://github.com/Shapehost/shapebox/actions/runs/51908175220/job/160487051623)
checked out `7ab19e53490089b17fd35495b985a74f7351d812`, the test merge of
#1437 at `a88c422d10a792ba75eff63a9571d5e88debcbfb` into
`5840dc0618a33cb554c3b9dcf515222c0e845f3e`. The
[comparison job](https://github.com/Shapehost/shapebox/actions/runs/51908175220/job/160488228395)
verified distinct disposable publisher IDs and these matching SHA-256 values.

| Payload | SHA-256 |
| --- | --- |
| Archive | `b4cd189881d80576840852c5329fb36fb2ebcba50d1d41bdd4fd6034b5326d04` |
| Companion | `9a96c51dcfa79d5b388db0be5815a495acb3c91bca63c2d7d2f9a3787053d80e` |

This result covers that CI merge only. A changed candidate needs its
own verification and production release approval.
