# M7-05 public source and signed build rehearsal, 14 December 2026

**Distribution remains on hold.** The checks passed for the premerge
`codex/source-notice-1214` PR at
[6b365654c683db8bfaf646ee1d9b37fcc8930f54](https://github.com/Shapehost/shapebox/commit/6b365654c683db8bfaf646ee1d9b37fcc8930f54).
They cover only this revision and a disposable signing key. No binary
release was published or installed. Build the actual candidate from its
public revision, repeat the [source publication checklist](../signed-release-archives.md#source-publication-checklist)
and complete production signing and installed qualification before distribution.

## Anonymous source checks

At 12:37:42 UTC all five downloads at the manifest commit matched Git.
The signed `LICENSE` and `NOTICE` entries matched their public copies.
The generated `THIRD_PARTY_NOTICES` linked once to the
[patched noVNC source](https://github.com/Shapehost/shapebox/blob/6b365654c683db8bfaf646ee1d9b37fcc8930f54/internal/httpapi/vendor/novnc/core/rfb.js).
Its digest matched the sole local patch in provenance and the control-plane
SPDX entry. All four browser licence texts appeared verbatim in the notices.

| Public file | SHA-256 |
| --- | --- |
| `LICENSE` | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |
| `NOTICE` | `bdc30fadc1e3648ef428339ce4d723196d34ef0ff1beea8daad29e069e6e033f` |
| `internal/httpapi/vendor/novnc/LICENSE.txt` | `3ccd2242d7f5b6c5ae831a486f63cce1f18d8cd11c511f6a7a7251673763b2d1` |
| `internal/httpapi/vendor/novnc/provenance.json` | `7bfc1f3e4c977f4b1cdfb37095d0f2d6e2f5261d2b13d8014d5c74d3c44580e3` |
| `internal/httpapi/vendor/novnc/core/rfb.js` | `350b0ab402e1158bd8204b20335be13cc617b0aaf3f87c154adb15bc86ba1d0e` |

At 12:38:10 UTC the public GitHub codeload archive for the PR branch
had SHA-256 `9ae719c4541618571d9272aa1b564856d3ab59a13cfe0987dcb89ea9350d75ee`.
All 65 files under `internal/httpapi/vendor/` plus `LICENSE` and `NOTICE`
matched the commit. An independent comparison confirmed all 63 vendor
file hashes in the control-plane SPDX document against the public content.

## Offline build and verification

The [release builder](../../scripts/lab/release_n_build.py) used Go 1.27.3,
offline module caches and a network-disabled container for the two Linux
AMD64 builds of `v0.0.0-lab+m5.6b365654`. Both format-4 builds matched
byte for byte. The two macOS ARM64 verifiers also matched. The disposable
Ed25519 private key stayed in container tmpfs and was discarded.

| Rehearsal artifact | SHA-256 |
| --- | --- |
| Linux archive | `cf28de03509266c3ef7dffab9bc89547a1d895dddee3983b1931719ec425e76c` |
| Companion | `a095b2197910c8065eae23a68bfd7a44f24a18619ad210d1682cee332e887119` |
| Manifest | `3aae9939a41b31108ec4089a3837317fa52cee35612b0e568e2c718f128c3fb7` |
| Signature | `d085c4c07df792871d550e76fa6fc8c48dab4703dcf85085e712583df06c0fae` |
| Build record | `c0730634fa23be2cacb7e738d4347a53b11b63e564f06ff2704453cef2eb2c20` |
| `THIRD_PARTY_NOTICES` | `b6bffa03d9685886d9e047e0aa4dcf05b9ce7684e80634b55ad1ac8b7851096c` |

Bootstrap verification and an independent OpenSSL signature check passed.
All 17 archive entries matched the manifest by path, size, mode and digest.
Extraction reproduced all 17 hashes. Both verification and extraction
refused a wrong version. The build record listed 102 migrations.

## Network bundle at the same revision

The [network rehearsal](s29-joint-flow-2026-12-14.md#six-binary-rehearsal)
used four programs from this verified archive. The remaining tools built
twice with identical hashes from the same commit using Go 1.27.3 for
Linux AMD64 v1, CGO disabled, trimpath, no VCS stamping and an empty build ID.
The native resolver accepted the extracted node agent.

| Tool | SHA-256 |
| --- | --- |
| lab-network-io | `b469a36b7c1d14565735e118b1312289f56234ce7064f7a5cf038f766b1ab952` |
| qualification-provenance-observer | `8591347362e7201329e2c558a62cf41e8df95efcaccbfa1e45a92dd125b8024c` |
| lab-network-gate-symbol (separate) | `53abfdec8ed2ec3e36ac6efe4b5dc6d020fc0655699e9ddadeb4aa3fa8d97b35` |

Both Git exports were checked independently against the compact inventories.
Only the 2,513 files under `docs/reports/evidence/` were omitted from the
network export. Every retained file matched. Counts include six binaries.

| Export | Files | Payload bytes | Inventory bytes | Bytes left under 1 MiB |
| --- | ---: | ---: | ---: | ---: |
| Full | 8,149 | 214,178,448 | 1,048,018 | 558 |
| Network | 5,636 | 178,416,330 | 654,599 | 393,977 |

| Input | SHA-256 |
| --- | --- |
| Full Git tar | `2e0b93c379a84950212d2cdfe0410045d856d3b9373d3bb7499b101a305fdc43` |
| Full inventory | `cfe219b33130aface539f44619cd92ab415f45e8250405207c67fdf2f3ccd2b8` |
| Network Git tar | `835fa6502ab83d02d1f075957a0e44198ca544fc4c5dc0a5774d1e5997c2e973` |
| Network inventory | `01a2e64d42494b1f0bf080cc11f67de4a0903b312d6aa40a8fe249a880e140cb` |

In a network-disabled Linux ARM64 container, both bundles passed inventory
and configuration checks with a synthetic endpoint. Each check rejected
an altered observer on temporary storage. A separate macOS repack with
`--no-xattrs` alone introduced 5,968 AppleDouble entries and failed the
inventory check. Repacking the clean input with `COPYFILE_DISABLE=1`,
`--no-mac-metadata` and `--no-xattrs` passed. Keep the original Git tar
for delivery. Recompute sizes and digests at each revision. The check
did not launch an installed workload or contact a witness.
