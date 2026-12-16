# M7-05 offline metadata replay, 16 December 2026

At `371ffe96af4cf60a6619a23d6d2ed36ee02492ca` the
[unsigned rehearsal](../signed-release-archives.md#rehearse-source-and-notices-offline)
built five Linux AMD64 programs twice on macOS ARM64 with Go 1.27.3.
All 13 SHA-256 values matched by filename. The two builds shared local
Go caches and used version `v0.0.0-offline`. No release program ran.

| Temporary output | SHA-256 |
| --- | --- |
| `LICENSE` | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |
| `NOTICE` | `bdc30fadc1e3648ef428339ce4d723196d34ef0ff1beea8daad29e069e6e033f` |
| `THIRD_PARTY_NOTICES` | `4108aefbb469251bbde16a043d88ae946c18ab3941e7b560e2ef0c08ff9bb971` |
| `bin/control-plane` | `a09434b8e53637e98106b10be72f1f4e05ff348f4fada229bd75321c724725f8` |
| `bin/control-plane-recovery` | `2c80fa23ec286479fda6cffcff3786aa3af8a4e3b0a656f6f7616c1d136c02f1` |
| `bin/guest-agent` | `5214cae0ba696b202422da2e9e34975384a8b8d9f57d165defe4036bf96beb7c` |
| `bin/node-agent` | `acd6173f9403999392ee0e0c6f6062b9fcef80976ae15921b369871b06d94c9b` |
| `bin/shapebox` | `03a9c1487c2eda6aaffc76833fa4a7195679845ae49edca467ad7d7e51b38205` |
| `sbom/control-plane-recovery.spdx.json` | `da09637452ba664830e91e1b8e38e0a067f0fa6dd970af1e4e97b47a4783154e` |
| `sbom/control-plane.spdx.json` | `bffda9b77984a1d8aaba2dd73f50e2efccb86b14ee394c1a0d71446ef185215d` |
| `sbom/guest-agent.spdx.json` | `7c65abb743311bdde11cda001aea7e8f7345f4119840b5c03363fb49b2fe734b` |
| `sbom/node-agent.spdx.json` | `d3b1da9027923fad9449ee05c6fe3fca754d8c329117c3af0069502e0c74d2c1` |
| `sbom/shapebox.spdx.json` | `07c54fa7df18447e84b54edc2fb5efbbfddfb4140c0cc4e8a2ed676c16816a30` |

The [reader](../../scripts/lab/release_source_smoke.py) checked 24 Go
modules and their local ZIPs, 28 Go attributions across 12 distinct texts
and four browser licences. A separate local comparison matched all 63
control-plane SPDX file digests to individual Git blobs. Those paths
covered the vendored tree apart from the two provenance records.

## Altered copies

At `a28edc803` a control-plane document with a changed digest in
`documentNamespace` still passed when its package checksum was intact.
The updated [comparison](../../scripts/lab/release_source_go.py)
checks the namespace and document name against the program identity.

A temporary Go test overlay changed only the test's Python invocation
to run a local driver around the same reader. This third run produced
the same 13 hashes. The driver verified the original documents, tested
each change separately using private copies and verified the originals
again. All 40 negative cases failed for the expected reason.

| Change | Refusals |
| --- | ---: |
| Request the parent commit while the current checkout stays selected | 1 |
| Replace the revision in either the creation comment or program source statement for each binary | 10 |
| Append a conflicting statement to either field for each binary | 10 |
| Change each program checksum, namespace digest or document target separately | 15 |
| Append a byte to the project licence or notice | 2 |
| Substitute the parent commit in the combined notice heading or patched source link | 2 |

The [source comparison tests](../../scripts/lab/test_release_source_go.py)
include the document identity regression. All 51 source tests passed on
Python 3.9 and 3.12. The temporary overlay was used only for this replay.

These results apply to the stated checkout and toolchain. Archive and
manifest reproducibility, signing, public availability and installed
qualification require separate evidence.

## Identifying the rehearsal sources

The two unsigned rehearsal revisions predate integration. The release
build package and the Go metadata reader at `371ffe96a` match those at
`a6b64b505`. The same paths at `a28edc803` match `b66c51ccf`. The
notices and SPDX statements include the source revision. Keep the 13
hashes above tied to the original build. Matching tooling alone cannot
reproduce those hashes at a different commit.

## Signed lab release and public sources

A separate replay on 16 December covered the
[16 December image input](desktop-rebuild-2026-12-16.md) at
[099cfea86](https://github.com/Shapehost/shapebox/commit/099cfea86a52a515d07a9c2e60eaacddbbc9894c).
The operator rechecked the retained B.1 record, native verifier, disposable
public key and manifest against the original digests. The native CLI
verified and extracted the Linux AMD64 format 4 archive. Its manifest
SHA-256 was `bb0a1c6c333330c2bc6ed46d14f9d3a3f2905749995a438f4701a198f3aac3cb`.

At 12:04:56 UTC the [public checker](../../scripts/lab/release_source_check.py)
at `f3691d510` confirmed main ancestry at `63835c163`. Ten anonymous
downloads matched Git. The checker matched the patched noVNC source
link, four browser licence texts and the source statements for all five
programs. A separate download from GitHub codeload for the release commit
had SHA-256 `b0f41d4bbed1070d63dd63c6816ebd15666d2d5962e0c479906a7a7108f3d098`.
At 12:05:21 UTC all 65 vendor files plus LICENSE and NOTICE matched Git.
Each of the 63 control-plane SPDX file checksums matched the downloaded
bytes. The two provenance records are outside that SPDX file list.

The [build information check](../../scripts/lab/release_source_buildinfo.py)
used Go 1.27.3 to read the extracted programs without executing them.
The control plane, recovery tool, guest agent, node agent and CLI had
13, 20, 1, 21 and 21 embedded dependencies respectively. All 24 distinct
module ZIPs matched their sums. The notices matched 28 attributions
across 12 texts. This establishes source availability at the stated time
for the lab build. Repeat the checks for the production candidate.
Production signing, human approval and distribution remain on hold.
