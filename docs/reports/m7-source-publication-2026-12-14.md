# M7-05 source publication check, 14 December 2026

**Hold binary distribution.** The [second Paris drill](#second-paris-drill-source)
used a publicly reachable commit containing the updated notices and a
disposable key. Verify the production archive and repeat
the [source publication checklist](../signed-release-archives.md#source-publication-checklist)
at its exact `source_commit`.

At 2026-12-14 12:31:28 UTC, anonymous requests for
`internal/httpapi/vendor/novnc/core/rfb.js` on
`raw.githubusercontent.com/Shapehost/shapebox` gave these results.

| Revision | HTTP result |
| --- | --- |
| [Lab build](format4-rebuild-2026-12-14.md#absolute-sysusers-path-build) `1072f7adf75ac980cd520bde93936a5533e9ee8e` | 404 |
| [Public main](https://github.com/Shapehost/shapebox/commit/505382c842d1145806ae4014d957c1502d368ff2) `505382c842d1145806ae4014d957c1502d368ff2` | 200, bytes matched Git |

The public file's SHA-256 was
`350b0ab402e1158bd8204b20335be13cc617b0aaf3f87c154adb15bc86ba1d0e`.
It matches the sole local patch in the lab build's noVNC provenance
and control-plane SPDX record. These requests covered only that file.

## Local comparison

The retained lab manifest matched the earlier extraction receipt at SHA-256
`067bf6039e4796e1bf89600fb91ceb34282dbbd2b7b6b68d651af36d339c9a66`.
The archive and all 17 entries matched its hashes. The shipped `LICENSE`
and `NOTICE` matched Git at the lab commit, as did all 63 vendor file
hashes in the control-plane SPDX document. The xterm.js, addon-fit,
noVNC and pako licence texts appeared verbatim in `THIRD_PARTY_NOTICES`.
This comparison relied on the earlier disposable-key verification.

The updated builder includes the manifest commit in the patched source
link. Only `THIRD_PARTY_NOTICES` changed in the 17-entry regression
fixture, which uses a synthetic `NOTICE`. The real repository's
[NOTICE](../../NOTICE) now also names the public repository. Release
and releasebuild race tests and both vet modes passed with Go 1.27.3.

## Second Paris drill source

The [second Paris drill](r8-fresh-install-drill-2026-12-14-second.md#scope-and-build)
used [ce6daa1ffee84658954865e16940eb03831afbe1](https://github.com/Shapehost/shapebox/commit/ce6daa1ffee84658954865e16940eb03831afbe1).
That commit is an ancestor of public main at `653547d67`. At 16:21 UTC
on 14 December the [five anonymous downloads](../signed-release-archives.md#source-publication-checklist)
at the exact drill commit returned HTTP 200 and matched Git byte for byte.

| File | SHA-256 |
| --- | --- |
| LICENSE | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |
| NOTICE | `bdc30fadc1e3648ef428339ce4d723196d34ef0ff1beea8daad29e069e6e033f` |
| noVNC LICENSE.txt | `3ccd2242d7f5b6c5ae831a486f63cce1f18d8cd11c511f6a7a7251673763b2d1` |
| noVNC provenance.json | `7bfc1f3e4c977f4b1cdfb37095d0f2d6e2f5261d2b13d8014d5c74d3c44580e3` |
| noVNC core/rfb.js | `350b0ab402e1158bd8204b20335be13cc617b0aaf3f87c154adb15bc86ba1d0e` |

The two retained copies of the build record matched SHA-256
`caf0d3269a27232c9730c213255f77d95671828ae67cdc50d7689115d6fbaa83`.
The record identified the drill's verified 17-file manifest
`8a078ad455fca0095f4baedfdf99374cc644b07bc1bf2db10f878fe7260c8685`.
The public LICENSE and NOTICE matched those entries. The sole patch
in provenance matched the public JavaScript digest and the recorded
[patched source link](https://github.com/Shapehost/shapebox/blob/ce6daa1ffee84658954865e16940eb03831afbe1/internal/httpapi/vendor/novnc/core/rfb.js).
The original build comparison covered 63 vendor hashes and four license
texts. This follow-up used those retained results without re-extracting
the archive. The drill used a disposable key. Keep distribution on hold
and repeat the checks for the production release.
