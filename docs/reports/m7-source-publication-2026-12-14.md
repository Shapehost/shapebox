# M7-05 source publication check, 14 December 2026

**Hold binary distribution.** Rebuild from a publicly reachable commit
containing the updated notices. Verify the new signed archive and repeat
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
