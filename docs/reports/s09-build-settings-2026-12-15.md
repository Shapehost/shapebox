# Unsigned S09 build rehearsal, 15 December 2026

At `fbaa0087b` the producer checked each binary’s package and Go version.
The [new tests](../../internal/releasebuild/settings_test.go) reproduced six
accepted contradictions in the last binary. The fixture changed the target
OS, target architecture, cgo or path trimming, or added one of two VCS
settings. The producer at `a89b59e69` rejected all six before publication.
The checks also cover each required setting missing or repeated.

The [shared dependency cases](../../internal/releasebuild/supplychain_test.go)
then reproduced three accepted inconsistencies. A module already present in
the inventory could have a missing or different sum in a later binary.
The same discrepancy passed through a versioned replacement. At
`86fe7997a` the [inventory builder](../../internal/releasebuild/sbom.go)
requires matching sums before it reuses a component. The negative tests
use synthetic metadata and disposable test keys.

## Five unsigned programs

Two offline runs at `86fe7997a` used Go 1.27.3 on macOS ARM64, a shared
build cache and local modules. Each built the five Linux AMD64 programs
with the [producer arguments](../../internal/releasebuild/build.go),
read their embedded settings and checked empty Go build IDs. Each
inventory contained 29 distinct components. Only the control plane
included the browser dependencies. Both runs returned the same sizes and
SHA-256 digests.

| Program | Bytes | Linked Go modules | SHA-256 |
| --- | ---: | ---: | --- |
| control-plane | 31,727,601 | 13 | `4b143288acc3091d68154105fe6439b6d63eb50e9acb432c19b52f02b8b76927` |
| control-plane-recovery | 20,956,119 | 20 | `66f619054f3cd8f88fc3442a337b7efc997c80dc7890cefaa97be4a461fe2b94` |
| guest-agent | 7,951,955 | 1 | `3ef8ab89a22bc9bb6f79c70878422afb021351fdc603ca3b26d16cef19942567` |
| node-agent | 33,340,328 | 21 | `963d8a2bd05184a94bf0b3a0f316f077dde0f23e9ab6991281f552e73b496eae` |
| shapebox | 25,775,545 | 21 | `d94d0713890771fb390fb3ace0617e153fe99c492fb0dc6ce09c3450cbed0153` |

```sh
export GOPROXY=off GOTOOLCHAIN=local
SHAPEBOX_TEST_RELEASE_SETTINGS=1 go test -count=2 -v -run '^TestOfflineBinarySettings$' ./internal/releasebuild
go test -race -count=3 -shuffle=on ./internal/releasebuild ./internal/release
```

Both package suites passed with race detection. Go vet passed for
`internal/releasebuild` on macOS ARM64 and Linux AMD64 with cgo disabled
for the cross-check. The five-program rehearsal requires no signing key.
It exercises no installed software and creates no release archive.
[Offline custody and independent verification](../signed-release-archives.md)
remain necessary for production signing.

## Browser provenance before packaging

The [producer](../../internal/releasebuild/supplychain.go) at
`fcef44284` accepted all 13 inconsistent records in the
[offline test](../../internal/releasebuild/browser_provenance_test.go).
One assigned both addon-fit files to xterm.js, reducing four browser
components to three. Others included duplicate or trailing JSON, a
case alias, an extra file, ambiguous or incomplete versions and
oversized records. The pako cases updated the recorded file hash to
isolate the version check.

At `38cc5f22a` all 13 failed before producing an inventory. The original
archive fixture still matched its historical hashes. Three shuffled
race runs of both release packages passed. The 13 Python notice tests
passed using repository files.

```sh
go test -count=1 -run '^TestBrowserVersionEvidence$' ./internal/releasebuild
python3 -B -W error -m unittest discover -s scripts/lab -p test_release_source_notices.py
```

A temporary Go test overlay also rendered the five SPDX documents and
combined notices from two unsigned builds using the revised producer,
the source label `fcef44284156a8adcf5de55fe6db78ba3edd5356` and the
test version `v0.0.0-offline`. All five Linux AMD64 binary digests
matched across runs. Both inventories had 29 components. The SPDX and
notice digests matched across runs too. The independent
[notice checker](../../scripts/lab/release_source_notices.py) matched
the control-plane document and four browser licence attributions
against ten local source files. This rehearsal did not establish
public availability. Repeat the [publication checklist](../signed-release-archives.md#source-publication-checklist)
against the actual signed release.
