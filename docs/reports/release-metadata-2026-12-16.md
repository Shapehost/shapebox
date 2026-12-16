# Release metadata verification, 16 December 2026

At `9a2eed0ee`, the [CLI](../../cmd/shapebox/release.go) verified
separately supplied format 4 documents using the existing signed manifest.
The [reader](../../internal/release/metadata.go) checks the selected
target, signature, directory inventory, file identities and contents.
It checks each SPDX subject against its signed binary entry and applies
an optional security epoch floor. The [operator instructions](../signed-release-archives.md#verify-metadata-without-the-archive)
describe the trust inputs and staging rules.

## Disposable builds

Two clean local rehearsals used Go 1.27.3 on macOS ARM64. Each generated
a fresh disposable Ed25519 key and built twice from the same commit with
that key. The archive, canonical manifest, raw signature and CLI companion
were byte identical within each pair. A separate OpenSSL 3.5.9 check
verified the raw signature over the domain, NUL and manifest bytes.
The test removed the signing key after each pair of builds.

| Revision | Version | Result |
| --- | --- | --- |
| `9a2eed0ee` | `v0.0.0-rehearsal` | Both full verification and extraction passed. The separate metadata receipt covered eight of 17 entries. |
| `846dae33f` | `v0.0.0-drill.1` | The same checks passed. The opt-in [extraction replay](../../internal/release/drill_replay_test.go) also passed under the race detector in 10.02 s. |

The rehearsals used the locally compiled native CLI. Each copied the
three notice and licence documents and five SPDX files from verified
extraction. The archive, companion and extracted payloads were removed
before invoking `release verify-metadata`. The receipt contained the
same eight entries as the full manifest subset, matching signature and
manifest digests, and `archive_verified: false`. Changing one byte of
`NOTICE` caused refusal without a receipt. No guest or executable from
the archive ran. Temporary keys, checkouts and outputs were removed.

## Regression tests

The [reader tests](../../internal/release/metadata_test.go) at
`f846ec378` exercise compatibility records with and without a security
epoch, altered files, unsafe staging, wrong targets and cancellation.
Three shuffled macOS race runs passed 153 top-level test executions
in 19.700 s. Each run skipped the opt-in drill and a subprocess helper.
The separate drill above exercised extraction replay. Four metadata
tests and 32 subtests passed without skips in a disposable Linux ARM64
container with no network, capabilities or host mounts. Both package
vet modes passed.

The [CLI test](../../cmd/shapebox/release_metadata_test.go) at
`97b2f058d` also excludes a signed service file from metadata evidence.
All ten selected CLI tests passed with the race detector in 1.855 s.
Both CLI vet modes passed.

```sh
go test -race -v -shuffle=1797395794210368000 -count=3 ./internal/release
go test -race -count=1 -run '^TestRelease' ./cmd/shapebox
go vet ./internal/release ./cmd/shapebox
go vet -tags integration ./internal/release ./cmd/shapebox
```

These local builds have no release authority. Independent offline key
custody, external image and kernel coverage, complete component
attestation, final public source checks and installed acceptance remain
open. No separate SBOM signing domain was introduced.
