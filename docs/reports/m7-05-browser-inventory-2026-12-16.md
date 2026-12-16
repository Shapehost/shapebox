# M7-05 browser inventory comparison

The [offline notice check](../../scripts/lab/release_source_notices.py)
now compares the control-plane SPDX file list against both browser
provenance records. Each of the four browser packages must belong to
the control plane, and each file to exactly its expected package through
a single SPDX `CONTAINS` relationship. This separates bundled pako
files from the surrounding noVNC code. The notice inventory must identify
the same browser components, source versions, recognized licence labels
and consuming binary as the reviewed build.

The builder declares MPL-2.0 for noVNC and leaves the other browser
declarations and all concluded licences at `NOASSERTION`. Recognizing
an MIT text in the notices does not establish a legal conclusion for
the package.

## Local rehearsal

A temporary Go test overlay used the [builder](../../internal/releasebuild/build.go)
at `ac9d17ab340553664ca473e03b14261009932c95` to build all five
Linux AMD64 programs with Go 1.27.3. It inspected the binaries and
rendered unsigned SPDX and notices for `v0.0.0-offline` using the local
module cache. The control-plane inventory contained 63 browser files.
Fifty-eight came from the noVNC provenance record, including pako, and
five from the xterm.js and addon-fit manifest. The other four programs
had no browser files.

| Local output | SHA-256 |
| --- | --- |
| `THIRD_PARTY_NOTICES` | `542c86b3746e630ed6560cd0c4acae403d3fad3308658fe0d6c91fc05bdfc07b` |
| `sbom/control-plane.spdx.json` | `6aee6dbf659772e704c3a19de10dfe96e23b975a4e564b057ed51c39b50fe543` |

The revised check accepted the original pair using ten local source
files. The earlier checker accepted six altered copies that the new
checker rejected. These changed a package owner, a file owner, a
relationship count, the noVNC licence declaration, the noVNC `AUTHORS`
digest or the binary named in browser notice rows. This exercised the
source comparison directly, independently of archive authentication.

All 31 source comparison tests passed on Python 3.11, 3.12 and 3.13.

```sh
python3 -I -B -W error -m unittest discover -s scripts/lab -p 'test_release_source*.py'
```

The check compares recorded digests for files outside the ten reviewed
inputs. The builder checks their local bytes. No signing, publication or
network retrieval took place. Repeat the
[source publication checklist](../signed-release-archives.md#source-publication-checklist)
for the authenticated release.
