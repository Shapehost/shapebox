# S29 full network inventory rehearsal, 14 December 2026

**Offline comparison passed. No live launch was authorized or attempted.**
The source exports and all six Linux AMD64 programs came from
[5319f8aec2103fbec79c2f614210c37f472aebf6](https://github.com/Shapehost/shapebox/commit/5319f8aec2103fbec79c2f614210c37f472aebf6).
The proposed renderer and verifier ran outside those exports. The
unchanged renderer at that commit refused the full inventory and wrote
no manifest bytes. Its flat JSON would take 1,050,171 bytes, exceeding
1 MiB by 1,595 bytes.

## Earlier size evidence

The [earlier overflow](s29-joint-flow-2026-12-14.md#full-inventory-limit-reached)
used source from `23533ebbe` and binaries from `1072f7adf`. Its flat map
was 539 bytes over the limit. The reduced export kept the required inputs
but omitted 2,513 historical files. Those counts and pins apply only to
that rehearsal. The comparison below uses one revision for both source
and binaries and tests whether changing only the encoding avoids omissions.

## Inventory comparison

Both source tars used `git archive --format=tar` at that commit. The
filtered export added `-- . ':(exclude)docs/reports/evidence/**'`.
Each inventory includes the six files below and excludes the manifest
itself. File bytes refer to the regular files before tar framing.

| Export | Files | File bytes | Digest encoding | JSON bytes | Bytes left under 1 MiB |
| --- | ---: | ---: | --- | ---: | ---: |
| Full | 8,168 | 214,301,772 | Padded Base64 | 886,829 | 161,747 |
| Filtered | 5,653 | 178,537,517 | Lowercase hex | 656,501 | 392,075 |

An independent pass hashed every regular tar member and binary and
compared the exact path and SHA-256 maps after decoding. The only
difference was 2,515 historical evidence files totaling 35,764,255
bytes. The filtered manifest matched the original renderer byte for
byte. The full manifest preserved every path and all 32 digest bytes.
Both stayed within 10,000 entries and 512 MiB of file data.

| Input or output | SHA-256 |
| --- | --- |
| Full source tar | `0c90587c756a79ef4baf78c8ba8c721c0f7ea4f91afede068d0ff309bfa5e32f` |
| Filtered source tar | `749b05cb349c549cc48c6e792a19d22ccd5a4e3836899edffb6d89e3eae42b3e` |
| Full source-sha256.json | `2b8138e2de20283752ce15168d76c96d68543f5a7efb904ccc0d2c0a12685611` |
| Filtered source-sha256.json | `48d1743d40f612d358f098ecb9d699cff7d687c723b8a90240b74f342b582b16` |
| Proposed scripts/lab/checkpoint_network_manifest.py | `9bbe45356d3846f936bd3697d242e954bf4cef91e20b674ab4ba7ff66fbb2903` |
| Proposed scripts/lab/checkpoint_network_two_cycle_launcher.py | `d3c94d333f7e5ca81c444523b8029e463d130b590094f22d46dfa187632f04de` |

## Binary provenance

The four release programs matched both disposable format-4 builds. The
archive SHA-256 was `6a1bf907dabfb0f1eec9e5660194f840f7bc2373698e4efc398ac7d66231f686`.
The two additional tools came from `./cmd/lab-network-io` and
`./scripts/lab/qualification-provenance-observer` in the full export.
Each built twice with identical output using Go 1.27.3, offline modules,
`CGO_ENABLED=0`, `GOOS=linux`, `GOARCH=amd64`, `GOAMD64=v1` and
`go build -mod=readonly -p 2 -trimpath -buildvcs=false -ldflags="-buildid="`.

| Bundle path | Bytes | SHA-256 |
| --- | ---: | --- |
| `bin/control-plane` | 31,713,954 | `d198830c103bd6fe8b1f88b35daec157e7db1311268eba7e0e03735e8cce5e48` |
| `bin/guest-agent` | 7,952,160 | `7d3f8e199ec88a0e4747c773a1ff62269bfc0c35c0fd8ee10ecf21c3ed3580e2` |
| `bin/lab-network-io` | 10,138,860 | `b469a36b7c1d14565735e118b1312289f56234ce7064f7a5cf038f766b1ab952` |
| `bin/node-agent` | 33,287,328 | `41dd4e354087fcab605678f918c153ad005a0a18ab6e3d19e40d4cb4b6772250` |
| `bin/qualification-provenance-observer` | 7,995,205 | `8591347362e7201329e2c558a62cf41e8df95efcaccbfa1e45a92dd125b8024c` |
| `bin/shapebox` | 25,637,905 | `a095b2197910c8065eae23a68bfd7a44f24a18619ad210d1682cee332e887119` |

## Verification limits

The proposed `verify_inventory` accepted both complete trees in separate
network-disabled Linux containers with read-only root filesystems,
all capabilities dropped and private temporary storage. Both checks
rejected a changed copy of `docs/lab-qualification-report-template.md`.
No delivered program ran. This exercise did not test configuration,
guest execution, an external witness or checkpoint cycles.

Before delivery, repeat the [inventory procedure](../runbooks/network-checkpoint-witness-controller.md#render-the-compact-inventory-offline)
with the source, renderer, launcher and binaries from the same reviewed
revision. Pin the resulting bytes independently. These rehearsal hashes
do not qualify a later bundle.
