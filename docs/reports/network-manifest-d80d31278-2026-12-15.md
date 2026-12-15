# S29 offline network inventory verification, 15 December 2026

**Both inventories passed.** The full export at
[`d80d31278`](https://github.com/Shapehost/shapebox/commit/d80d31278446eabc6521fc7223f974c208308c8b)
fits the 1 MiB manifest limit with 146,837 bytes remaining. It preserves
all historical evidence. The verifier accepted both exports and rejected
a changed file in each. This check covers inventory integrity only.

## Inventory comparison

The source, six Linux AMD64 programs, renderer and launcher came from
the same revision. The full source tar used `git archive --format=tar "$REV"`.
The separate filtered tar added `-- . ':(exclude)docs/reports/evidence/**'`.
Counts include the six programs and exclude the manifest itself. File
bytes count regular file contents before tar framing.

| Export | Files | File bytes | Digest encoding | JSON bytes | Bytes left under 1 MiB |
| --- | ---: | ---: | --- | ---: | ---: |
| Full | 8,322 | 215,525,756 | Padded Base64 | 901,739 | 146,837 |
| Filtered | 5,801 | 179,739,408 | Lowercase hex | 673,706 | 374,870 |

The full flat hex map would take 1,068,161 bytes, exceeding the limit by
19,585 bytes. The renderer switched to Base64 automatically. Both
inventories stayed below 10,000 files and 512 MiB of file data.

An independent pass hashed every regular tar member and binary and
compared the exact paths and decoded SHA-256 values with each manifest.
The filtered export omitted exactly 2,521 historical evidence files
totaling 35,786,348 bytes. Every retained file matched. Both exports
contained all 42 inputs declared by the launcher. A static review found
no direct reference to the omitted subtree in the required source files.
Runtime dependencies remain untested.

## SHA-256 pins

| Input or output | SHA-256 |
| --- | --- |
| Full source tar | `b674758b66cc4a3a5cdd4ae579f54edf045b3e5faa50033b5f78b83e6af91b46` |
| Full `source-sha256.json` | `55997057e6e4ebf5283490bbe3caf441f4e6f8709b75c9a10aa58b7175b1d4af` |
| Filtered source tar | `69ee87550c09e03ff70b3ee730328e9eb59776b83d404028ebeea93490bc3cab` |
| Filtered `source-sha256.json` | `a79d49cfd3980bb2a7dd855abc5bd732cecfe31693940cbdd5e8797204a8703f` |
| `scripts/lab/checkpoint_network_manifest.py` | `9bbe45356d3846f936bd3697d242e954bf4cef91e20b674ab4ba7ff66fbb2903` |
| `scripts/lab/checkpoint_network_two_cycle_launcher.py` | `d3c94d333f7e5ca81c444523b8029e463d130b590094f22d46dfa187632f04de` |
| Disposable format-4 release archive | `fc27a2e174a3a66cb0808cd96916920c3309598529c2e30acae1e12ffcb61d13` |

## Binary provenance

The control plane, guest agent, node agent and Shapebox CLI matched
both disposable format-4 builds and the extracted release. The other
two programs came from `./cmd/lab-network-io` and
`./scripts/lab/qualification-provenance-observer` in the full export.
Two offline builds of each produced identical bytes with Go 1.27.3,
`CGO_ENABLED=0`, `GOOS=linux`, `GOARCH=amd64`, `GOAMD64=v1` and
`go build -mod=readonly -p 2 -trimpath -buildvcs=false -ldflags="-buildid="`.

| Bundle path | Bytes | SHA-256 |
| --- | ---: | --- |
| `bin/control-plane` | 31,714,554 | `6d4e1feac9c2b03a154f645962eb74012a49f24807c04919371f94ca95ea73ae` |
| `bin/guest-agent` | 7,951,955 | `3ef8ab89a22bc9bb6f79c70878422afb021351fdc603ca3b26d16cef19942567` |
| `bin/lab-network-io` | 10,138,860 | `b469a36b7c1d14565735e118b1312289f56234ce7064f7a5cf038f766b1ab952` |
| `bin/node-agent` | 33,303,862 | `c628b9af3e84113467fc37125c982b2ebd60327694809b9c6c117e631d65554f` |
| `bin/qualification-provenance-observer` | 7,999,677 | `679be3d31a47de174159a47d5e013542bd08dcbe2773d1bb0c2e41157d01de2f` |
| `bin/shapebox` | 25,699,035 | `5f3ee6221837044155ddc08e61a6723cff58d5faf7ba81b591b129f3d011bf1d` |

## Verification limits

Each export ran through `verify_inventory` in its own network-disabled
Linux container with a read-only root filesystem, all capabilities
dropped and a private temporary filesystem. The verifier ran from a
separate export of the reviewed scripts. After each successful check,
appending bytes to the temporary copy of
`docs/lab-qualification-report-template.md` produced `Source digest differs`.

No delivered program ran. Configuration, delivery, guest execution,
external witness observations and checkpoint cycles remain unverified.
Repeat the [inventory procedure](../runbooks/network-checkpoint-witness-controller.md#render-the-compact-inventory-offline)
for any new revision or binary set. The [14 December comparison](network-manifest-5319f8aec-2026-12-14.md)
covers a different revision.
