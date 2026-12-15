# S29 offline inventory for G2, 15 December 2026

**Both source inventories passed at
`31dcfb7b287bb470b5fc9cd691a4a6047fa9092c`.** The full manifest fits
with 138,856 bytes to spare. Use the full export to retain the evidence.

| Export | Files including six programs | Regular file bytes | SHA-256 encoding | JSON bytes | Bytes left under 1 MiB |
| --- | ---: | ---: | --- | ---: | ---: |
| Full | 8,401 | 216,298,664 | Padded Base64 | 909,720 | 138,856 |
| Filtered | 5,858 | 180,213,741 | Lowercase hex | 680,295 | 368,281 |

The [renderer](../../scripts/lab/checkpoint_network_manifest.py) switched
automatically because the full hex map would require 1,077,722 bytes.
The filtered export excluded exactly 2,543 files under
`docs/reports/evidence/` totaling 36,084,923 bytes. Both contained all
42 declared inputs. Every retained digest matched. None of the required
source files directly named the excluded directory.

## Method and scope

The [offline procedure](../runbooks/network-checkpoint-witness-controller.md#render-the-compact-inventory-offline)
used `git archive --format=tar "$REV"` and a separate export adding
`-- . ':(exclude)docs/reports/evidence/**'`. From the extracted full source,
Go 1.27.3 built the six programs twice into separate directories using
the same local build cache. Each pair matched byte for byte. Builds used
`GOPROXY=off`, `GOMAXPROCS=1`, `CGO_ENABLED=0`, `GOOS=linux`,
`GOARCH=amd64`, `GOAMD64=v1` and
`go build -p 1 -mod=readonly -trimpath -buildvcs=false -ldflags=-buildid=`.
The observer came from `scripts/lab/qualification-provenance-observer`
and the other five programs from their respective `cmd/` packages.

Each export ran separately in a network-disabled Linux container with
a read-only root, no capabilities and private temporary filesystems.
An independent pass hashed every regular tar member and binary and
compared the exact path set and decoded digests with the renderer output.
The [launcher](../../scripts/lab/checkpoint_network_two_cycle_launcher.py)
ran from a separate script copy. Its `verify_inventory` accepted each
bundle and refused each changed copy of
`docs/lab-qualification-report-template.md` with `Source digest differs`.

This checks inventory integrity only. No signed release comparison, delivery,
guest execution, configuration check, live witness or network cycle took
place. Repeat verification for any change of revision or binary set.

## SHA-256 pins

The JSON files are the exact bytes supplied as `source-sha256.json` in
each temporary bundle. The `src/` prefix denotes the full source export.

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `full.tar` | 106,219,520 | `ce21592f7e688cd26dcdab78aee41a398c8f8bc96f280d5a7d86c1f61740e35d` |
| `full.json` | 909,720 | `303ddf49eb63c3a3f1f8377d21dd5ce002c2e815d5515d3fa3172ac558b16f27` |
| `filtered.tar` | 67,973,120 | `d64a395dbe967c0d11a845cfb70487fd4d358d44a8e9f336153c32ac4b5a292b` |
| `filtered.json` | 680,295 | `37e6960b1de546e4b2ee2e6e34aa6dcdb959b845868ed07645b4cb8be1ac71df` |
| `src/scripts/lab/checkpoint_network_manifest.py` | 3,887 | `9bbe45356d3846f936bd3697d242e954bf4cef91e20b674ab4ba7ff66fbb2903` |
| `src/scripts/lab/checkpoint_network_two_cycle_launcher.py` | 15,554 | `d3c94d333f7e5ca81c444523b8029e463d130b590094f22d46dfa187632f04de` |
| `bin/control-plane` | 31,727,321 | `46a621eee9d51e8a184d611ab5efca158c2a16a7f9d8f39e71db27a1dc59634e` |
| `bin/guest-agent` | 7,951,955 | `3ef8ab89a22bc9bb6f79c70878422afb021351fdc603ca3b26d16cef19942567` |
| `bin/lab-network-io` | 10,138,860 | `b469a36b7c1d14565735e118b1312289f56234ce7064f7a5cf038f766b1ab952` |
| `bin/node-agent` | 33,319,625 | `54959004e073e1dbceed090f4b67dbd772640f09654f25c117e5b2da2f09667d` |
| `bin/qualification-provenance-observer` | 8,000,237 | `b116da913e40fa7af9670abf91335e098023586affa0826459f127bb4d957ad6` |
| `bin/shapebox` | 25,760,996 | `9f42e3ad1c419e510e7bfb282fcfd9d2ca8cd0719192f30376d82dd1c15c8859` |
