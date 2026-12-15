# S29 inventory for the 15 December 2026 installation candidate

**The full export fits with 136,610 bytes to spare.** Keep all evidence
in the bundle for `fd7cd103df76d34b44bced0526c3039ca52eb5b2`.
The [previous G2 inventory](network-manifest-g2-2026-12-15.md) had 23
fewer files and 2,246 more spare bytes.

| Export | Files including six programs | Regular file bytes | SHA-256 encoding | JSON bytes | Bytes left under 1 MiB |
| --- | ---: | ---: | --- | ---: | ---: |
| Full | 8,424 | 216,513,201 | Padded Base64 | 911,966 | 136,610 |
| Filtered | 5,881 | 180,428,278 | Lowercase hex | 683,001 | 365,575 |

The [renderer](../../scripts/lab/checkpoint_network_manifest.py) switched
the full export to Base64 because a flat hex map would take 1,080,428
bytes. The filtered export omitted exactly 2,543 evidence files totaling
36,084,923 bytes. Both inventories included all 42 required inputs.
None of the required source files directly named the omitted directory.

## Reproduction

Follow the [offline preparation](../runbooks/network-checkpoint-witness-controller.md#render-the-compact-inventory-offline)
from a trusted checkout at the stated commit. Use a new private directory
outside the checkout for `WORK`. The rehearsal used Git 2.54.0, Go 1.27.3
on Darwin ARM64 and one shared local build cache.

```sh
set -eu
umask 077
REV=fd7cd103df76d34b44bced0526c3039ca52eb5b2
test "$(git rev-parse HEAD)" = "$REV"
test -n "${WORK:?set an absolute path to a fresh directory}"
mkdir "$WORK/unpack" "$WORK/bin" "$WORK/bin2"
git archive --format=tar "$REV" > "$WORK/full.tar"
git archive --format=tar "$REV" -- . ':(exclude)docs/reports/evidence/**' > "$WORK/filtered.tar"
tar -xf "$WORK/full.tar" -C "$WORK/unpack"
(
    cd "$WORK/unpack"
    export GOPROXY=off GOTOOLCHAIN=local GOMAXPROCS=1
    export CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1
    for target in bin bin2; do
        for package in cmd/control-plane cmd/guest-agent cmd/lab-network-io \
            cmd/node-agent cmd/shapebox scripts/lab/qualification-provenance-observer; do
            go build -p 1 -mod=readonly -trimpath -buildvcs=false -ldflags=-buildid= \
                -o "$WORK/$target/${package##*/}" "./$package"
        done
    done
    diff -qr "$WORK/bin" "$WORK/bin2"
)
for name in full filtered; do
    python3 -IB scripts/lab/checkpoint_network_manifest.py --binaries "$WORK/bin" \
        < "$WORK/$name.tar" > "$WORK/$name.json"
    shasum -a 256 "$WORK/$name.tar" "$WORK/$name.json"
done
```

All six program pairs matched byte for byte. An independent comparison
enumerated regular tar entries, rejected duplicate paths, added the six
programs and hashed each file. Decoding the padded Base64 values yielded
32 bytes each and re-encoding gave the original strings. Both JSON maps
matched their complete path and digest sets. The filtered set matched
the full set after excluding only `docs/reports/evidence/`.

## Launcher checks and scope

Each export ran separately in a network-disabled Linux container with
a read-only root, no capabilities, one CPU and a private temporary filesystem.
The trusted [launcher](../../scripts/lab/checkpoint_network_two_cycle_launcher.py)
ran outside the extracted tree. To reproduce, use a root-owned 0700
tmpfs at `/work`, with no writable ancestor other than by root. Set
`umask 077`. Extract each archive into its own empty directory there
using GNU tar with `--no-same-owner --no-same-permissions -xf`. Preserving
group-write bits from the archive would fail the launcher checks.
Keep the programs and manifest root-owned without group or other write
access. For each export, copy the programs to
`bin/` and the exact JSON to `source-sha256.json` in a fresh extracted
tree. Pass the corresponding JSON hash below to `verify_inventory`.
Both checks passed. Appending `changed` and a newline to the temporary
`docs/lab-qualification-report-template.md` and repeating each check with
its original pin produced `Source digest differs` in both cases.

This verifies offline inventory integrity only. Signed release comparison,
configuration validation, delivery, guest operation, witness checks and
network cycles remain separate. Recheck any changed revision or binaries.

## SHA-256 pins

The `src/` prefix denotes the trusted checkout. Each JSON size and
digest covers the original renderer output without an added newline.

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `full.tar` | 106,434,560 | `d202c7c1996984dfe494f26eac6ba1c64a50706ab353e50577b0481885cfa428` |
| `full.json` | 911,966 | `54f40142001fa22aefefcec961df2900cda17eccd3b4406211c073a133c8f3c7` |
| `filtered.tar` | 68,188,160 | `9a4b2a80ee077becb7a427380bb0bfc9af5f917d4ba28eddc9db4c9c9c86a8e7` |
| `filtered.json` | 683,001 | `0727a9053f4075dce56298d292f6d9d8ccd08212ba03b4c0a106793fdd47c158` |
| `src/scripts/lab/checkpoint_network_manifest.py` | 3,887 | `9bbe45356d3846f936bd3697d242e954bf4cef91e20b674ab4ba7ff66fbb2903` |
| `src/scripts/lab/checkpoint_network_two_cycle_launcher.py` | 15,554 | `d3c94d333f7e5ca81c444523b8029e463d130b590094f22d46dfa187632f04de` |
| `bin/control-plane` | 31,727,529 | `2977a26e26fb108b1be762641473ab088f78c55cace5b9033e51f331b5fd53b7` |
| `bin/guest-agent` | 7,951,955 | `3ef8ab89a22bc9bb6f79c70878422afb021351fdc603ca3b26d16cef19942567` |
| `bin/lab-network-io` | 10,138,860 | `b469a36b7c1d14565735e118b1312289f56234ce7064f7a5cf038f766b1ab952` |
| `bin/node-agent` | 33,324,434 | `ad649c2702e0d8b70e2bf758b11b8f7a31dcebbbd1bfdf4ac6df2327a268f5b4` |
| `bin/qualification-provenance-observer` | 7,999,541 | `4bb19b44006c627e5c93ba975da6ef19852d495809a1c2d2aae90cf47e69bb63` |
| `bin/shapebox` | 25,775,938 | `178a3ac004b91fb664c5ff4eebbbf48f1a6c4596508e4bdfdedfcb0e52d306c2` |
