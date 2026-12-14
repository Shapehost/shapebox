# Offline Linux AMD64 build comparison, 14 December 2026

All seven programs matched byte for byte across two Go 1.27.3 builders.
The full network inventory included 8,226 regular source files and six
executables. It matched again after reconstructing the source from public
commits. This was an unsigned integration rehearsal. The builders shared
source and cached dependencies on one physical computer. Neither builder
tested native AMD64 execution, installation or host qualification.

## Reconstruct the source

Run in a disposable checkout containing the revisions below. The base is
the merge of #1102. The remaining inputs come from #1103, #1106 through
#1112 and the installer ordering fix in #1113. Later documentation changes
in #1113 are outside this measurement.

```sh
set -eu
git switch --detach 64c899bd8e74525ee9a2e93e8f02d520379ee6ad
for revision in \
  e2cd32de0dfe7f6899f9aa7dd18bf6f649786e81 \
  3386faa89b4d52256e39b1889109c2dfd5faf02a \
  dfd616562354bc5e88e61a15ca9ce1cd32922439 \
  17bc9ef442cfa5805fac1f8e4a3223217b22710c \
  874924fe886f387658517522388aaf62f95f2a85 \
  89932903e462e3d36ee792c26a14c26a0920211d \
  1d4039f3fb28dd3a40ef39bba61522fc986f14cc \
  1e30c04186b6b0c26d0d688ef164e12dd8433b05 \
  35414edded0fc05ca088fead158d091f7866c6ab
do
  git merge --no-ff -m "Rehearse $revision" "$revision"
done
test "$(git rev-parse 'HEAD^{tree}')" = 1c6e8c8004b80904d437fb3c888a8f4f36abb93e
```

The original local rehearsal and the reconstruction produced the same
Git tree. Merge timestamps and commit IDs affect tar headers. Compare
the tree and the rendered inventory, which covers paths and file content.

## Build and render

Use Git, Go 1.27.3 and a populated module cache. Render with Python 3
in a checkout of the same tree. Use a fresh output directory outside the
repository for each builder.
The macOS ARM64 builder used two workers. The Linux ARM64 builder used
one worker and `GOMEMLIMIT=390MiB` after the compiler was killed in the
parallel attempt. The successful run recorded zero cgroup OOM events.
It ran without networking or Linux capabilities, with a read-only root,
two CPUs and a 1,450 MiB memory limit. The image was
`golang@sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e`.
Each builder started with an empty Go build cache.

```sh
set -eu
OUT=$(mktemp -d)
mkdir "$OUT/bin"
export GOOS=linux GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=0 GOWORK=off
export GOPROXY=off GOTOOLCHAIN=local GOENV=off SOURCE_DATE_EPOCH=0
export GOCACHE="$OUT/cache"
for name in control-plane control-plane-recovery guest-agent lab-network-io \
  node-agent qualification-provenance-observer shapebox
do
  src="./cmd/$name"
  dst="$OUT/bin/$name"
  if [ "$name" = qualification-provenance-observer ]; then src="./scripts/lab/$name"; fi
  if [ "$name" = control-plane-recovery ]; then dst="$OUT/$name"; fi
  go build -mod=readonly -p "${WORKERS:-1}" -trimpath -buildvcs=false \
    -ldflags=-buildid= -o "$dst" "$src"
done
git archive --format=tar HEAD > "$OUT/source.tar"
python3 -IB scripts/lab/checkpoint_network_manifest.py --binaries "$OUT/bin" \
  < "$OUT/source.tar" > "$OUT/source-sha256.json"
```

| Program | Bytes | SHA-256 |
| --- | ---: | --- |
| control-plane | 31,714,722 | `d55a6c60127db6f19fa42b031633e4f8ad45f373e8993c525fd85c78ae3c23c4` |
| control-plane-recovery | 20,957,524 | `1589b48b4da293bda8f22566e849e7dad385016bb4bee9db3b63dedc605d69c8` |
| guest-agent | 7,952,160 | `7d3f8e199ec88a0e4747c773a1ff62269bfc0c35c0fd8ee10ecf21c3ed3580e2` |
| lab-network-io | 10,138,860 | `b469a36b7c1d14565735e118b1312289f56234ce7064f7a5cf038f766b1ab952` |
| node-agent | 33,287,024 | `bc50c76ac32d222db6e77f1136a6b0a504a3562a22f7c1ea518708e940a122b8` |
| qualification-provenance-observer | 7,999,677 | `a74110dc22a2ce46ec3f704c6b87c8e0779fa016494dd00a715d2737676a6625` |
| shapebox | 25,639,953 | `1517bf25d649928287f2d37dfca26f538cfa4e8a12cb82ba6fdb302f018be333` |

## Inventory verification

The recovery CLI was compared separately. An independent pass verified
the exact path set and all 8,232 decoded hashes covering 214,781,612
bytes. Flat hex would take 1,057,652 bytes. The Base64 inventory took
893,030 bytes with 155,546 bytes left under 1 MiB. Both builders and the
reconstruction produced SHA-256
`5abea007e0a12a6e02e7ea5ec311cc44af1e3299075e72c904d7fb8bfaa80434`.
The Linux verifier rejected one-bit changes to the observer and qualification
report template and accepted the restored bundle. The guest agent and three
cached runtime files reproduced the unsigned runtime SPDX document.
Rebuild and verify the actual release revision before delivery.
