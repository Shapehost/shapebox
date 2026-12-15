# Android restore initrd reproduction, 15 December 2026

**The retained format 4 bootstrap and two independent rebuilds produced
the same initrd.** This is an offline comparison for the
[Android disk candidate](android-builder-2026-12-14.md) from
`5319f8aec2103fbec79c2f614210c37f472aebf6`. No node booted or qualified
with these bytes. Keep the installation and Android pins on hold.

## Reproduced artifacts

| Input or output | Bytes | SHA-256 |
| --- | ---: | --- |
| Guest bootstrap | 6,440,546 | `5dd6742e98510cb304ec8f2102f50d39a079d50074bf6360459ea7745278f615` |
| Uncompressed newc initrd | 6,441,472 | `8de664f5b70c3a7e0eb305fb1865fbc12e95eb35623a43a69d48f9d9099a3c50` |

At `3dbf238d7`, [B.1 verification](../../scripts/lab/release_n_build.py)
rechecked the retained disposable lab release using the
[original record digest](merged-build-2026-12-14.md#rehearsal-digests)
`841823d19506f55ad69a3123e311b40d47bf8b22da9d5b7a0cc3d0d065df4a04`.
Verification reproduced the original record byte for byte. The guest
bootstrap is a separate B.1 output alongside the signed archive.

The two clean, shallow Git checkouts used the B.1 source packing method
and separate empty build caches on one macOS ARM64 host. Go 1.27.3 used
local module inputs with the proxy disabled. Both binaries recorded the
full source revision above and `vcs.modified=false`. The two bootstrap
files matched each other and the retained one byte for byte.

For each clean checkout, use a fresh absolute output directory outside
the checkout. Keep Git metadata to reproduce the version information.

```sh
GOENV=off GOWORK=off GOPROXY=off GOTOOLCHAIN=local GOCACHE="$OUT/cache" \
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 \
  go build -mod=readonly -trimpath -o "$OUT/guest-bootstrap" ./cmd/guest-bootstrap
go version -m "$OUT/guest-bootstrap"
python3 -IB scripts/lab/build-guest-initramfs.py "$OUT/guest-bootstrap" "$OUT/initrd"
```

The [encoder](../../scripts/lab/build-guest-initramfs.py) was identical
at the candidate and review revisions. Python 3.12.13 encoded all three
inputs. The archives matched byte for byte. Independent `bsdtar` readback
listed only the directories `dev`, `proc`, `newroot` and the executable
`init`. Streaming `init` back out reproduced the retained bootstrap.
The encoder refused a non-ELF input and an existing destination, leaving
the previous archive unchanged.

## Before managed cycles

For a restore-enabled [format 4 review](../runbooks/release-n-format4.md),
bind the actual fixture's `initrd` hash in the approval. The reviewer
checks the file against the approval and independently derives the archive
from the verified release bootstrap. Rebuild and compare again for any
other release.

Obtain the qualifying node's effective artifact digest and compare it
with the reviewed bytes before the [separate Android pin change](../runbooks/release-n-lab02-install-tooling.md#pins-of-the-release-n-android-files-m6-s5).
Keep `ANDROID_AWAITING` true until that review. An explicit absence of
initrd can describe a non-restore registration only. The [managed
fixture](../../scripts/lab/android_managed_fixture.py) requires a concrete
`snapshot_initrd` and matching `initrd_sha256`. The expected digest above
cannot establish the installed choice, guest readiness or cycle results.
