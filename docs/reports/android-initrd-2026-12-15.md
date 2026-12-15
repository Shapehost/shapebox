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

## Comparison with public main on 15 December

**Rebuild the Android disk pair before qualifying the newer release.**
A fresh read of the [private transfer](android-builder-2026-12-14.md#evidence)
matched its published SHA-256, the manifest digest and all 14 file hashes.
The guest agent still matches the build at `5319f8aec`. The current
agent is different. Preserve the earlier images and their original pins.

The comparison used public main at `eb0a239a34bf68aa49b7323e48e8b283794d97f8`.
The [format 4 build and check](../runbooks/release-n-format4.md) used
Go 1.27.3, the cached Linux ARM64 Go image, a read-only local module
cache during signing and a disposable key. Networking was disabled in
both container stages. Initial dependency preparation failed because
the local mirror lacked a transitive module file. A fresh run included
the module metadata from go.sum. Both clean builds matched and offline
verification reproduced the retained record.

| Input or output | SHA-256 |
| --- | --- |
| B.1 record | `47b11a9bc19ec8231eb49cd7982ca0512626cb86e7690768e5b0baf2cb56ea8b` |
| Release archive | `4b4505df0588478ec48c0267584845ed608ef756605e45e83f7515fbc7a0eab5` |
| Guest agent | `3ef8ab89a22bc9bb6f79c70878422afb021351fdc603ca3b26d16cef19942567` |
| Guest bootstrap | `53e9aff93235258e615cc7f2fdd7b3da214471a8f30afcdf0d20fa6941eeed12` |
| Initrd | `646cddaa24f9c584be2ef7506191377e5f31def464e2a824b12882cb31df16d9` |

A separate Linux AMD64 cross-build using the [release flags](../../internal/releasebuild/build.go)
reproduced the old and new guest agent hashes. The 101 local Go, assembly
and embedded inputs reported by `go list -deps` differed in three files
under `internal/guestfilestream` (`engine_linux.go`,
`operator_repair_linux.go` and `recovery_linux.go`). The guest agent
at `67c6ce193` also matched the newer one. The bootstrap includes revision
metadata, so repeat its comparison on every release.

The new archive's `init` payload matched the bootstrap on independent
readback. The [disposable builder](../../scripts/lab/android_disposable_builder.py)
prepared and verified a plan for the new guest agent. No builder was
started. A separate disposable build, guest qualification and pin review
are still required. This lab record supplies no production signing custody.
