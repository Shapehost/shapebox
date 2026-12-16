# Release and network inventory rehearsal, 16 December 2026

At `2e0940f226bd552a9768b031a5c9845f48647565` the two offline
format 4 builds agreed. This was an unpublished diagnostic revision,
using a disposable key and security epoch zero. It grants no release or
installation approval. Repeat against the selected public revision.

## Release verification

The [build helper](../../scripts/lab/release_n_build.py) ran with
Go 1.27.3 on Darwin ARM64 and the cached Linux ARM64 Go image. Both
containers used disabled networking, with the local module mirror for
the dependency step. The check command matched the separately recorded
stdout digest. Both build directories compared equal. The native Mac
CLI verified and extracted the archive, and the independent tree check
matched 17 files. Verify and extract both refused a minimum security
epoch of one. No rejected extraction directory was created.

| Artifact | SHA-256 |
| --- | --- |
| Build record | `052b8a1a33e597dfefeaa0257ca5ac88bb6c942d4f5cd57ee7e514c87a06efb7` |
| Manifest | `e2abc716cbfcd3f6705321e2eeb887fd583839e7934d1d0949f5b538624129ec` |
| Archive | `e75e499f4058bc706b4d4b66153d35ce1c1f800af66824dac3fa7a5c9749fb9f` |
| Linux AMD64 CLI | `09508ff40ffea17c8b092efd3a1681bceeda4e7f04d29b0da186a78f7cb51aba` |
| Guest agent | `5214cae0ba696b202422da2e9e34975384a8b8d9f57d165defe4036bf96beb7c` |
| SPDX | `0b7920f7be49ce70eb58cca1b3da551639e04a2894e71a035a56d56928ab9cd9` |
| Guest bootstrap | `538b2fddb9ead26f36faa1bb65c897175194559451558802b5dab496de0d677a` |
| Rendered initrd | `9f3f694c073b2220b88a1c971b488aea1dc53ba73a25236adcd37c3ce0b2b1e6` |

A separate empty-cache build matched the guest bootstrap, including the
clean revision marker. Rendering each bootstrap produced the same
6,441,472-byte initrd. Its four entries were dev, proc, newroot and
init. Extracted init matched the bootstrap. Regenerate the initrd for the
selected revision. The earlier Android disk pair still requires rebuilding.

## Quickstart check

The [README](../../README.md) commands at `180e9cb2a` used the lab
version and a private executable tmpfs in an isolated Linux ARM64
container with no network or capabilities. The standalone companion
started at mode 0600. An invalid signature stopped the shell chain
before chmod and extraction. With the original signature OpenSSL and
the bootstrap helper authenticated the companion. The first emulated
Linux AMD64 execution segfaulted. A fresh container with
`GOMAXPROCS=1` and `GODEBUG=asyncpreemptoff=1` passed the negative and
positive checks, extracted 17 files and compared the extracted CLI
with the companion byte for byte. The cause of the first failure is
unresolved. Native Linux AMD64 verification of this build is outstanding.

## Network inventory

Follow the [earlier reproduction procedure](network-manifest-fd7cd103d-2026-12-15.md#reproduction)
with the revision above. The six programs each matched across two builds.
The CLI and guest agent hashes matched the release. Both inventories
included all 42 required inputs. The filtered variant omitted 2,544
evidence files totaling 36,086,161 bytes.

| Export | Files | Regular bytes | Encoding | JSON bytes | Spare bytes under 1 MiB |
| --- | ---: | ---: | --- | ---: | ---: |
| Full | 8,627 | 218,525,766 | Base64 | 931,523 | 117,053 |
| Filtered | 6,083 | 182,439,605 | Hex | 706,491 | 342,085 |

The full flat hex encoding would require 1,104,045 bytes. The rendered
full inventory SHA-256 was
`9388458868646657f85023665cc6d883caeb90d58965004837b810d678942aeb`.
The filtered inventory SHA-256 was
`3d0a13e7cee1877563070c6a6cd4c2e0d1afe022b34ef8a855690221ff44aff4`.
Independent path and digest recomputation agreed. In separate isolated
Linux containers the launcher accepted each inventory, then refused
a changed lab qualification report template. No network cycles ran.
