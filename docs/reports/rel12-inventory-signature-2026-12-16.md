# Detached inventory signature rehearsal, 16 December

The [offline command](../../scripts/release/inventory-signature/main.go)
verifies a detached Ed25519 signature over four reviewed SPDX records.
The [15 December guest build](desktop-rebuild-2026-12-15.md) supplies
minimal and desktop inventories with root image digests and a runtime
comparison covering the kernel, Firecracker, jailer and guest agent.
The four-record signature excludes the separate root and data disk
companion. The [Compose PostgreSQL record](rel12-compose-postgres-2026-12-14.md)
covers a separate ARM64 development image. These records do not describe
a single installed system. Android is outside this set.

## Rehearse with disposable keys

Use a trusted checkout on Linux or macOS with the repository Go toolchain
and a trusted OpenSSL 3 executable. Run in a private working environment.
The example generates and removes its own lab key. In an independent
verification, obtain the raw 32-byte Ed25519 public key and expected
guest commit separately from a trusted source. Never accept a key from
the unsigned bundle itself. Keep inputs stable throughout verification.

```sh
(
set -eu
umask 077
work=$(mktemp -d)
trap 'rm -f "$work/key" "$work/pub" "$work/msg" "$work/sig" "$work/check"; rmdir "$work"' EXIT
source_id=4b4fd2469c6d896c8b33319b070bdc7647214b33
evidence=docs/reports/evidence
go build -o "$work/check" ./scripts/release/inventory-signature
"$work/check" prepare "$evidence" "$source_id" > "$work/msg"
openssl genpkey -algorithm ED25519 -out "$work/key"
openssl pkey -in "$work/key" -pubout -outform DER -out "$work/pub"
openssl pkeyutl -sign -inkey "$work/key" -rawin -in "$work/msg" -out "$work/sig"
key=$(tail -c 32 "$work/pub" | xxd -p -c 32)
sig=$(xxd -p -c 64 "$work/sig")
"$work/check" verify "$evidence" "$source_id" "$key" "$sig"
)
```

Redirect the binary message to a file. Shell command substitution
cannot preserve its embedded NUL. The bytes are the ASCII domain
`shapebox/inventory-evidence/v1`, one NUL and compact JSON with no
trailing newline. The JSON binds the full guest commit and the ordered
names and SHA-256 digests of the four files. Preparation and verification
both check the pinned bytes. Unlisted files receive no coverage.

OpenSSL 3.5.9 produced a signature accepted by the Go verifier. The
message SHA-256 was
`e33f425601490b912f6608d4dc135ea1bdfada046b3bcb5d4a14f2690be50b99`.
Three race runs passed, including a different public key, wrong domain,
extra newline, truncated signature and missing, replaced or linked
records. The disposable signature and private key were removed.

The command does not change release format 4 or authorize installation.
It makes no freshness claim. [REL-12](../security/findings-register.md#rel-12)
remains open for production signatures, installed coverage and independent
verification against the selected release.

## Updated guest and both Compose architectures

At `429fe729e`, repeating the example with
`source_id=099cfea86a52a515d07a9c2e60eaacddbbc9894c` verified six
records. The four [Linux documents](desktop-rebuild-2026-12-16.md#inventory-replay)
precede the AMD64 and ARM64 Compose PostgreSQL inventories, in that
order. The binary message had SHA-256
`86bf9456581357562126f9fe1add264211fa2429303180d83477707d8f2dbd6a`.
Both directions of signature substitution between the two revisions
failed in three race runs. The disposable key and signature were removed.
This rehearsal does not supply production signatures.

The [offline comparison](../../scripts/release/test_guest_inventory.py)
checks the four packages in the retained runtime document against the
companion and both image records. It checks the ordered image digests,
document subjects and runtime namespace. This comparison reads only
records. The [joint runtime and disk check](desktop-rebuild-2026-12-16.md#joint-runtime-and-disk-verification-still-required)
remains open.

In the minimal image inventory, `recorded source archive SHA256` is the
historical label for a binary `.deb` digest in the
[APT inputs](evidence/desktop-rebuild-2026-12-16/m/apt-inputs.sha256).
The signature covers that inventory. It establishes no verification of
Debian source packages or installed file contents.
