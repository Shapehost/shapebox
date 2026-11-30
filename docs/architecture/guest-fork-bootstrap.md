# Pinned guest fork bootstrap — proposed implementation

The local snapshot increment uses an optional, host-pinned initramfs containing a static `guest-bootstrap` PID1. The qualified host artifact tuple includes its digest. The host selects explicit normal or fork boot mode; no executable from a restored root filesystem runs before the gate completes. This is guest initialization, not host authorization derived from guest claims.

`guestbootstrap.RestoreIdentity` binds version, snapshot ID, new machine ID, restore operation ID and a fresh 256-bit nonce. Strict canonical JSON is base64url-encoded in host-controlled kernel arguments. Every later cold start of that restored machine retains the same payload. A completed identical marker preserves identity; a new restore nonce prevents a copied completion marker from bypassing reset. Missing, duplicate or malformed boot authority fails closed.

Fork mode mounts the root filesystem inside the guest, uses descriptor-relative no-symlink/no-cross-mount operations, generates a new OS machine ID and hostname, replaces documented SSH host keys with a fresh Ed25519 key, removes the systemd random seed, fixes the D-Bus machine-ID link and publishes platform instance metadata last after fsync. No current disk-backed platform authentication secret exists: host-owned identity, grants and vsock assignment remain external. The implementation does not invent a credential or claim to scrub application secrets. Application data and credentials are copied; initial forks remain same-project. The tenant-facing statement of this behaviour, and where the API, CLI and dashboard disclose it, is [What a fork copies and what it resets](../fork-semantics.md).

An interrupted reset before its completion marker may generate another fresh identity on retry, while tenant init has still not run. Malformed private markers fail closed. Normal mode preserves existing OS identity. Tenant root can subsequently alter its own identity files; this gate is not a permanent in-guest integrity guarantee.

The deterministic newc builder takes only a static Linux amd64 binary and writes a new output file; qualification must pin the resulting digest. Source tests, pinned-initrd boot, two-build comparison and actual fork-before-services identity verification remain pending. No snapshot or off-host durability acceptance is claimed yet.

## Source validation update

The first Linux guestbootstrap race run passed in 1.243 seconds; vet and the static guest-bootstrap build passed. The deterministic archive builder's two Python tests passed locally. These checks do not establish kernel initramfs support, actual PID1 mount/switch-root behavior, qualified image compatibility or fork identity reset before tenant services. Those actual gates remain pending.
