# Typed Android readiness foundation

The guest agent can opt in with `--firecracker-shutdown --android-profile PATH`.
The root-owned regular JSON profile has version 1, exact `sha256:` Docker image
ID, container `agents-cloud-android`, root device `/dev/vda` and data device
`/dev/vdb`. It is read once for the listener lifetime. This capability measures
readiness; it neither starts Android nor qualifies or promotes a template.

`ready` advertises `android-readiness-v1`, the profile SHA256 and guest boot ID.
The existing PTY agent epoch binds the listener. `android_observe` accepts only
version, exact boot/epoch/profile hash and full container ID. Mixed operation
payloads are rejected. Ordinary clients and guests without the opt-in retain
their existing behavior. Transport authorization still belongs to the host's
assigned vsock connection; these observations are not independent host attestation.

The fixed probes report the first incomplete stage: container, storage, Android,
Binder, ADB or display. Complete readiness requires the exact running image and
container, covered root/data storage, boot_completed, an activity Binder service,
strict IPv4 loopback ADB publication/listeners, ADB response and a decoded bounded
PNG matching display dimensions. Container PID/identity is rechecked at the end.
All commands are fixed argv, bounded by a ten-second observation deadline. There
is no caller-supplied command or raw ADB operation. Screenshot bytes remain local
and are not returned through this readiness response.

Storage admission checks host and container mount inventories. Writable persistent
storage outside the two specified disks is refused, as are unrecognized mounts
under Android data, foreign overlay upper/work paths and additional Docker binds.
Canonical backing directories must resolve without symlinks onto the data device.
Docker's generated hosts/hostname/resolv.conf mounts must come from the exact
container's data-backed directory. The pinned image also mounts parts of its
own overlay and data disk at multiple Android paths. Readiness checks the
[complete mount layout](../android-storage-identity.md#installed-android-mounts)
before probing Android boot. Volatile filesystem contents have no cold fork
persistence guarantee.

The historical experimental candidate used host networking and firewall rules
around wildcard adbd. It does not satisfy this capability's stricter contract.
The next candidate increment must supply isolated bridge networking with exact
127.0.0.1:5555 publication, guest firewall defense, persistent startup and a pinned
profile; actual support must be verified before promotion. No existing candidate
or frozen Linux/network delivery bundle is changed here.

Tests cover staged failures, binding/payload isolation, wildcard ADB and writable
mount escapes. They are protocol/backend contracts, not actual Android execution.
Actual startup integration, managed two-cycle then 100-cycle Android restore,
application RAM/disk continuity, clock, input, fork identity and installed RFB viewer acceptance
remain subsequent required work. M0-10 and M6 remain open.

Validation at final source `9b52089be704b205dd3b822a79fd4b2f10f43f86`: native
`go test -race ./internal/guestprotocol` passed (1.511 seconds initially, 1.382 seconds after portable changes); native and Linux
amd64 vet passed, Linux amd64 guest-agent build and amd64/ARM64 test compilation
passed. The isolated Linux ARM64 run of `-test.run '^TestAndroid' -test.v` passed
all selected suites, using fake probe commands. Existing containers were preserved
and the owned test container removed. [Result](../reports/evidence/android-readiness/linux-result.json)
and [test log](../reports/evidence/android-readiness/linux-tests.log) bind the exact
source and binary; they do not qualify a real Android image. Separate final source
review found no blockers. Earlier 233e2c5 contract receipts remain retained under
their revision-prefixed filenames; final results include the loopback-server and
Docker network namespace regressions.
