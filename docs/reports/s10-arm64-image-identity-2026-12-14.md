# Compose image identity on native ARM64

The [acceptance receipt](evidence/s10-arm64-image-identity-2026-12-14.json)
records a pass at `c8e54cd01` on 14 December 2026. Both preflight and full
acceptance inherited `DOCKER_DEFAULT_PLATFORM=linux/amd64` on an ARM64 Mac.
The [driver](../compose-acceptance-driver.md) cleared that setting before
image inspection and selected Linux ARM64 for Compose. The run did not
execute AMD64 code.

## Environment and inputs

A fresh Colima profile used Apple Virtualization, two ARM64 vCPUs, 2 GiB
memory and a 12 GiB data disk. Host directory mounts and foreign binary
format registration were disabled. Docker 29.2.1 reported `aarch64`.
Compose 5.1.3 used the new profile's local socket. The engine initially
had no images, containers or volumes. The existing profile was left running.

The [scratch build procedure](s10-compose-readiness-2026-12-14.md#native-arm64-rerun)
used a clean archive at the tested revision. Go 1.27.3 on macOS ARM64
built the three Linux ARM64 executables with cached modules and module
fetching disabled. Their hashes matched the files extracted from the
resulting image. Image assembly used the final scratch stage with
networking disabled. This run pulled the [reviewed Go image](../control-plane-compose.md#image-build)
to supply the public CA bundle. Its file SHA-256 matched the earlier
`e9c7b63ee2623386e9b0a3ee32f499d01a8ea23dc83b8383ddff9f8e749543b7`.
The PostgreSQL image matched the [ARM64 inventory](rel12-compose-postgres-2026-12-14.md).

## Results

Python 3.12.13 passed all 22 driver tests. The driver SHA-256 was
`9ea48a6bb29ed98107f4d51b67498764cb01ed1ae157b111b0e8555f4d857b43`.
Read-only preflight passed. The full run used `--browser --destroy-on-success`
on loopback port 38443. Docker reported the inspected image IDs for the
executable inspection container and for both services on startup and
recreation. The initializer refused replay. Chromium 151.0.7922.34 passed
administrator setup and login. Readiness, dashboard-only certificate reload
and API session and project persistence across recreation passed.

Independent inventory found no containers, volumes or custom networks
after teardown. Colima issued a disk unlock warning during deletion.
The profile, VM directory, data disk directory and Docker context were
absent afterward. The private state, temporary source and build files
were removed.

The [AMD64 run](s10-amd64-compose-2026-12-14.md) predates the new image
ID checks. [INS-12](../security/findings-register.md#ins-12) remains
open for the historical emulated crashes. This development run does not
qualify release signing, a runtime node or a beta OS and kernel pair.
