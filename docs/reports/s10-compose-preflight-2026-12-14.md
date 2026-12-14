# S10 local Docker prerequisites · 14 December 2026

The [read-only preflight](../compose-acceptance-driver.md#read-only-local-preflight)
passed against the freshly built ARM64 control-plane image after an earlier
check correctly refused the absent development tag. The Colima context used a
local Unix socket. The client was Docker 29.4.2 with Compose 5.1.3. The running
Linux engine reported Docker 29.2.1 on aarch64. This host can provide ARM64
evidence. Native amd64 requires a separate target.

- Local PostgreSQL 16.16 for Linux ARM64 matched the [earlier receipt](evidence/current-compose-2026-12-13/acceptance.json)
  at `postgres@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a`.
- The documented `shapebox-control-plane:dev` tag and both prior ARM64 image
  IDs were absent. Filtering local images by the [Dockerfile](../../packaging/control-plane/Dockerfile)
  title initially returned no control-plane image.
- The [reviewed builder](../control-plane-compose.md#image-build) index
  `sha256:dc0963f32053e4bc451d24d87e3892d42d01021b61f093e98eb95c0352bb84b0`
  was absent from the daemon image store. The cached Go 1.27.3 tag resolved
  to a different digest. BuildKit retained the reviewed layers separately
  and the concurrent native build succeeded.
- Separate `docker compose --profile tools config --quiet` validation of
  [the bundle](../../packaging/compose.yaml) passed using the development tag
  as a placeholder, the local PostgreSQL digest, Linux ARM64 and port 38443.
  This check neither loaded the missing image nor reserved a port.

All 13 Python 3.9.6 [driver tests](../../scripts/lab/test_compose_acceptance.py)
passed with `python3 -B -m unittest discover -s scripts/lab -p test_compose_acceptance.py`.
The simulated successful preflight asserts the exact read-only command list,
no state directory and `accepted` false. Negative cases cover remote contexts,
missing images, architecture, PostgreSQL version, revision and conflicting flags.

## Native ARM64 preflight result

The fresh image for revision `dc085d85e3f5fce4ef3fc198356eed690594f28d`
passed the real local metadata and Compose tools configuration checks.
The [driver](../../scripts/lab/compose_acceptance.py) reported
`stage=preflight_only`, `preflight_passed=true` and `accepted=false`.

- Control plane `sha256:e67740cf1495216229c0755324b24f189dac2432ae03c8c5510d02aa89a3fb0d`
- Compose SHA-256 `3cea23e354e2c721b3be75450cc7424f59aaeebc74337d0ab298457b72c911a5`
- PostgreSQL digest as above, port 38443 used for interpolation only

The preflight itself pulled and built no images, changed no Docker settings
and created no containers, networks or volumes. The [renewal and recreation
drill](s10-compose-tls-reload-2026-12-14.md) passed in a [separate ARM64 run](s10-compose-arm64-2026-12-14.md).
