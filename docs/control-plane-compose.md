# Development control-plane container and Compose

Development Compose passed on native [AMD64](reports/s10-amd64-compose-2026-12-14.md)
and [ARM64](reports/s10-compose-arm64-2026-12-14.md). Both targets passed
[administrator form entry](reports/s10-browser-compose-2026-12-14.md),
[certificate reload](reports/s10-dashboard-renewal-2026-12-14.md) and
session and project persistence across service recreation.
The [original validation](reports/m1-control-plane-compose-2026-11-14.md)
used a cookie handoff. Production trust and high availability
remain unqualified. The [beta distribution](supported-versions.md#beta-release-policy) ships the control plane and node agent together in a signed archive. Compose remains development-only.

The bundle runs the explicitly selected native-target control plane as UID/GID 61003 using the scratch image's control-plane and shapebox executables. PostgreSQL 16 has no host-published port and is reachable only through the internal backend network. Only the control plane also joins a normal frontend bridge so Docker can publish its loopback HTTPS port; this provides ordinary development control-plane outbound networking and is not full network isolation. The dashboard listens on 0.0.0.0:8443 inside its container while Compose publishes only 127.0.0.1:8443, with external origin `https://localhost:8443`.

An explicit one-shot initializer creates random credentials and development TLS material in newly owned named-volume storage. Existing files, foreign ownership or incomplete initialization must fail closed rather than silently replacing credentials or adopting an installation. The initializer must not recursively chown a host directory. Configuration and database credentials retain the existing effective-user ownership and private-mode checks; containerization does not relax `config.ReadSecret`.

The application mounts its protected configuration read-only. PostgreSQL receives only its password input and data volume, not the application's TLS private keys or issuer material. A password file is the secret source; plaintext passwords must not appear in Compose YAML, configured container environment values, logs or command arguments. The official PostgreSQL entrypoint internally reads the `_FILE` input into its process environment; this is not a claim that the password never exists in runtime process memory or environment. PostgreSQL's `_FILE` variable may identify the file path, not contain its value.

Development TLS trust export is explicit and contains only a certificate. The private key remains in its protected volume. Creating a certificate or publishing a loopback port does not establish browser trust; actual TLS/browser verification is an acceptance gate. No default administrator or reusable bootstrap credential is shipped. Initial administrator setup requires an explicit protected single-use bootstrap operation.

## Acceptance gates

The opt-in [reusable acceptance driver](compose-acceptance-driver.md) automates
the native architecture, API, restart/session persistence and scoped shutdown
checks using a new private project. Use `--browser` for administrator forms. Node acceptance is separate.

- Build the image from the approved artifact/source inputs; verify nonroot UID61003, executable identities, readonly root filesystem where supported, bounded temporary storage and no unnecessary capabilities.
- Validate Compose interpolation/configuration without leaking credentials. PostgreSQL must have no published host port; the dashboard binding must remain literal127.0.0.1.
- Initialize fresh owned volumes, verify private ownership/modes and refuse foreign/nonempty/partial state without overwriting it. Test restart/replay policy explicitly.
- Start PostgreSQL and the application, run actual migrations, perform protected bootstrap and verify real HTTPS login/project state. Restart services and verify persistent state; no implicit administrator recreation.
- Verify disabled/default-off runtime, desktop, preview and publication capabilities remain unchanged. This bundle does not run a privileged host helper or expose Docker's socket.
- Verify existing account recovery with the protected container configuration where supported, without printing credentials or automatically changing schema through the recovery command.
- Demonstrate scoped teardown, clearly distinguishing stopping services while retaining named data volumes from explicit destructive removal of this deployment's volumes. Never delete unrelated images, containers, networks or volumes.

The exact development command forms below follow the initializer/image contract; they are not recorded qualification results. Container registry publication, production signing/trust, managed PostgreSQL/object storage, upgrades, rollback, uninstall/data retention policy and HA remain open M1-03 gates. OIDC and managed suspend/resume remain subsequent product capabilities; independent-host/storage and full M0–M7 are not closed by development Compose.

## Image build

From the repository root, explicitly select `SHAPEBOX_PLATFORM=linux/amd64` or `linux/arm64` to match the native Docker host CPU and the image being built. The build stage uses `BUILDPLATFORM` and produces static executables for the selected target. Cross-compilation or emulated startup does not qualify native runtime behavior.

```sh
export SHAPEBOX_PLATFORM=linux/arm64 # use linux/amd64 on a native amd64 Docker host
docker build --platform "$SHAPEBOX_PLATFORM" --file packaging/control-plane/Dockerfile --build-arg GO_IMAGE=golang@sha256:dc0963f32053e4bc451d24d87e3892d42d01021b61f093e98eb95c0352bb84b0 --build-arg REVISION="$(git rev-parse HEAD)" --tag shapebox-control-plane:dev .
```

The digest selects the reviewed multiarchitecture Go build-image index. Runtime image publication/signing is separate; the local tag is not an independently authenticated publisher identity. Set `SHAPEBOX_CONTROL_PLANE_IMAGE` to the image produced and inspected for this deployment. Initialize, bootstrap and control-plane services require the same explicit `SHAPEBOX_PLATFORM`; PostgreSQL uses its reviewed image's native supported architecture. Native qualification is recorded separately per target.

## Explicit development workflow

Use a unique Compose project name for this installation, an independently verified control-plane image, and a reviewed PostgreSQL 16 image pinned with `@sha256:`. Image variables contain identifiers, never passwords. Run from the trusted checkout:

```sh
export COMPOSE_PROJECT_NAME=shapebox-dev
export SHAPEBOX_CONTROL_PLANE_IMAGE=YOUR_VERIFIED_CONTROL_PLANE_IMAGE
export SHAPEBOX_POSTGRES_IMAGE=YOUR_REVIEWED_POSTGRES16_IMAGE_AT_SHA256
export SHAPEBOX_HTTPS_PORT=8443
docker compose -f packaging/compose.yaml config --quiet
docker compose -f packaging/compose.yaml --profile tools run --rm --no-deps initialize
docker compose -f packaging/compose.yaml up -d postgres control-plane
docker compose -f packaging/compose.yaml --profile tools run --rm bootstrap
```

Initialization runs only when explicitly requested and refuses either nonempty volume. If the initializer observes cancellation during ownership transfer or directory sync, it attempts to restore the original owners and modes and remove its own entries while holding both locks. A process kill or storage failure can leave partial state. Preserve any remaining files for review. It must not be rerun to reset passwords or repair partial state. The root initializer has only CHOWN beyond its dropped capability set, no network, and access only to its two named volumes. The application runs with no capabilities and read-only root/config mounts. The explicit bootstrap service mounts configuration writable solely for its protected bootstrap output; it creates no default account.

Retrieve the public certificate and single-use token into an already-created private host directory using `docker compose cp`, not stdout:

```sh
umask 077
mkdir /ABSOLUTE/PRIVATE/shapebox-setup
docker compose -f packaging/compose.yaml cp control-plane:/run/shapebox/tls.crt /ABSOLUTE/PRIVATE/shapebox-setup/tls.crt
docker compose -f packaging/compose.yaml cp control-plane:/run/shapebox/bootstrap/token /ABSOLUTE/PRIVATE/shapebox-setup/bootstrap-token
chmod 600 /ABSOLUTE/PRIVATE/shapebox-setup/bootstrap-token
```

Verify and explicitly trust the development certificate for the intended local test context before opening `https://localhost:8443/setup` (substitute the selected port). Enter the token privately through the setup form. Do not log, screenshot or commit it. Delete the local token copy after successful redemption; the protected volume copy remains governed by bootstrap replay/expiry rules. Exporting a certificate is not itself browser trust verification.

`docker compose -f packaging/compose.yaml down` stops this project while retaining named data volumes. Adding `--volumes` is destructive and removes this project's database/configuration/secret volumes; use it only for an explicitly disposable installation after verifying the project identity and required data retention. No generic Docker prune or host directory chown is part of this procedure.

The YAML limits the control plane and PostgreSQL to 512 MiB and one CPU each.
The native AMD64 and ARM64 runs verified those limits, loopback HTTPS
publishing, initialization and API authentication. A separate AMD64
[R8 Compose check](reports/s10-amd64-compose-2026-12-14.md) found no legacy
names in the rendered configuration or logs. It confirmed the database
and user were both `shapebox`, received HTTP 200 from `/healthz` and left
no project containers, networks or volumes after teardown. These results
cover the tested development images only. The workflow publishes no images.

## Development Go memory targets

The control plane sets `GOMEMLIMIT=192MiB` and `GOMAXPROCS=1` inside its unchanged 512 MiB container cap. Bootstrap uses 96 MiB inside 256 MiB; initialization uses 64 MiB inside 128 MiB, both with `GOMAXPROCS=1`. These are Go garbage-collection targets, not hard memory limits or guarantees about RSS/emulation overhead. Docker hard limits remain the enforcement boundary. Password hashing retains its existing Argon2 profile, including 19,456 KiB memory. Actual browser/login repetition and memory observations must qualify this development configuration, especially under amd64 emulation.

## Fresh development keys and certificate lifetime

Fresh initialization creates a private node certificate authority and a separate execution signing key, as well as the dashboard development TLS key/certificate. These distinct keys are generated separately and remain in the protected configuration volume; never export private keys through the certificate/token retrieval procedure. Development TLS certificates last 30 days and are not automatically rotated. Initialization refuses existing volumes, so it is not a key-rotation or certificate-renewal command. Production trust distribution, expiry handling and reviewed rotation remain separate deployment requirements.

## Renew the localhost development certificate

Use an image containing the renewal command and the same Compose project, environment and initialized configuration volume. This explicit action replaces the 30-day development certificate with a new certificate for the existing key. It leaves the database credentials, node authority and execution signer unchanged. Back up the volume before maintenance.

```sh
docker compose -f packaging/compose.yaml --profile tools run --rm --no-deps renew-tls
docker compose -f packaging/compose.yaml cp control-plane:/run/shapebox/tls.crt /ABSOLUTE/PRIVATE/shapebox-setup/renewed.crt
```

Verify the new certificate through the trusted local Docker host and refresh the development client's trust. Restart the control plane with `docker compose -f packaging/compose.yaml restart --no-deps control-plane`. Verify HTTPS with the renewed certificate before removing the old trust entry. A failed renewal requires inspecting the existing volume and certificate pair. Do not initialize the volumes again.

The [ARM64](reports/s10-dashboard-renewal-2026-12-14.md) and
[AMD64](reports/s10-amd64-compose-2026-12-14.md) drills verified the
renewed certificate after restarting only the dashboard and again after
recreating both services on retained volumes.
