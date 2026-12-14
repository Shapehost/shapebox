# Native development Compose acceptance driver

`scripts/lab/compose_acceptance.py` checks the development deployment API,
TLS renewal and restart persistence. It creates a random fresh
Compose project and refuses existing labelled resources and conflicting unlabelled
volume/network names. It never adopts a deployment or runs Docker prune.

## Read-only local preflight

Use Python with TLS 1.3 support for both preflight and full acceptance.
The dashboard requires TLS 1.3, and the served certificate check uses
Python's SSL library independently of curl. Check with
`python3 -c 'import ssl; print(ssl.OPENSSL_VERSION, ssl.HAS_TLSv1_3)'`.
If the result ends in `False`, select a Python build that supports TLS 1.3.

Use a Docker context with a local Unix socket to check the engine architecture,
local Linux image metadata, PostgreSQL 16, the control-plane revision label
and Compose configuration including the tools profile.

```sh
python3 scripts/lab/compose_acceptance.py --preflight-only \
  --docker-context YOUR_LOCAL_CONTEXT \
  --image YOUR_REVIEWED_LOCAL_IMAGE \
  --postgres-image postgres@sha256:YOUR_REVIEWED_DIGEST \
  --revision EXPECTED_40_CHARACTER_REVISION_LABEL \
  --port 18443
```

This mode rejects `--state-dir` and `--destroy-on-success`. It creates no project
resources or state directory. A successful result prints `preflight_passed` as
true and `accepted` as false. The port is an interpolation input only. ELF
extraction, port binding, startup, certificate renewal and persistence require
the full acceptance run.

## Full acceptance

Supply an explicit Docker context, an already-local reviewed control-plane image,
an already-local digest-pinned PostgreSQL16 image, the expected image revision
label, an available nonprivileged loopback port, and a new state directory beneath
an existing private directory owned by the operator. Images are pinned to their
inspected immutable IDs before Compose runs; no image pull or build is performed.

```sh
python3 scripts/lab/compose_acceptance.py \
  --docker-context YOUR_LOCAL_CONTEXT \
  --image YOUR_REVIEWED_LOCAL_IMAGE \
  --postgres-image postgres@sha256:YOUR_REVIEWED_DIGEST \
  --revision EXPECTED_40_CHARACTER_REVISION_LABEL \
  --state-dir /ABSOLUTE/PRIVATE/PARENT/new-compose-run \
  --port 18443
```

The state directory contains credentials, cookies and private HTTP bodies. Do not
publish it, print its files or commit it. Only the allowlisted `result.json` is
intended for review after inspection. Curl ignores ambient `.curlrc` and proxies,
uses the exported development certificate, and sends secrets through protected files rather
than command arguments. The initializer and bootstrap generate new credentials;
no existing account is used. No private TLS key is exported.

The driver uses the Docker engine's reported architecture for both
`DOCKER_DEFAULT_PLATFORM` and `SHAPEBOX_PLATFORM`. It discards the caller's
default platform before checking local image metadata. The full run extracts
the three Shapebox executables and verifies their ELF64 architectures. It
compares Docker's actual image IDs for the inspection container, control
plane and PostgreSQL with the inspected image IDs. It repeats the service
checks after recreation. The revision label is operator supplied. The
recorded image ID and executable hashes do not establish signed provenance.

The executable sequence initializes new volumes, requires initializer replay to
refuse existing state, starts PostgreSQL/control plane, performs HTTPS bootstrap
and login, verifies the initial project, and checks configured service limits,
unprivileged control-plane identity, readonly root, dropped capabilities, loopback
port publication and absence of a published PostgreSQL port.

Before bootstrap, after dashboard restart and after recreation, the driver waits up to 90 seconds
for HTTPS `GET /readyz` to return HTTP 200 with `{"status":"ready"}`.
Connection failures and HTTP 503 with `{"error":"database_unavailable"}`
are retried within that window. Other responses stop the run. The report
records `initial_readiness_passed` and `restart_readiness_passed` separately.
The [read-only PostgreSQL test](reports/s10-compose-readiness-2026-12-14.md)
explains why an anonymous session response cannot establish readiness.

Use an image that includes [localhost certificate renewal](control-plane-compose.md#renew-the-localhost-development-certificate).
The driver runs `renew-tls` and checks that the exported certificate changed
while the running dashboard still serves the original certificate. It rechecks
container and volume identities before restarting only the dashboard.
The [in-place restart](reports/s10-dashboard-renewal-2026-12-14.md) must
preserve both container IDs, PostgreSQL start time and volume identities.
The dashboard start time must change. The driver sets
`dashboard_only_renewal_passed` after readiness, exact leaf, session and
project checks pass. It then recreates both services on the same volumes. It records `tls_renewal_reload_passed` only after a hostname-verified
TLS connection presents the exact new certificate. The original authenticated
session and project must survive recreation. The driver checks owned volume
metadata and container identities again before final shutdown. The Compose
file hash must remain unchanged.

On success it stops this project and retains its three volumes. Add
`--destroy-on-success` only for an explicitly disposable qualification: after all
preceding checks it removes those owned volumes and verifies their absence.
Failures perform no automatic cleanup. Inspect the recorded stage and actual
Docker state; a timeout does not prove a Docker operation stopped, and a failure
after successful removal does not mean volumes remain. Preserve the evidence and
use the runbook's exact-project procedure, never rerun against partially initialized
state or apply bulk cleanup.

The baseline comparison checks only preservation of running container ID/name
pairs. Concurrent additions are reported; this is not an application health,
configuration, firewall or data-integrity audit. The driver performs no node enrollment, KVM execution, installer/upgrade/rollback qualification,
registry publication, image-signature validation or production HA acceptance.
Those remain separate M1 and product gates.

## Optional browser setup

Add `--browser` to a full run to exercise [Chromium administrator forms](reports/s10-browser-compose-2026-12-14.md).
Install Node, Playwright and its matching Chromium build first. Set
`SHAPEBOX_PLAYWRIGHT_MODULE` to the absolute entry point of a trusted local
Playwright installation if it is outside normal module resolution. The
fixture receives the setup token and generated credentials over stdin.
It trusts the exported public key for this browser process. It changes
the password, verifies that a second session loses access, signs back in
and logs out. The driver uses the replacement password for a separate
API session during restart checks. It records `browser_verified` and the
Chromium version only after browser completion. Without this option,
setup uses the API. Read-only preflight refuses the browser option.

## Focused checks

```sh
cd scripts/lab
python3 -m unittest -v test_compose_acceptance.py
```

The tests cover mismatched executable architecture, foreign/duplicate cleanup
resources, existing/private-state refusal before Docker, stopped-container
inventory, secret-free curl arguments, changed Compose-file refusal, unchanged
certificate exports and stale served certificates. The renewal tests simulate
Compose and the Python TLS connection. The [native ARM64 run](reports/s10-compose-arm64-2026-12-14.md) passed renewal and restart. The [ARM64 readiness rerun](reports/s10-compose-readiness-2026-12-14.md#native-arm64-rerun)
passed both readiness checks.

The [native AMD64 run](reports/s10-amd64-compose-2026-12-14.md) at
`fec02d807` passed with `--browser --destroy-on-success`. It verified
administrator forms in Chromium 151.0.7922.34, API login, readiness,
certificate reload and session and project persistence. The initializer
refused a second run on populated volumes. Final teardown removed all
three project volumes. The separate R8 Compose sweep used the same
images in a fresh project.

## Native results and the historical emulation failures

[INS-12](security/findings-register.md#ins-12) remains open. On the
[November ARM64 host](reports/m1-control-plane-compose-2026-11-14.md#historical-emulated-amd64-http2-failure-and-target-retry),
an AMD64 control plane crashed during HTTP/2 requests. Another build with
an ARM64 label contained AMD64 code and failed during a login probe.
The Dockerfile correction explains the mislabeled build. Neither the
correction nor the subsequent native passes establish the cause of the
crashes.

The [beta policy](supported-versions.md#beta-release-policy) covers the
signed Linux AMD64 archive and one qualified Linux distribution and kernel
pair. Compose is a development workflow. The native tests do not select a
beta host pair or establish support for emulation. Docker reports the
architecture of its engine, which may itself run in a virtual machine.
Record the physical host and guest architectures independently before
claiming native results.

A [fresh ARM64 run](reports/s10-arm64-image-identity-2026-12-14.md)
verified the platform override and container image ID checks with an
inherited AMD64 default. The earlier AMD64 receipt predates these checks.
Local fixtures reject a mismatched executable in each of the three
positions on both targets and a different image in each container role.

For a future comparison, record
the engine and emulator versions, image and executable identities,
negotiated HTTP version, exit status, OOM status and sanitized crash
signature for each attempt. Keep the two crashes distinct from the earlier
memory-limit exit.
