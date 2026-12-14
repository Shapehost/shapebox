# Compose readiness before bootstrap and after recreation · 14 December 2026

The [Compose driver](../../scripts/lab/compose_acceptance.py) previously
accepted HTTP 200 or 401 from `/v1/session` as readiness. The new
[handler test](../../internal/httpapi/readiness_integration_test.go)
connected to disposable PostgreSQL 16.16 over a private Unix socket.
Each case used a fresh connection pool and HTTP handler. The connection
option applied only to the fixture session.

| PostgreSQL transaction default | Anonymous session | Readiness |
| --- | --- | --- |
| Read-only | HTTP 401 | HTTP 503, database_unavailable |
| Writable | HTTP 401 | HTTP 200, ready |

Both connections successfully answered a ping. The earlier criterion
would have let the driver proceed to bootstrap in both cases. The
[readiness probe](../../internal/auth/readiness.go) checks the recovery
state and the session's transaction mode. The driver now checks its HTTP
response at both startup points. The existing session and project
persistence checks still run after the second readiness check.

The [driver tests](../../scripts/lab/test_compose_acceptance.py) simulate
an unreachable endpoint, a temporary database outage, a successful
recovery, wrong status codes, malformed bodies, a late success and an
outage consuming the remaining timeout. The last case checks both the
curl subprocess timeout and the final sleep against the 90-second budget.

## Local verification

On macOS ARM64 all 17 Python 3.9.6 tests passed. The focused Go 1.27.3
tests passed under the race detector. The temporary database stopped and
its files were removed. The Go command requires
`SHAPEBOX_TEST_DATABASE_URL` pointing to disposable PostgreSQL.

```sh
python3 -I -B -m unittest discover -s scripts/lab -p test_compose_acceptance.py
go test -p 1 -race -v -count=1 -tags integration -timeout=5m -run '^Test(ComposeReadiness.*|Readiness.*|ReadyzFailsClosed.*|ReadyRefusesReadOnly.*)$' ./internal/httpapi ./internal/auth
```

The [earlier ARM64 Compose run](s10-compose-arm64-2026-12-14.md) predates
these checks. The local tests above used isolated fixtures. A separate native run follows.

## Native ARM64 rerun

The [new receipt](evidence/s10-compose-readiness-arm64-2026-12-14.json)
records both readiness checks, initialization replay refusal, bootstrap,
login, TLS renewal and reload, service recreation, session and project
persistence and final teardown on Colima Linux ARM64.

The first run reached renewal. The macOS system Python 3.9.6 used
LibreSSL 2.8.3 without TLS 1.3 support. Curl completed HTTPS requests,
but Python's independent peer check failed with a protocol version alert.
Python 3.12.14 with OpenSSL 3.5.8 verified the same served leaf against
the exported certificate. After verifying the project labels, container
IDs and volume and network names, the operator procedure removed only
that disposable project and its volumes.

The updated driver now refuses missing Python TLS 1.3 support before
creating state or contacting Docker. System Python reproduced this
refusal in preflight. All 18 driver tests passed under both interpreters.
With Python 3.12.14 both the local preflight and a new full run passed.
The tested driver SHA-256 was
`97251cce4811711789175e2e9c901faa0089460d8365379948d927c0b5e09284`.

The previously tested control-plane tag was absent. This offline run
used a clean archive of `7b36f8723638956605e4d67d396e07b068c0797f`.
Go 1.27.3 on macOS ARM64 built the three static Linux ARM64 binaries
with cached modules, the [Dockerfile](../../packaging/control-plane/Dockerfile)
build flags and module fetching disabled. The local Go 1.27.3 image
`sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e`
supplied only the public CA bundle. Its file SHA-256 was
`e9c7b63ee2623386e9b0a3ee32f499d01a8ea23dc83b8383ddff9f8e749543b7`.
The scratch stage copied the assembled root filesystem from a local
build context with networking disabled. This exercised the native
runtime using the updated driver. It did not repeat the reviewed
multi-stage builder or establish signed image provenance.

During both service generations the only published port was
`127.0.0.1:38443` to dashboard TCP 8443. PostgreSQL TCP 5432 remained
internal. The final inventory matched all seven original running
container ID and name pairs. Separate label checks found zero
containers, networks, volumes or inspection containers for either
project. The temporary image, private state and source archive were
removed. Native amd64, browser and node qualification remain separate.
