# OIDC callback across control-plane restart, 15 December 2026

**Five runs passed.** The [Linux integration test](../../internal/httpapi/oidc_restart_linux_integration_test.go)
at `f9838aeb7a4447ec308840106e1691a7868daf24` used two separate
control-plane processes per run with the same configuration, database
and loopback HTTPS address. A synthetic TLS issuer stayed available.
The test drove HTTP directly under normal login limits.

1. The first process completed one login and left zero pending flows.
   A second login reached issuer consent. The client held the callback,
   with one outstanding flow in PostgreSQL and one total token exchange.
2. The test sent SIGKILL to its first child and waited for confirmed
   signal exit. The pending flow survived both that exit and the
   replacement's startup. The replacement rejected the previously
   consumed callback without contacting the token endpoint.
3. The pending callback returned HTTP 303 to the dashboard. The issuer
   verified PKCE. The replacement accepted the signed ID token and
   returned a session for the explicitly bound user despite the issuer's
   different email. The database had zero pending flows.
4. Replaying the same callback with the original browser cookie returned
   HTTP 303 to the login error page without setting cookies. The token
   endpoint count stayed at two. The replacement exited cleanly on SIGTERM.

Both database guards and the HTTP binding and replay test each passed
five times as well. A separate restart run passed with conflicting
`PGUSER`, `PGDATABASE`, `PGHOST`, `PGPORT`, `PGSERVICE` and `PGOPTIONS`
in the parent environment. All runs used the explicit loopback port 55439.
The fixture clears ambient PostgreSQL settings before parsing the URL and
checks the target again after adding the schema for the child process.
There were no skips. Integration vet passed for Linux
ARM64 and AMD64. Execution used Go 1.27.3 Linux ARM64 static binaries
without race instrumentation. An initial fixture attempt used a password
generator for the bootstrap token and failed before starting either
process. Switching to `auth.GenerateToken` fixed the fixture.

## Environment and reproduction

The disposable PostgreSQL 16.16 container had two CPUs, 1280 MiB of
memory, no capabilities, no host mounts, a read-only root and loopback
only. A private tmpfs held PostgreSQL data and test files. The check
found zero remaining HTTP fixture schemas before stopping PostgreSQL.
The container and local build outputs were removed.

| Binary | SHA-256 |
| --- | --- |
| control-plane | `ff77c0c3425876994b48fc2140002e1e5760fc752b5b0d7f20b2761320c0721b` |
| http.test | `a278a5212b8dec771c63a79a2d86798736f192bb7504c40b1328f51de03cd116` |

On Linux, use a fresh, disposable loopback PostgreSQL database named
`shapebox_test`. Set `SHAPEBOX_TEST_DATABASE_URL` to its URL with explicit user, literal
`127.0.0.1` or `[::1]`, port and database. The only optional query is
`sslmode=disable`. The test creates and drops its own schema. Confirm an explicit PASS for
each repetition. A skipped opt-in test supplies no evidence. Give each
repetition its own timeout. Run the entire drill inside a disposable
environment and remove it even on timeout, since a forced test exit can
skip cleanup of children, credentials and database schemas.

```sh
(
  set -eu
  work=$(mktemp -d)
  trap 'rm -f "$work/control-plane" "$work/http.test" && rmdir "$work"' EXIT
  export CGO_ENABLED=0 GOMAXPROCS=2
  go build -trimpath -o "$work/control-plane" ./cmd/control-plane
  go test -tags integration -trimpath -c -o "$work/http.test" ./internal/httpapi
  export SHAPEBOX_TEST_OIDC_CONTROL_PLANE="$work/control-plane"
  for attempt in 1 2 3 4 5; do
    "$work/http.test" -test.v -test.count=1 -test.timeout=120s \
      -test.run='^TestOIDC(RestartDatabaseGuard|PendingProcessRestart|BrowserDatabaseGuard|HTTPBrowserBindingReplayAndLocalFallback)$'
  done
)
```

This closes the pending-flow process restart check only. Organizational
provider behavior, MFA claims, logout and disablement policy, browser
interaction during restart and installed service management remain separate.
