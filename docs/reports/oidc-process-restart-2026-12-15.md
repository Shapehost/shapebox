# OIDC callback across control-plane restart, 15 December 2026

**Five runs passed.** The [Linux integration test](../../internal/httpapi/oidc_restart_linux_integration_test.go)
at `9057cf3fcfec8d2e0eb68f7893ee7d236c79741d` used two separate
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

The database guard and existing HTTP binding and replay test each passed
five times as well. There were no skips. Integration vet passed for Linux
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
| control-plane | `b60614948490df09e3a3f192038b30b79a50b8498e6ce37477508973acf7629c` |
| http.test | `39f537adeb5a53a3a40794baa54ece2f00ce4b997faf9a6d4686407b2de48b02` |

On Linux, use a fresh, disposable loopback PostgreSQL database named
`shapebox_test`. Set `SHAPEBOX_TEST_DATABASE_URL` to its URL. The
test creates and drops its own schema. Confirm an explicit PASS for
each repetition. A skipped opt-in test supplies no evidence.

```sh
(
  set -eu
  work=$(mktemp -d)
  trap 'rm -f "$work/control-plane" "$work/http.test" && rmdir "$work"' EXIT
  export CGO_ENABLED=0 GOMAXPROCS=2
  go build -trimpath -o "$work/control-plane" ./cmd/control-plane
  go test -tags integration -trimpath -c -o "$work/http.test" ./internal/httpapi
  export SHAPEBOX_TEST_OIDC_CONTROL_PLANE="$work/control-plane"
  "$work/http.test" -test.v -test.count=5 -test.timeout=120s \
    -test.run='^TestOIDC(PendingProcessRestart|BrowserDatabaseGuard|HTTPBrowserBindingReplayAndLocalFallback)$'
)
```

This closes the pending-flow process restart check only. Organizational
provider behavior, MFA claims, logout and disablement policy, browser
interaction during restart and installed service management remain separate.
