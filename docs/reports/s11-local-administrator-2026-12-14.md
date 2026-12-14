# S11 standalone administrator verification, 14 December 2026

The [local administrator instructions](../operator/authentication-policy.md#first-administrator-with-local-sign-in)
apply to an independent installation without a shared login provider.
No sign-in requirements or deployment defaults changed.

The [integration fixture](../../cmd/shapebox/standalone_admin_integration_test.go)
used a fresh PostgreSQL 16.16 cluster on a private Unix socket, separate
migration and runtime roles, and an HTTPS test server on loopback. The real
configuration loader accepted a TLS profile without `oidc`,
`authentication_policy` or `preview`. The CLI migrated the database and
issued a protected first-administrator token. The control-plane HTTP handler
served `/setup` and returned organization sign-in disabled. Setup created a
platform administrator with previews disabled. A separate local CLI password
login listed the initial project with the owner role and signed out. The test
server, temporary PostgreSQL cluster and disposable files were removed after
verification.

The [offline tests](../../cmd/shapebox/standalone_admin_test.go) passed
with no referenced secret or certificate present. They verified redaction,
the default local profile, a local authentication-age limit and refusal of
provider-only policies without OIDC. Both Go tests passed with race detection.
All 58 [dashboard script tests](../../internal/httpapi/assets_test.mjs)
passed, including the setup and login form requests with organization
sign-in disabled.

For reproduction, the integration test needs `SHAPEBOX_TEST_DATABASE_URL`
pointing to a disposable PostgreSQL server with role and database creation
privileges as described by the [fixture](../../internal/rolesplittest/rolesplittest.go).
Check that the test actually ran.

```sh
go test -race -count=1 -tags=integration -run '^TestStandalone' -v ./cmd/shapebox
node --test internal/httpapi/assets_test.mjs
```

The test server supplied TLS. The installed service unit, deployment
certificate, real browser and any external identity provider were outside
this test. These results grant no MFA or installed qualification credit.

[Follow-up Chromium verification](s11-local-https-browser-2026-12-14.md)
combines the loopback HTTPS handler and the shipped dashboard with two
independent local sessions. It also checks the CLI after a password change.
