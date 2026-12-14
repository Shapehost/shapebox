# Repeatable OIDC dashboard acceptance, 14 December 2026

The [Playwright driver](../../scripts/lab/oidc_browser.mjs) reproduced the
[earlier browser test](current-browser-2026-12-13.md) twice against
[TestOIDCBrowserFixture](../../internal/httpapi/oidc_browser_integration_test.go).
The Go test took 1.92 and 1.73 seconds including setup and cleanup.
The local Linux ARM64 containers shared a loopback-only network namespace.
The runs used Go 1.27.3, PostgreSQL 16.16, Node 24.18.1, Playwright 1.62.1
and Chromium. The database and private fixture directory used temporary
memory-backed storage.

- The desktop dashboard initially received HTTP 401. The organization button
  opened the local HTTPS issuer's consent page with the expected callback.
  The issuer checked the PKCE verifier and signed the ID token.
- The callback returned to the dashboard. The session endpoint returned
  HTTP 200 and both the response and dashboard identified the explicitly
  bound account despite the different email in the signed token. The seeded
  project appeared. A mobile reload preserved the account and project.
  Neither the 1280 × 900 nor the 390 × 844 viewport had horizontal overflow.
- Local sign-out returned HTTP 204. The next session request returned 401
  and the organization button reappeared with the workspace hidden.
- A separate run deliberately supplied an absent Playwright module. Go
  rejected the failed receipt in 0.62 seconds. All three runs left only
  `fixture-result.json` with both cleanup flags true. Independent database
  queries found zero remaining fixture schemas. The containers were removed.

The driver reads no password or client secret. It limits routed requests
to the two private handoff origins and scopes Chromium's certificate
exception to the fixture public key. The synthetic issuer provides no
evidence of an organizational deployment, MFA policy, provider logout,
production certificate trust or physical mobile behavior.

## Reproduction on Linux

Use a disposable PostgreSQL database named `shapebox_test` on
`127.0.0.1` and set `SHAPEBOX_TEST_DATABASE_URL` privately. Install
Playwright and matching Chromium beforehand. The five
[driver tests](../../scripts/lab/oidc_browser_test.mjs) run without either.

```sh
node --test scripts/lab/oidc_browser_test.mjs
dir=$(mktemp -d)
export SHAPEBOX_OIDC_BROWSER_DIR="$(cd "$dir" && pwd -P)"
go test -count=1 -tags integration -run '^TestOIDCBrowserFixture$' ./internal/httpapi &
fixture=$!
while kill -0 "$fixture" 2>/dev/null && ! test -f "$SHAPEBOX_OIDC_BROWSER_DIR/handoff.json"
do
  sleep 1
done
node scripts/lab/oidc_browser.mjs --handoff "$SHAPEBOX_OIDC_BROWSER_DIR/handoff.json"
wait "$fixture"
cat "$SHAPEBOX_OIDC_BROWSER_DIR/fixture-result.json"
```

Append `--playwright /absolute/path/to/playwright/index.mjs` to the driver
command for an explicit module. Require both commands to exit successfully
and `completed`, `credential_cleanup_completed` and `schema_cleanup_completed`
to be true. Never publish the handoff or credentials.
