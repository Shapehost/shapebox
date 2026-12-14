# S11 local administrator in Chromium over HTTPS · 14 December 2026

The [administrator fixture](../../cmd/shapebox/standalone_admin_integration_test.go)
and [Chromium flow](../../cmd/shapebox/testdata/standalone_admin.mjs)
now run together. The test serves the shipped dashboard through the
control-plane handler on loopback HTTPS. It uses real local sign-in and
a fresh split-role PostgreSQL database. The test intercepts requests to
reject any other origin. It supplies no synthetic HTTP responses.

## Session and role matrix

| Starting state | Action | Observed result |
| --- | --- | --- |
| New database | Migrate and issue a one-time setup token using the CLI | The local-only profile loaded with no shared identity provider, preview or provider claim policy. |
| First Chromium context | Submit setup through the dashboard | HTTP 200. The administrator sees the first project as owner and an empty host inventory. |
| Independent second context | Sign in with the local password | HTTP 200. The same project and administrator inventory appear. |
| First context | Change the password | HTTP 204. The dashboard returns to local sign-in and clears the setup and password fields. |
| Second context still displaying the inventory | Refresh hosts | HTTP 401. The page returns to sign-in, hides the administrator panel and clears the project list. |
| First context | Sign in with the replacement password and sign out | The owner project and host inventory return. Logout returns HTTP 204 and the next session check returns HTTP 401. |
| Separate CLI state directory | Sign in with the replacement password | The CLI lists the same project with the owner role and signs out. |

The initial test handler lacked the host inventory store and returned HTTP
404. The fixture now supplies the database-backed store without an issuer.
No host enrollment or deployment occurs. A second full document load
immediately after the first also produced HTTP 429 on the session check.
The original browser test allowed four seconds before the second login page and
before logout navigation, based on the [default request budget](../operator/request-limits.md)
of 20 requests per second and roughly 70 requests per dashboard load.
This sequence does not prove that simultaneous cold page loads will fit
the default budget. No rate limit or authentication policy changed.

## Reproduction

Use an isolated PostgreSQL administrator URL in `postgres://` form for
`SHAPEBOX_TEST_DATABASE_URL`. The [role fixture](../../internal/rolesplittest/rolesplittest.go)
creates and removes its own database and roles. Install Node, Playwright
and its Chromium build. If the Playwright module is outside normal
resolution, set `SHAPEBOX_PLAYWRIGHT_MODULE` to its absolute entry point.
The browser case is opt-in. Check verbose output for skipped tests.

```sh
SHAPEBOX_STANDALONE_BROWSER=1 go test -p 1 -race -v -count=3 \
  -tags integration -timeout=5m -run '^TestStandalone' ./cmd/shapebox
go vet -p 1 -tags integration ./cmd/shapebox
```

A clean export of `3b4de3906` with the fixture from `32df7f9ad` passed
three runs of all three standalone tests and integration vet on macOS
ARM64. Tools were Go 1.27.3, Node 22.22.3, Playwright 1.62.1, Chromium
151.0.7922.34 and PostgreSQL 16.16. No fixture roles or databases remained
at shutdown. Chromium and the temporary PostgreSQL cluster were closed.

The browser trusts the test server's public key for this run. The server
uses a test certificate. [Installed TLS, external identity and MFA](../operator/authentication-policy.md)
still require separate evidence.

## Deferred desktop loading

At `ea5033512` the [desktop panel](../../internal/httpapi/desktop_ui.js)
loads noVNC when the user connects. It waits for the module before
creating a session or requesting a short-lived ticket and checks that
the panel is still current. The browser test now refuses noVNC requests
throughout standalone administration and has no four-second waits.

On the same local setup the earlier eager load failed the revised
browser test. The changed fixture and viewer passed all three standalone
tests three times under race detection. The browser case took 2.58,
2.49 and 2.34 seconds. The [asset crawl](../../internal/httpapi/login_page_limits_test.go)
counted 18 requests on cold sign-in and 70 with the deferred viewer.
The full graph still runs through the database and burst checks.
All 110 HTTP package cases passed under race detection without skips.
All 36 desktop UI tests passed, including disposal during import and
a failed module load. This is a local sequential test with independent
contexts. It does not measure concurrent deployment capacity.
