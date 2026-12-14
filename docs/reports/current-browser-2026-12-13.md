# Dashboard browser acceptance, 13 December 2026

**All four opt-in browser fixtures passed** against the Go HTTP API and a disposable PostgreSQL database. These checks cover local authentication, session revocation, idle policy and the snapshot recovery dashboard. No machine ran or resumed during this test.

## Tested build and environment

The source archive came from `33816106943d793c8a633e9948ff77318dec9f99`, with the same Git tree as [main at eb20ab604](https://github.com/Shapehost/shapebox/commit/eb20ab6049cd81239ccfb30542890b2256d7885f). This excludes subsequent changes. Colima ran Linux ARM64 containers with Go 1.27.3, PostgreSQL 16.16, Node 24.18.1, Playwright 1.62.1 and Chromium 151.0.7922.34.

| Fixture | Time | Observed behavior |
| --- | ---: | --- |
| [Idle](../../internal/httpapi/idle_browser_integration_test.go) | 4.77 s | Saved a 60-second idle limit and 120-second maximum interval. Both deadlines appeared. Acquired, renewed and released one keepalive. Terminal requests for user-suspended and maximum-runtime machines each returned HTTP 409 with `resume_required`. The dashboard explained the refusal. The server confirmed the policy, released lease, absence of refused terminals and session revocation. |
| [Account recovery](../../internal/httpapi/account_recovery_browser_integration_test.go) | 2.52 s | Changed the password on a mobile viewport and checked both existing sessions became unauthorized. Signed in with the new password, then used the local CLI to recover the account. Each superseded password failed, and the recovered password worked. The other user's session and memberships survived. The server counted one self-service and one administrator audit event. |
| [OIDC](../../internal/httpapi/oidc_browser_integration_test.go) | 1.57 s | Followed the redirect to the local TLS issuer, consented, returned to the dashboard with the bound identity and checked the session switched from HTTP 200 to 401 on logout. The issuer checked the PKCE verifier and signed the ID token. |
| [Snapshot recovery](../../internal/httpapi/snapshot_recovery_browser_integration_test.go) | 4.66 s | Compared CLI JSON with the API, checked human-readable output and desktop/mobile rendering. Retried cancellation after losing its first reply. Stale delete and cancel requests returned HTTP 409. Project switching and membership revocation cleared stale rows. Viewer and foreign accounts received HTTP 403. |

All four server receipts reported `completed`, `credential_cleanup_completed` and `schema_cleanup_completed` as true. The times are per-test durations from the Go runner. They do not measure production latency.

## Method and limits

Built the CLI with `go build -o shapebox ./cmd/shapebox` and the test runner with `go test -tags integration -c -o httpapi.test ./internal/httpapi`. Each fixture used a private directory, a scratch database schema and loopback TLS. The browser read the fixture handoff while the Go test was running and returned its completion receipt before the test exited. Running the Go tests without a browser driver does not reproduce this acceptance run.

The [snapshot driver](../../scripts/lab/snapshot_recovery_browser.mjs) used the built CLI and validated the CLI certificate authority. Its browser context ignored certificate errors. Temporary Playwright automation drove the other three fixtures using a certificate exception scoped to the test public key. Mobile checks used a 390 by 844 CSS pixel viewport in Chromium. Private handoffs, screenshots and credentials are excluded from this report.

The idle and snapshot fixtures used synthetic machine observations and seeded recovery records. Live wake, guest state, real snapshot transfer, off-host durability, production browser certificate trust, an external identity provider and physical mobile devices remain outside this evidence.
