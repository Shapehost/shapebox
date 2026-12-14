# Mobile account recovery acceptance, 14 December 2026

Three consecutive [Go fixture](../../internal/httpapi/account_recovery_browser_integration_test.go) runs passed all ten checks with the [local Playwright driver](../../scripts/lab/account_recovery_browser.mjs). The CLI and HTTP API came from a clean archive of `b020e1c38` with the driver and shared receipt code committed in `b2236fb8c`. Tests ran on ARM64 macOS with Go 1.27.3, PostgreSQL 16.16, Node 22.22.3 and Playwright 1.62.1 with Chromium. The Go test took 3.99, 3.63 and 4.03 seconds.

This replaces the temporary account automation from the [13 December browser run](current-browser-2026-12-13.md). The fixture creates two synthetic accounts in an isolated schema and launches a loopback HTTPS dashboard. It exercises [local account recovery](../local-account-recovery.md). It does not qualify a production deployment, external identity provider, MFA, physical phone or public certificate trust.

## Results

- Each run used three separate browser contexts at 390 × 844 CSS pixels. The password fields and submit button fit the viewport without horizontal page overflow. Changing the password returned HTTP 204 and displayed the sign-out notice. Both administrator contexts then returned HTTP 401 on a fresh page load.
- The superseded password was refused. The new password opened the workspace. The built CLI recovered the same synthetic administrator, the active session ended and the intermediate password was refused. The recovered password opened the workspace. The other user remained signed in throughout both changes.
- The Go fixture independently confirmed one audit event per method, unchanged memberships and preserved access for the other account. Chromium reported no unexpected console errors.
- A fourth run supplied a nonexistent Playwright module. Both processes failed as expected, with the Go fixture rejecting the negative receipt in 2.42 seconds. All four receipts confirmed credential and schema cleanup. Independent checks found only `fixture-result.json` in each private directory and no remaining fixture schemas. The disposable cluster was stopped and removed.
- All 17 Node tests passed across the [driver](../../scripts/lab/account_recovery_browser_test.mjs), [shared receipt handling exercised by the idle driver](../../scripts/lab/idle_browser_test.mjs) and [account UI](../../internal/httpapi/account_ui_test.mjs).

## Reproduction

Use an isolated PostgreSQL database named `shapebox_test` on loopback. Privately set `SHAPEBOX_TEST_DATABASE_URL` to a PostgreSQL URL. The driver accepts only the `sslmode`, `application_name` and fixture-generated `search_path` query parameters. Install Playwright and its matching Chromium beforehand. The driver restricts page requests to the fixture origin and scopes the TLS exception to the fixture public key.

Run from the repository root in a POSIX shell. Keep the Go process alive while driving the browser. The Go fixture waits up to ten minutes.

```sh
node --test scripts/lab/account_recovery_browser_test.mjs scripts/lab/idle_browser_test.mjs internal/httpapi/account_ui_test.mjs
dir=$(mktemp -d)
dir=$(cd "$dir" && pwd -P)
go build -o "$dir/shapebox" ./cmd/shapebox
export SHAPEBOX_ACCOUNT_RECOVERY_BROWSER_DIR="$dir/fixture"
mkdir -m 700 "$SHAPEBOX_ACCOUNT_RECOVERY_BROWSER_DIR"
go test -count=1 -tags integration -run '^TestAccountRecoveryBrowserFixture$' ./internal/httpapi &
fixture=$!
while kill -0 "$fixture" 2>/dev/null && ! test -s "$dir/fixture/handoff.json"
do
  sleep 1
done
node scripts/lab/account_recovery_browser.mjs --handoff "$dir/fixture/handoff.json" --cli "$dir/shapebox"
wait "$fixture"
cat "$dir/fixture/fixture-result.json"
```

Append `--playwright /absolute/path/to/playwright/index.mjs` to the driver command for an external module location. Require successful driver and Go exits plus `completed`, `credential_cleanup_completed` and `schema_cleanup_completed` in the fixture result. Retain only the sanitized result and remove the temporary build directory.
