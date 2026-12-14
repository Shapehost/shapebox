# Repeatable idle dashboard acceptance, 14 December 2026

Three consecutive runs of [TestIdleBrowserFixture](../../internal/httpapi/idle_browser_integration_test.go) passed with the [Playwright driver](../../scripts/lab/idle_browser.mjs). The clean source archive was `eca635f7e18e3a57ac6e394b1538d6858a346112`. The native ARM64 macOS environment used Go 1.27.3, PostgreSQL 16.16, Node 22.22.3 and Playwright 1.62.1 with Chromium. The Go test took 2.61, 2.24 and 2.24 seconds. These durations include fixture setup and cleanup.

This makes the [earlier temporary browser automation](current-browser-2026-12-13.md) repeatable for the idle fixture. The dashboard, HTTP API, login and database are real. Machine observations are synthetic. These results do not establish installed guest wake, suspension timing, physical mobile behavior or production certificate trust.

## Observations

- Each run saved a 60-second idle limit and 120-second maximum runtime. Both displayed deadlines matched the corresponding API timestamps formatted by the browser at 1440 × 900 and 390 × 844. Neither viewport had page-wide horizontal overflow.
- The mobile dashboard acquired one keepalive, extended its expiration and released the same lease. The fixture found exactly one lease with none outstanding.
- Opening a new shell for each of the two suspended machines returned HTTP 409 with `resume_required`. The dashboard explained the refusal. No terminal sessions were created for either machine.
- Signing out returned HTTP 204 and the next session check returned 401. The database confirmed all sessions revoked. All nine browser checks passed and only `fixture-result.json` remained in each handoff directory. An independent database query found no additional schemas after each run.
- A separate run deliberately supplied a nonexistent Playwright module. The driver returned a failed receipt. Go rejected the run in 0.90 seconds and recorded `completed=false` with both credential and schema cleanup confirmed. Six [Node tests](../../scripts/lab/idle_browser_test.mjs) passed, including browser cleanup failure and receipt collision cases.

## Reproduction

Use an isolated loopback PostgreSQL database named `shapebox_test`. Set `SHAPEBOX_TEST_DATABASE_URL` privately before running. Install Playwright and its matching Chromium beforehand. The driver limits HTTP requests to the fixture origin and scopes the Chromium certificate exception to the public key in the private fixture certificate.

From the repository root in a POSIX shell, run the following commands. The Go process must stay running while the driver uses the handoff. Its deadline is ten minutes.

```sh
node --test scripts/lab/idle_browser_test.mjs
dir=$(mktemp -d)
export SHAPEBOX_IDLE_BROWSER_DIR="$(cd "$dir" && pwd -P)"
go test -count=1 -tags integration -run '^TestIdleBrowserFixture$' ./internal/httpapi &
fixture=$!
while kill -0 "$fixture" 2>/dev/null && ! test -f "$SHAPEBOX_IDLE_BROWSER_DIR/handoff.json"
do
  sleep 1
done
node scripts/lab/idle_browser.mjs --handoff "$SHAPEBOX_IDLE_BROWSER_DIR/handoff.json"
wait "$fixture"
cat "$SHAPEBOX_IDLE_BROWSER_DIR/fixture-result.json"
```

If Playwright is installed outside Node's module search path, append `--playwright /absolute/path/to/playwright/index.mjs` to the driver command. Require both successful exits and the fixture receipt confirming completion, credential cleanup and schema cleanup. Retain only the sanitized fixture result. The driver never prints private handoff contents or browser exception details.
