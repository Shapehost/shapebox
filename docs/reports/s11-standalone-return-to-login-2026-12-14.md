# S11 returning to local sign-in after setup · 14 December 2026

The [dashboard](../../internal/httpapi/assets.go) originally kept the setup
form active for the lifetime of the page. A successful password change after
first setup sent the administrator back to **Create workspace** with the
one-time token and project still required. A regression test reproduced the
wrong button text before the fix.

The dashboard now switches to normal sign-in when a workspace opens. It
clears and hides the setup fields, removes their required flags, restores
current-password autofill and checks whether organization sign-in is
available. A failed setup stays on the form for corrections. The
[operator guide](../operator/authentication-policy.md#first-administrator-with-local-sign-in)
also points to the direct login page and the existing recovery procedure.

## Local verification

The [Node fixture](../../internal/httpapi/assets_test.mjs) uses a simulated
DOM and HTTP responses. The shipped password form ran in the same context
as the dashboard. Each successful case submitted only email and password
to the login endpoint and reopened the workspace without repeating setup.

| Starting point | Result |
| --- | --- |
| First setup followed by password change | Normal sign-in with the new password |
| First project load returned HTTP 401 after setup | Normal sign-in |
| An already signed-in user opened the setup URL and later signed out | Normal sign-in |
| Initial setup returned HTTP 400 | Setup fields remained available |

Node 22.22.3 passed all 240 dashboard and adapter tests. Go 1.27.3 passed
the HTTP package under the race detector. Both standalone Go tests ran
without skips on macOS ARM64 using a private PostgreSQL 16.16 Unix socket.
The [standalone integration fixture](../../cmd/shapebox/standalone_admin_integration_test.go)
checks real local setup and login independently of the simulated UI.
It needs SHAPEBOX_TEST_DATABASE_URL in postgres:// URL form and a disposable
server with database and role creation privileges. The temporary server
stopped and its directory was removed.

```sh
node --test internal/httpapi/*test.mjs scripts/lab/persistent_workflow_browser_signals_test.mjs
go test -p 1 -race -count=1 ./internal/httpapi
go test -p 1 -race -count=1 -tags integration -v -run '^TestStandalone' ./cmd/shapebox
```

The tests above used no browser. The following regression exercises the
rendered dashboard separately.

## Chromium regression

[The browser test](../../scripts/lab/standalone_login_browser_test.mjs)
ran with Playwright 1.62.1 and Chromium 151.0.7922.34 on macOS ARM64.
It loaded the dashboard HTML, CSS, JavaScript and vendor assets directly
from this checkout. Playwright fulfilled the requests in memory, using
synthetic inputs with organization sign-in disabled. The test closed
Chromium after the run.

An initial HTTP 400 kept the setup form available. Corrected setup opened
the first project. The administrator changed the password and returned to
`/login` without a document reload. The browser displayed **Sign in**, had
current-password autofill enabled, and no longer required a token or project.
The password fields were empty. The next submission sent only email and
the replacement password to the local login endpoint. The original project
reappeared. The test observed one document load, no unexpected requests
and no page errors.

The same test against the earlier dashboard source from `696e13501`
reproduced **Create workspace** in place of **Sign in**. It passed with
the fix from `ebff42986`. The [repository Node runner](../../scripts/ci/node-tests.sh)
also passed all 315 tests in 21 files with zero skips, using the locally
installed Playwright module and three parallel jobs.

```sh
node --test scripts/lab/standalone_login_browser_test.mjs
```

This verifies the browser flow against synthetic responses. Live deployment,
provider integration and MFA remain outside its scope.
