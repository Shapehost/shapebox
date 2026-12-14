# S20 desktop admission and closure · 14 December 2026

[Assignment](../plans/completion/delegation.md#s20) · [Earlier membership evidence](s20-membership-revocation-2026-12-14.md)

## Local result

The [desktop panel](../../internal/httpapi/desktop_ui.js) used to store the session ID before validating Android geometry. A second Connect could request a ticket for that rejected session. The panel also discarded the session on any successful HTTP response to Close access. Regression tests reproduced a retained invalid ID and a successful handoff on a malformed closure response.

Fixture correction `e9f166cba` passed the 31 pre-existing desktop tests. Application change `37fa459a4` checks the session and discovery IDs, project, machine, requested mode, version, phase, revocation state, pixel format and orientation-specific policy before retaining the session. Closure requires the same identifiers and mode, a revoked phase and a parseable revocation timestamp. An unconfirmed close retains the ID and blocks reconnect until closure succeeds.

## Evidence

Regression coverage `d0a6b16ad` ran on macOS ARM64 with Node 22.22.3, Go 1.27.3 and PostgreSQL 16.16.

- `node --test internal/httpapi/*test.mjs scripts/lab/persistent_workflow_browser_signals_test.mjs` passed 238 tests with zero skips, including all 34 [desktop tests](../../internal/httpapi/desktop_ui_test.mjs). Both view and control rejected 14 malformed admissions twice each without a ticket or socket. The same request then accepted a ready session and set the expected view-only flag. Five malformed closure responses each blocked direct close and rotation until the same DELETE succeeded. A button test checked the retry message and enabled Close access.
- `go vet -p 1 -tags integration ./internal/httpapi` passed.
- With SHAPEBOX_TEST_DATABASE_URL pointing to a disposable database, `go test -p 1 -race -v -count=1 -tags integration -timeout=5m -run '^TestDesktopGatewayOneUseModeAndIndependentRevocation$' ./internal/httpapi` passed all five [gateway cases](../../internal/httpapi/desktop_integration_test.go). View and control received valid fixed policies for the requested project and machine. Explicit deletion returned the original discovery and a revoked timestamp. The membership case checked a foreign project. Membership removal and control demotion each closed the stream in about five seconds and the next ticket returned HTTP 403. The private socket-only PostgreSQL cluster stopped and its temporary directory was removed.

## Installed evidence still needed

The Node tests use synthetic DOM, socket, canvas and RFB objects. The gateway uses loopback HTTP and a simulated guest. No browser binary ran. L02 and L03 still need the [installed workflow](../../scripts/lab/persistent_workflow_browser.mjs) on real guests with Chromium and Firefox versions, project boundaries, input and IME behavior, file parity, live access changes and teardown recorded.

## Chromium fixture recheck

At `05cc83b99` the full Node run failed in the desktop workflow. The
[loopback server](../../scripts/lab/m3_browser_executor/memory_probe_fake.mjs)
returned only an ID at admission and wrapped the closure response.
Revision `a44a80d76` follows the [API response shapes](../../internal/httpapi/desktop.go)
with the fixed Linux display policy, discovery identity, phase and
revocation time. Dashboard validation stayed enabled.

The clean Node run at that revision passed all 307 tests in 20 files
without skips, including the 17 desktop workflow tests with Chromium
and Playwright 1.62.1. The desktop and control plane were simulated.
This extends the earlier DOM checks and leaves L02 and L03 open.

The [two-browser lifecycle run](s20-browser-lifecycle-2026-12-14.md)
adds initial, cold-restart and deletion checks with a simulated guest and
records the independent gateway capacity checks.
