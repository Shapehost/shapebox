# S22 recovery action and refresh ordering · 14 December 2026

Two [dashboard tests](../../internal/httpapi/recovery_ui_test.mjs) reproduced
the following problems before the fix.

- While a status read was pending after a successful publication request,
  the previous row's Publish button became available again. A second click
  could create a second request with a fresh key.
- After a lost reply, an earlier status read could replace the instructions
  to retry the same request with an unrelated error message.

The [dashboard](../../internal/httpapi/assets.go) now invalidates outstanding
status reads when sending a recovery action. It keeps existing actions
disabled during the automatic refresh after acceptance or definitive refusal.
The [operator-facing behavior](../snapshot-recovery-view.md) distinguishes
a failed status read from a missing action reply.

## Local verification

The Node 22.22.3 tests use a synthetic DOM and deferred HTTP replies. They
checked successful and failed status reads, HTTP 409 refusal, project change
during refresh, and a delayed HTTP 503 after a lost reply. A second click
while status was pending made no request. The explicit retry retained the
same path and byte-identical body. All 242 dashboard and adapter tests passed.

Go 1.27.3 passed the HTTP package under the race detector. Three focused
checks passed without skips for restore prerequisite messaging, browser
seed contracts and project isolation. The database tests used a disposable
PostgreSQL 16.16 cluster on a private Unix socket. It stopped and its
temporary directory was removed. Use SHAPEBOX_TEST_DATABASE_URL for a
disposable PostgreSQL server when repeating the integration tests.

```sh
node --test internal/httpapi/*test.mjs scripts/lab/persistent_workflow_browser_signals_test.mjs
go test -p 1 -race -count=1 ./internal/httpapi
go test -p 1 -race -v -count=1 -tags integration -run '^TestSnapshot(RecoveryHTTPProjectIsolation|RestorePrerequisiteReason|RecoveryBrowserSeedContracts)$' ./internal/httpapi
```

This local verification ran on macOS ARM64. It does not establish installed
browser behavior, guest disk readback or actual publication cleanup.
