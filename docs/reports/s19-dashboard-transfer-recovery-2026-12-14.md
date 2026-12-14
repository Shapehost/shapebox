# S19 dashboard transfer recovery · 14 December 2026

The [file panel](../../internal/httpapi/file_stream_ui.js) kept **Check
status** enabled after the [controller](../../internal/httpapi/file_stream_controller.js)
had discarded a finished transfer. Checking that ID could leave the panel
asking for recovery without an active request. An older status read could
also override a later result. Local regression tests reproduced both issues.

## Observations

- The panel disables status, retry and cancellation after completion,
  commitment, release, cancellation and definitive target refusal. It keeps
  the ID visible and accepts a new transfer.
- During status, retry and release, duplicate actions stay disabled.
  Cancellation can interrupt an open check or retry. A delayed status
  response after another check, retry or cancellation left the latest
  terminal result intact.
- Unknown phases and inconsistent transfer IDs, known commands or descriptors
  failed validation. A different transfer returned during preparation or retry
  could no longer replace the original ID or lead to a ticket or commit.
  A download release with a different ID produced no Blob offer.
- The [file workflow fixture](../../scripts/lab/persistent_workflow_browser_files_test.mjs)
  verified the binary upload and download hashes with a simulated gateway.
  It also exercised a lost commit reply and a missing source file.

## Verification

On macOS ARM64, Node 22.22.3 passed all 254 dashboard and adapter tests,
including [controller](../../internal/httpapi/file_stream_controller_test.mjs)
and [panel](../../internal/httpapi/file_stream_ui_test.mjs) regressions.
Go 1.27.3 passed six top-level HTTP checks under race detection. They covered
asset boundaries, binary upload and commit, existing-target refusal,
membership removal, gateway payload integrity and typed close reasons.
The disposable PostgreSQL 16.16 cluster used a private Unix socket, stopped
and was removed. Use SHAPEBOX_TEST_DATABASE_URL for a disposable database.

```sh
node --test internal/httpapi/*test.mjs scripts/lab/persistent_workflow_browser_files_test.mjs scripts/lab/persistent_workflow_browser_signals_test.mjs
go test -p 1 -race -v -count=1 -tags integration -run '^TestFileStream(HTTP|Gateway|Assets)' ./internal/httpapi
```

These tests used local fixtures. [Installed guest transfer and reboot checks](s19-transfer-completion-2026-12-14.md#scope)
remain separate acceptance work.
