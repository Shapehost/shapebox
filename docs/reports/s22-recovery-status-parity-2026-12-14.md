# Snapshot recovery status in the CLI and dashboard, 14 December 2026

The [recovery view](../snapshot-recovery-view.md) already returned publication
retention and import failure details. The human-readable CLI omitted retention.
Both the CLI and dashboard omitted the import failure fields. The new
[CLI test](../../cmd/shapebox/user_recovery_test.go) and [dashboard test](../../internal/httpapi/recovery_ui_test.mjs)
reproduced those omissions before the rendering changes.

Both displays now distinguish a retained publication from one being collected
or already collected. For imports, they show the latest failure and the number
of failures counted toward automatic abort. A timeout after two counted
failures displays both facts. The terminal class appears only after the
control plane declares a terminal failure. The fixtures keep 32 MiB and a
reference visible during cleanup and show zero MiB and no reference once
cleanup completes. They also check that extra diagnostic text stays out of
the failure display. The API and JSON CLI output are unchanged.

## Verification

Go 1.27.3 on macOS ARM64 passed the focused CLI, user client and HTTP
tests three times with race detection. Vet passed for the CLI and HTTP
packages. Node 22.22.3 passed all 70 dashboard and recovery tests.

```sh
node --test internal/httpapi/assets_test.mjs internal/httpapi/recovery_ui_test.mjs
go test -p 1 -race -count=3 \
  -run '^Test(SnapshotRecoveryHuman|SnapshotRecoveryRead|SnapshotReadWithholds|PublicPageHasNoInlineScripts|LoginPageAssetsCover)' \
  ./cmd/shapebox ./internal/userclient ./internal/httpapi
go vet -p 1 ./cmd/shapebox ./internal/httpapi
```

Five integration tests passed with race detection on a disposable PostgreSQL
16.16 cluster using a private Unix socket. The cluster was removed after testing.

```sh
go test -p 1 -race -tags integration -count=1 \
  -run '^Test(PublicationRestoreTerminalFailureReleasesThroughAbort|PublicationRestoreFailureMixedClassesAndReplay|SnapshotRecoveryReleasedPublicationRemainsChargedAfterLocalDelete|SnapshotRecoveryPendingImportVisibility|SnapshotRecoveryHTTPProjectIsolation)' \
  ./internal/machines ./internal/httpapi
```

Dashboard checks used a simulated DOM. Installed browser, VM and provider
tests remain separate.
