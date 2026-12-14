# Snapshot restore visibility, 14 December 2026

At `8f17ae1e2` the [recovery view](../snapshot-recovery-view.md) offered
a managed restore in five cases where admission returned a conflict.
The [PostgreSQL fixture](../../internal/machines/snapshot_recovery_receipt_integration_test.go)
kept one import pending and supplied a second qualified target record.
This matters because a node can hold only one active import. With only
the original target available, admission stopped at the capacity check.

| Synthetic change | Restore eligibility after the fix |
|---|---|
| Invalid export command | Disabled |
| Different command digest | Disabled |
| Invalid verification receipt | Disabled |
| Receipt larger than 65,536 bytes | Disabled |
| Release receipt in place of verification | Disabled |
| Original records restored | Enabled and admitted on the second target |

At `57b7cc20c` the [catalog](../../internal/machines/snapshot_recovery.go)
joins the dispatch in its existing repeatable-read query. It bounds both
records before returning them to the application and reuses the
[admission decoders](../../internal/machines/publication_delivery.go).
The response contains a refusal reason and omits the raw records. Each
case retained the local snapshot, remote reservation, one import reference
and 40 MiB of import staging. The failed requests left the same key
available for a confirmed retry.

The fixture uses synthetic database records. It does not measure stored
bytes, prove off-host recovery, run a VM or qualify live capture. See
[remaining independent restore evidence](../design/snapshot-portability.md#evidence-still-needed).

A clean export of `8f17ae1e2` with `57b7cc20c` applied passed 66
top-level machine store race runs in 91.624 seconds, two HTTP tests,
two CLI tests and 14 dashboard unit tests. Integration vet and the
audit suite passed. All temporary PostgreSQL clusters stopped.
Versions were PostgreSQL 16.16, Go 1.27.3 and Node.js 22.22.3 on
macOS ARM64.

## Reproduction

Use an isolated database for `SHAPEBOX_TEST_DATABASE_URL`.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^Test(SnapshotRecovery|SnapshotPortability|PublicationDispatch|PublicationFresh|PublicationDelivery|PublicationRestore(MissingBoot|SourceUnavailable|FreshGrants|AdmissionRejects|OutboxRollback))' ./internal/machines
go test -p 1 -race -v -count=1 -tags integration -timeout=5m \
  -run '^TestSnapshotRecovery(HTTPProjectIsolation|BrowserSeedContracts)$' ./internal/httpapi
go test -p 1 -race -v -count=1 -run '^TestSnapshotRecoveryHuman' ./cmd/shapebox
node --test internal/httpapi/recovery_ui_test.mjs
go vet -p 1 -tags integration ./internal/machines
go test -p 1 -count=1 ./internal/audit
```
