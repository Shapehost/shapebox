# S27 checkpoint upload replay and size consistency, 14 December 2026

This extends the [accounting experiment](checkpoint-upload-accounting-2026-12-14.md)
and [request checks](checkpoint-export-requests-2026-12-14.md) for
[interrupted upload and retention](../design/m5-06-durable-suspend-fenced-recovery.md#26-interrupted-upload-and-retention).
All inputs were synthetic. Since `4b6fb2a24`, the plaintext publisher
[runs only in tests](checkpoint-publication-2026-12-14.md#synthetic-uploads-only).

## Reproductions and corrections

The [regressions](../../internal/checkpointpublication/upload_consistency_test.go)
failed against the earlier implementation. Eleven inconsistent reservations
passed replay, including a zero charge with an existing hold. A completion
could reuse the local manifest digest as the durable digest. Releasing
underfunded counters produced negative usage. Subtracting 40 MiB from a
corrupt minimum signed node counter wrapped to 9223372036854775768 MiB.

In `b7ec9b20e`, [Reserve](../../internal/checkpointpublication/upload_accounting.go)
reconstructs the hold and exact rounded charge from validated evidence before
accepting replay. It checks outstanding charges and lifecycle flags even
when a retry needs no new capacity. Apply checks the remaining counters
before subtraction and refuses the local digest as a durable pin. A caller
rehydrating an account must run Reserve before Apply to check artifact lengths.

A valid local manifest with four payloads totaling 1 TiB plus one byte
passed both export begin and read. With a tiny root and a declared oversized
data disk, the publisher wrote one root chunk before the deliberately short
data reader failed. The [request model](../../internal/checkpointpublication/export_request.go)
and [test publisher](../../internal/checkpointpublication/synthetic_publisher_test.go) now use the
same limit as reservation. The publisher change in `e4a733ac6` returns
`ErrUploadCapacity` with zero writes. Exactly 1 TiB passes request validation.
A matching terminal release still works above the cap so a prior hold can
be cleared. No large files were allocated.

## Verification

On macOS arm64 with Go 1.27.3, the six integration scenarios in
`TestUploadAccountingPostgres` passed under the race detector at `b7ec9b20e`.
The private PostgreSQL instance used only a Unix socket and was removed.
At `e4a733ac6`, native and Linux amd64 vet passed. With a private loopback
MinIO executable configured, all 50 top-level package tests passed under
the race detector with no skips.

```sh
go vet ./internal/checkpointpublication
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./internal/checkpointpublication
go test -race -count=1 -timeout=4m ./internal/checkpointpublication
go test -race -tags integration -count=1 -run '^TestUploadAccountingPostgres$' ./internal/checkpointpublication
```

The account still assumes independently verified events. A digest alone
cannot prove object contents, and aggregate usage cannot establish ownership
of a particular staging row. These tests add no production admission,
database migration, helper grant, collection worker or installed recovery
evidence.
