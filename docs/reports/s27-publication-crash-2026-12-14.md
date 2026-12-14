# Interrupted immutable checkpoint writes, 14 December 2026

At `aa14aa824`, the [publication tests](../../internal/checkpointpublication/publication_crash_test.go)
withheld a durable manifest pin in all 28 simulated interruptions. They
cover the object storage portion of [M5-06 §2.6](../design/m5-06-durable-suspend-fenced-recovery.md#26-interrupted-upload-and-retention).
All input bytes are synthetic. Since `4b6fb2a24`, the publisher runs
[only in tests](checkpoint-publication-2026-12-14.md#synthetic-uploads-only).
The acknowledgement ID below is a fixture field and cannot authorize
a real guest memory upload.

## What survived a restart

The fixture emits root, data, two distinct memory chunks, state, the
local manifest and the durable manifest, in that order. Four cuts per
key interrupt the same publication. Each attempt starts with fresh
readers and a fresh backend handle. Only previously persisted objects
survive. Each attempt must recheck the complete earlier prefix.

| Interruption at each of seven keys | Persisted prefix | Pin |
| --- | --- | --- |
| Write fails before the new object exists | Earlier objects only | Empty |
| Readback cannot open after an acknowledged write | Through the current key | Empty |
| Retry receives one byte and a read error | Through the current key | Empty |
| Retry reads all bytes but the reader fails to close | Through the current key | Empty |

The test checked object bytes, order, reader closure and the absence of
later writes after each failure. Even when all seven objects existed,
a failed final readback returned no pin. A fresh exact retry checked
all seven objects and recovered the baseline digest. Changing only the
acknowledgement ID changed the canonical durable manifest. Publishing
that version at the occupied key returned a conflict and preserved
every stored byte.

## Failure classification

Three checks failed before the [publisher correction](../../internal/checkpointpublication/synthetic_publisher_test.go).
A lost PUT acknowledgement masked an open error, a wrapped immutable
object conflict or a close error. All three returned only unexpected
EOF. The engine now keeps both causes discoverable with `errors.Is`.
An exact readback still resolves a lost acknowledgement.

In a temporary archive, a mutation that skipped readback after an
acknowledged PUT returned a false pin with no error. The first root
chunk's open-failure case caught it.

## Reproduction and limits

Go 1.27.3 on Darwin arm64 ran the following commands in a clean source
archive. For the package run, `SHAPEBOX_CHECKPOINT_MINIO_BIN` named the
trusted local executable used in the [loopback MinIO fixture](checkpoint-publication-2026-12-14.md#reproduction-and-limits).

```sh
pkg=./internal/checkpointpublication
go test -count=1 -run '^TestPublication(ReadbackAfterLostAck|CrashAndRestart)$' "$pkg"
go test -count=1 -p 1 -v -race -timeout=4m "$pkg"
go vet "$pkg"
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet "$pkg"
```

All 38 top-level tests and seed suites passed in 17.581 seconds,
including the separate MinIO test. Both vet checks passed. The crash
matrix used deterministic in-memory faults. Process death, live export
references, control-plane completion replay, mid-upload resume, retry
budgets and remote collection still need their own evidence.
