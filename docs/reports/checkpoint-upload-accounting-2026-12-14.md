# Durable checkpoint upload accounting, 14 December 2026

[UploadAccount](../../internal/checkpointpublication/upload_accounting.go)
models one operation from [§2.6](../design/m5-06-durable-suspend-fenced-recovery.md#26-interrupted-upload-and-retention)
with a fixed baseline for all other usage. It assumes verified events and
serialized updates. No schema, quota setting or live admission changed.

## What fits

The model follows [snapshot admission](../../internal/machines/publication_admission.go)
and the [publication schema](../../migrations/0021_snapshot_publications.sql).
It sums the pinned logical lengths of root, data, memory and device state,
then rounds up once to MiB. Sparse chunks still count. This convention
excludes manifests, markers and retained object versions from the logical
payload charge. Provider storage costs can therefore differ.

The current snapshot row permits 1,048,576 MiB. A valid local checkpoint
can contain 1,048,576 MiB of disks, 65,536 MiB of memory and 64 MiB of
device state, totaling **1,114,176 MiB**. The model refuses anything above
the existing row limit, even with ample project quota. The future checkpoint
schema needs its own bound if all local sizes must be supported. Snapshot
rows themselves reference disk snapshots and cannot hold these checkpoints.

Admission checks project remote and pending headroom, one pending upload
per source node, and 40 MiB of staging against both project and node disk
usage. The baseline already includes the local checkpoint. Staging is
charged once on disk and appears in both capacity views.

## Replay and interruption

- A retry of the same operation returns the retained account, even at full
  quota. A different command or operation cannot reuse that reservation.
- Interrupted uploads and ambiguous writes retain both charges. A completion
  binds the durable manifest digest. A different completion is refused.
- Only a confirmed hold release after a terminal outcome frees staging.
  Failed uploads and consumption during upload retain remote debt.
- A completed, unconsumed copy stays charged. After failure or consumption,
  confirmed collection following grace frees the remote charge exactly once.
  The permanent marker is outside collection.

The [tests](../../internal/checkpointpublication/upload_accounting_test.go)
exercise replay at every stage, capacity and identity conflicts, integer
extremes, exact row and quota limits, and a valid checkpoint one byte over
the row ceiling. The focused run passed three times under Go's race detector
on macOS ARM64 with Go 1.27.3.

```sh
go test -race -count=3 -run '^TestUploadAccounting' ./internal/checkpointpublication
```

The model cannot enforce uniqueness across independent account instances.
Durable operation lookup, quota locks, concurrent snapshot usage, publication
history limits, release receipts and remote absence checks still require
control-plane integration and installed tests.

## Concurrent admissions in disposable PostgreSQL

[TestUploadAccountingPostgres](../../internal/checkpointpublication/upload_accounting_integration_test.go)
uses synthetic tables in a fresh database for each case. Two READ COMMITTED
transactions lock the project first and the source node second, then read
usage in a fresh statement and call the same `UploadAccount.Reserve` as the
unit tests. A third connection confirms the expected blocker through
`pg_blocking_pids` before the first transaction commits or rolls back.

With 11 MiB of existing snapshot usage, two nodes competed for the last
129 MiB of a 140 MiB project budget. One won. A separate race between two
projects on one node also admitted one upload. Rolling back the first
reservation let the waiting writer commit. An identical operation replay
at capacity reused the original row. A changed suspend receipt failed.
Every case retried the winner from a fresh transaction after discarding
the response. Each locked run ended with one 129 MiB upload and 40 MiB of
staging.

The negative control deliberately skipped the project lock and let both
nodes insert before either committed. The test required the resulting
**269 MiB against a 140 MiB quota** and two staging charges to show that
the fixture detects the double spend.

All six cases passed three times on macOS ARM64 PostgreSQL 16.16 with the
Go race detector and three times each on isolated Linux ARM64 PostgreSQL
16.16 and 17.12 without it. The temporary clusters were removed. To repeat,
point `SHAPEBOX_TEST_DATABASE_URL` at a disposable superuser database and
check the verbose output for six executed subtests per pass.

```sh
go test -tags integration -race -count=3 -v -run '^TestUploadAccountingPostgres$' ./internal/checkpointpublication
```

No migration ran. The fixture models lost responses by discarding results
after commit. Network faults, live snapshot writers and production control
plane transactions remain untested here.
