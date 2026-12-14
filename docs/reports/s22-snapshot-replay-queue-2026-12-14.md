# Snapshot completion retries and blocked deletion, 14 December 2026

## Historical completion

The [replay fixture](../../internal/machines/snapshot_receipt_replay_integration_test.go)
captured a pair, deleted it and retried each original completion.
At `6a1b4cdad` the store accepted all 14 damaged histories. For each
operation the test removed the reservation flag, set it to null, inverted
it, changed the operation ID, changed the completion time, removed the
result manifest or replaced the receipt with an empty object.

At `4b57b7693` the store compares the saved result and digest with the
original request. It checks the explicit reservation flag, receipt fields
and time against the corresponding transition. A mismatch returns a
conflict, no receipt and a false replay flag. Restoring each original
record recovers the exact historical receipt. The capture still reports
a hold at capture time. The disk stays released at the deletion timestamp
with two completed operations and two completion audit events.

## Queue progress

The [three-operation test](../../internal/machines/snapshot_queue_conflict_integration_test.go)
queues two deletions for one source followed by an independent capture.
At `4b57b7693` a released reservation or inconsistent operation digest
on the first deletion caused every unfiltered poll to return a conflict.
The independent capture never reached the node.

At `598cfb1aa` the [poll](../../internal/machines/snapshot_delivery.go) skips the
conflicting source for that request only. It releases the first transaction
and authenticates again before considering another source. It uses the
stored source ID even when the command is inconsistent. A second deletion
cannot pass the first one on the same source. If no independent work is
available the poll reports the conflict. Repairing the fixture restores
the original order. Nothing is canceled or released by polling.

A poll attempts at most 512 candidates, matching the lifetime snapshot
limit per node. Each additional conflicting source costs another transaction.
The fixture covers one blocked source. It does not measure worst-case
latency or qualify installed disk operations. The
[full queue follow-up](s22-snapshot-queue-limit-2026-12-14.md)
covers the node limit and subsequent batching of malformed commands.

## Verification

Go 1.27.3 on macOS ARM64 and PostgreSQL 16.16 ran the following checks
on temporary clean exports with the scoped changes applied.

| Changes | Top-level race runs | Time |
|---|---:|---:|
| Replay and teardown at `4b57b7693` | 45 | 47.370 s |
| Snapshot delivery and queue at `598cfb1aa` | 48 | 57.855 s |
| Additional queue checks for lost commit replies and caller-owned hints | 3 | 4.562 s |

Integration vet and the audit tests passed. All temporary database clusters
stopped. Nine node-client runs passed in an offline Linux ARM64 container.
Those tests use simulated helper replies and local journal files.

Set `SHAPEBOX_TEST_DATABASE_URL` to an isolated test database.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^Test(Snapshot(ReceiptReplay|Capture|Delete|Backing|Readback|Portability|PublishedResult)|TeardownSnapshotHistory)' ./internal/machines
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^TestSnapshot(Next|Backing|Delete|ReceiptReplay|Delivery|Capture|Readback|Portability)' ./internal/machines
go vet -p 1 -tags integration ./internal/machines
go test -p 1 -count=1 ./internal/audit
# On Linux
go test -count=3 -run '^TestSnapshot' ./internal/nodeclient
```
