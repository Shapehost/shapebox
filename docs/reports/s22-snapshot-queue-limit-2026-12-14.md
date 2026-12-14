# Snapshot delivery at the node limit, 14 December 2026

The [queue fixture](../../internal/machines/snapshot_queue_fairness_integration_test.go)
fills all 512 lifetime snapshot slots on one synthetic node. Each of the
first 511 sources has an undecodable pending capture. The last source
has a valid deletion. A poll must return the deletion and its authorization
must succeed. Marking that source busy must preserve the conflict.

At `598cfb1aa`, the poll reached the last source but opened one transaction
per source. Three local runs took 741 to 939 milliseconds each to return
the deletion. At `3c7f34f27` the [store](../../internal/machines/snapshot_delivery.go)
reads the oldest operation for each source. It requests one row initially
and up to 32 rows at a time after a conflict. It can discard multiple
undecodable commands in one transaction. The new test injects a commit
error after the first 17 transactions. The deletion still reaches a
confirmed commit. Three runs took 114 to 138 milliseconds each.

These timings describe local observations under the race detector.
The transaction bound of 17 applies to this malformed-command fixture.
A conflict during a locked authority check still requires a new transaction
to release locks before trying another source. The overall bound remains
512 candidates. A requested source can become available again on a later
poll. The [earlier queue fixture](s22-snapshot-replay-queue-2026-12-14.md)
checks that a second operation on the same source cannot bypass the first.

## Concurrent state changes and deletion

A second fixture waits until PostgreSQL confirms the poll is blocked by
an update of the capture source. Rolling back that change keeps the capture
first. Committing the change to running prevents its delivery and grant.
The independent deletion becomes available. Returning the source to
stopped restores its original position.

The [Linux node-client tests](../../internal/nodeclient/snapshot_progress_test.go)
at `0a0e9cf9f` also exercise deletion followed by capture, capture followed by
deletion and two deletions. The fixture checks action-specific grants,
reservation flags and retained intents. An unavailable helper can defer one
source. A malformed grant stops dispatch. Each of seven cases per pairing
passed three times, for 63 deletion subtests across 12 top-level snapshot runs.

## Verification

A clean export of `69384fe17` with the store changes passed 45 top-level
PostgreSQL race runs in 60.360 seconds. Three additional runs with the
transaction bound passed in 5.600 seconds. Integration vet and the audit
tests passed. The temporary clusters stopped. The database tests used Go
1.27.3 and PostgreSQL 16.16 on macOS ARM64. Node tests ran in an offline
Linux ARM64 container with simulated helpers. No installed disks changed.

Set `SHAPEBOX_TEST_DATABASE_URL` to an isolated test database.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^TestSnapshot(Queue|Next|Delivery|Backing|Readback|Delete|ReceiptReplay|Capture)' ./internal/machines
go vet -p 1 -tags integration ./internal/machines
go test -p 1 -count=1 ./internal/audit
# On Linux
go test -count=3 -run '^TestSnapshot' ./internal/nodeclient
```
