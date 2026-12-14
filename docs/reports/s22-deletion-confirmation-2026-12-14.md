# Snapshot deletion confirmation, 14 December 2026

Independent review of `943d38008` confirmed that the
[source checks](s22-snapshot-source-review-2026-12-14.md) reject changed
deletion commands. Another inconsistency affected historical completion
after a successful deletion.

## Branch checks

In separate temporary exports of `943d38008`, each comparison in
[the store](../../internal/machines/snapshot_delivery.go) was disabled
individually. [The queue test](../../internal/machines/snapshot_queue_conflict_integration_test.go)
failed for the other machine, absent machine and changed assignment epoch
in each export. Disabling only the admission comparison returned the
altered commands on replay. Disabling only the authority comparison
returned the altered commands to polling and authorized all three.
The missing charge and invalid digest cases continued to pass in both
exports. Neither temporary edit is in the project.

## Historical receipts

The [new regression](../../internal/machines/snapshot_deletion_review_integration_test.go)
completed capture and deletion, then changed the retained root disk digest
and recomputed the manifest digest together. This left a valid manifest
that disagreed with both recorded results. The deletion request replay
returned a conflict as intended. At `943d38008`, replaying either completion
still returned success.

At `707ea4047`, the store compares each validated result's manifest digest
with the locked snapshot before confirming a historical receipt. Both
inconsistent completions returned a conflict and an empty receipt. Restoring
the original pair restored both exact receipts. Capture still reports
the disk reservation held at capture time. Deletion still reports the
reservation released. A result with state `failed` remains invalid and
does not consume the pending deletion. The completed operation cannot
receive another grant.

## Reproduction

Use an isolated test database via `SHAPEBOX_TEST_DATABASE_URL`.

```sh
go test -p 1 -race -v -count=3 -tags integration \
  -run '^TestSnapshot(DeletionReplaysOriginalPair|NextAfterBlockedDeletion|ReceiptReplayAfterDeletion|CaptureLocksQuotaReplayAndDeletion|CurrentAuthorityAndCleanupAfterRevocation)$' ./internal/machines
go vet -p 1 -tags integration ./internal/machines
go test -p 1 -count=1 ./internal/machines
```

On macOS ARM64 with Go 1.27.3 and temporary loopback PostgreSQL 16.16,
all 15 top-level race test executions passed without skips in 15.882
seconds. Integration vet and the machine unit tests passed. This run used
an export of `943d38008` with the two code and test files from `707ea4047`.
The clusters stopped and their temporary directories were removed. The
tests used synthetic disk records. Installed recovery and physical disk
deletion remain outside this result.
