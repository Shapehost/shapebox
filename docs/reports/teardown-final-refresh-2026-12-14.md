# Stopped-node freshness at the end of mixed inventory review

Revision `8c2640347` on 14 December 2026 changes the offline S04
[paired comparison](../design/teardown-freshness.md#inputs-and-sequence).
The [Linux fixture](../../internal/nodeteardown/inventory_checkpoint_review_linux_test.go)
uses a real exclusive DATA lock, pinned workspace and checkpoint descriptors,
and stop and deletion journals for a source, a fork and two ordinary owners.
Service observations, assignment authority, paired snapshot proofs and host
generation are synthetic. The installed comparator still rejects the fixture.

## Reproduction and correction

The previous review returned a preview in three cases. A hold advanced
the authority revision during the second walk, a witness had a newer
signed audit tip by the end of that walk, or an identical checkpoint file
replaced the pinned file during final local validation.

The verifier now refreshes the full authority after both walks. A witnessed
review requires three independent nonces and identical signed anchors.
A journal-only review also requires the third authority observation.
All observations share the original deadline. The verifier checks the
wall clock after the second walk and again at return.

Adding that third challenge exposed another gap. Changing a stop record
while the witness answered still allowed the blocked plan to rebuild with
the same digest. The [Linux reader](../../internal/nodeteardown/inventory_paired_linux.go)
now retains the first terminal records, compares them field by field on
the second walk and reads them once more through the original workspace
descriptor after the service and installation checks. A fourth checkpoint
read detects a file replacement during final validation. All four cases
now return no plan and no preview.

## Verification

Go 1.27.3 ran the complete nodeteardown package three times on each target.
No test skipped in the final runs.

- Darwin ARM64 passed 19 top-level tests per run with
  `go test -p 1 -race -v -count=3 ./internal/nodeteardown`.
- Linux ARM64 passed 90 top-level tests per run including all 15 locked
  review scenarios. A binary built with
  `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -p 1 -c ./internal/nodeteardown`
  ran as root with init in network-disabled Alpine 3 using a read-only
  container filesystem and temporary filesystems for test data. An early
  partial bundle omitted the source packages used by the import-isolation
  test. The complete run included the tracked internal and migrations
  sources, the changed files and the reboot contract fixture.
- Native and Linux AMD64 `go vet` passed.

The [portable cases](../../internal/nodeteardown/inventory_issuer_test.go)
also cover a replayed or late final response, a changed journal-only
revision and wall-clock rollback after the second walk. The successful
fixture leaves the original blocked plan digest unchanged. The DATA lock
is released after success and refusal.

## Limits

These observations cannot prove independent custody or prevent changes
between samples or after the final observation. The final terminal check
does not repeat the entire recovery graph. Installed comparison, authenticated
transport, production signing and apply remain open. No lab markers or
release holds changed.

## Expiry between observations

At `4f96e3d17`, paired review samples wall time after every local walk,
authority refresh and final recheck. Each sample must be at least as
recent as the last one and strictly before the signed expiry. This also
stops review when a later clock correction would put an expired export
back inside its validity window.

Before the change, five tests observed an extra callback after expiry
or rollback. The three expiry cases cover the first walk, second
authority observation and final challenge. The two rollback cases
check that no second walk or final recheck starts after a regressing
clock sample. All five now return no preview and issue no further calls.

The full native package passed three times with race detection (57
top-level executions). Linux ARM64 ran `TestInventoryIssuerPreview` and
`TestInventoryCheckpointLockedReview` three times each in an isolated
Alpine container with networking disabled. Both passed without skips.
Native and Linux AMD64 vet passed. The review remains offline and cannot
observe a transient clock change entirely between two samples.
