# Checkpoint discovery after an uncertain refresh, 14 December 2026

A [refresh](../../internal/userclient/checkpoint.go) compares the expected
discovery digest with the current one. If the reply is lost, **read the
checkpoint before retrying**. Use the same signed-in project writer and
control plane as the original request.

```sh
shapebox user checkpoint --origin "$ORIGIN" --project "$PROJECT" --checkpoint "$CHECKPOINT"
```

Check the state and `discovery.challenge_id`. If discovery has advanced
or the challenge changed, the old digest cannot refresh it again. A
conflict alone cannot tell you who advanced it. If the same expired
challenge remains in `discovering`, retry with the original expected
digest. A failed read leaves the outcome unresolved.

## Verification

At `2715f3a8e`, a failed commit could return a checkpoint, replay flag
or cancellation proof alongside the error. At `87d290661`, the
[refresh and status methods](../../internal/machines/checkpoint_refresh.go)
and [cancellation proof](../../internal/machines/checkpoint_cancel.go)
withhold these values until the transaction succeeds. The existing
[HTTP handler](../../internal/httpapi/checkpoints.go) checks the error
before returning a successful response.

The [integration test](../../internal/machines/checkpoint_refresh_commit_integration_test.go)
injects an error after real PostgreSQL rollback and commit. Only the test
challenge window moves into the past. Rollback retains the expired
challenge. A committed rotation preserves the source and reservations,
invalidates the previous digest and allows a confirmed read of the new
challenge. Refreshing the current unexpired digest replays it.

Before cancellation, the node sees no positive cancellation proof. Once
the checkpoint is retired, the confirmed proof names the original source
operation and echoes either requested digest. This lets a node reconcile
an older local discovery entry. It does not prove that the server kept
every historical challenge or that any host cleanup ran.

The regression test failed before the change. With the changes in
`87d290661`, all 21 store runs and three HTTP runs passed under race
detection on macOS ARM64 with Go 1.27.3 and PostgreSQL 16.16. Both
disposable clusters stopped. Integration vet passed.

The node journal requires Linux `openat2`. Its reopen test failed on
macOS as expected. Both [reopen](../../internal/nodeclient/checkpoint_cancel_test.go)
and [challenge identity](../../internal/nodeclient/checkpoint_test.go)
then passed three times each in a network-disabled Linux ARM64 container.
The Linux binary used `CGO_ENABLED=0` without race detection. A valid
cancellation removed the old read-only entry while retaining suspend
intent. A different source preserved the journal and blocked delivery.

Use an isolated PostgreSQL database for `SHAPEBOX_TEST_DATABASE_URL`.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^Test(CheckpointDiscovery|ManagedCheckpointConcurrentAdmissionAndRefresh|ManagedCheckpointRefreshRequiresCurrentAuthority|ManagedCheckpointDeliverySkipsExpiredAndPrioritizesCleanup)' ./internal/machines
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^TestCheckpointDiscoveryCancellationHTTPAuthority$' ./internal/httpapi
# Run this node journal check on Linux.
go test -p 1 -v -count=3 \
  -run '^Test(CanceledDiscoveryReopenPrunesOnlyExactReadOnlyPhase|CheckpointDiscoveryRefreshHasIndependentJournalIdentity)$' ./internal/nodeclient
go vet -p 1 -tags integration ./internal/machines
```
