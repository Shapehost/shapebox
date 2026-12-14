# Publication collection work deadline, 14 December 2026

**A slow plan fetch or transfer slot wait could consume the time needed
to report progress.** The [collector](../../internal/nodeclient/publication_collection.go)
gave backend opening the entire 15-minute run. It started a new 14-minute
timer only after opening storage. The existing wall-clock check stopped
late deletion starts, but a call already in flight could run into the
reporting minute.

At `fcd692f4d` the assigned plan, slot wait, backend open and storage
work all share a deadline 14 minutes from the start of the run. Progress
and completion reports keep the original 15-minute run deadline. After
acquiring the slot the worker also checks wall time before opening the
backend, in case the machine slept. The
[lease and reporting policy](../../internal/machines/publication_retention.go)
and [idle multipart sweep](s16-transfer-slot-2026-12-14.md) are unchanged.

## Regression and verification

The [worker test](../../internal/nodeclient/publication_collection_deadline_test.go)
uses a local control-plane fixture and an in-memory object store. It reads
the actual context deadlines and simulates a wall clock advancing to the
cutoff. Before the fix, opening received 15 minutes and the deletion
deadline exceeded 14 minutes by about 3.5 ms even for this small plan.
In the simulated pause case, the backend opened once after expiry.
Both cases failed. With the fix, opening and deletion share the work
deadline, the expired run opens nothing, and both release the slot.

Clean archives of `fcd692f4d` passed the following checks with Go 1.27.3.

- Linux ARM64 ran 15 tests three times in a non-root container with
  networking disabled, no capabilities, read-only host input and a
  [private tmpfs workspace](../testing/nodeclient-test-environment.md).
  The selection includes progress refusal and resume, an interrupted
  completion response and a full journal. Linux vet passed.
- macOS ARM64 ran five portable checks three times and the full
  snapshot publication package once under the race detector. Node client
  vet passed. The Linux worker checks used a static binary without race
  detection.

```sh
# Linux
go test -p 1 -v -count=3 -run '^TestPublication(Collection.*|Transfer.*|MultipartSweepSlotCadence)$' ./internal/nodeclient
# macOS
go test -p 1 -race -count=3 -run '^TestPublication(CollectionRemoverStopsAtWallClockDeadline|Transfer.*|MultipartSweepSlotCadence)$' ./internal/nodeclient
go test -p 1 -race -count=1 ./internal/snapshotpublication
go vet ./internal/nodeclient
```

This checks deadline propagation. A backend must still honor cancellation,
and the caller can impose a shorter deadline. Installed pressure, actual
storage latency and memory recovery remain open for
[L07](../plans/completion/delegation.md#l07).
