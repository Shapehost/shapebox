# Publication transfer ownership during cleanup, 14 December 2026

**A multipart cleanup that timed out waiting for the transfer slot could
delay its next attempt by six hours.** The [collector](../../internal/nodeclient/publication_collection.go)
previously recorded the time before waiting. At `431085c65` the interval
starts when the collector acquires the slot and attempts to open its
backend. A failed open still consumes the interval. The six-hour cadence,
24-hour minimum upload age and single slot are unchanged.

## Rehearsal

The [virtual clock test](../../internal/nodeclient/publication_multipart_slot_test.go)
failed on the earlier code for both a successful and a failing backend.
The queued retry returned immediately without attempting either backend.
With the fix, the first waiter expires while another transfer owns the
slot. The next waits a simulated minute for release and then attempts
the backend. Another sweep stays quiet one nanosecond before the six-hour
boundary and runs exactly at the boundary. All opened backends close.

The [Linux restore worker test](../../internal/nodeclient/publication_restore_test.go)
pauses a simulated store read after the worker cancels its context.
While the read remains active, the collector reaches its deadline without
opening a second backend. After the read returns, the restore closes its
backend and leaves the import unprepared. The immediate retry performs
exactly one sweep. No external storage, guest or installed service was used.

## Verification

Go 1.27.3 ran clean archives of `431085c65` on ARM64. Six policy checks
and four portable worker checks each passed three times with race
detection on macOS. Seven worker tests passed three times without race
detection in a non-root Linux container with no capabilities, external
networking or writable host mount. No selected tests skipped. Native vet
passed for both packages and Linux vet passed for the node client.

```sh
go test -p 1 -race -count=3 ./internal/resourcepolicy
go test -p 1 -race -count=3 -run '^TestPublication(MultipartSweepSlotCadence|Transfer.*)$' ./internal/nodeclient
```

On Linux use a [private tmpfs workspace](../testing/nodeclient-test-environment.md).

```sh
tests='^TestPublication(MultipartSweepSlotCadence|Transfer.*|RestoreWorkerDoesNotHoldClientMutexAndJoinsCancellation|CollectionWorkerReplaysLostAcknowledgement|QueuedBulkCancellationThroughWatcher)$'
go test -p 1 -v -count=3 -run "$tests" ./internal/nodeclient
```

## Installed capacity still open

The two-worker [S3 engine measurements](s23-engine-memory-2026-12-14.md)
used separate synthetic publishers. They do not establish that a node
client supports two simultaneous transfers. The
[explicit policy](../node-memory-policy.md) still requires one transfer
slot and zero swap. Managed compression remains disabled.

For [L07](../plans/completion/delegation.md#l07), record the idle node
baseline, service and ancestor memory limits, peak usage, OOM counters,
transfer wait duration and recovery after cancellation alongside the
approved stop thresholds. Include a blocked restore and the next idle
cleanup attempt. This fixture establishes no RSS budget, fairness across
projects or safe installed load.
