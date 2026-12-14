# Interrupted collection after publication cancellation, 14 December 2026

The [reassignment test](../../internal/machines/publication_sweep_reassignment_integration_test.go)
runs the sweep engine with PostgreSQL checkpoints and an in-memory object store.
A dispatched upload was canceled, drained and released. Its manifest was absent.
The fixture supplied two orphan chunks and a separate publication with a root
and data chunk. The collector discovered that publication through the object
listing because the control plane had no record of it.

The first collector stopped after checkpointing one orphan deletion.
Reducing the remote quota to one MiB below the canceled upload's reservation
failed. After simulated lease expiry and reassignment, a new engine received
the same plan digest and the exact saved window on a later attempt. The
former collector could no longer submit progress or completion.

The two attempts together issued one deletion per orphan and kept both
live chunks. Verification reproduced the live publication's original
manifest digest. A balanced completion report that omitted the first
deletion passed standalone validation and failed against durable progress.
The remote charge remained held. The full report released it, a duplicate
returned a replay, and the project accepted a zero remote quota.

## Local verification

Four integration cases passed three times with race detection on macOS
ARM64, Go 1.27.3 and PostgreSQL 16.16. The private socket-only cluster
was removed after the run. Integration vet passed.

```sh
go test -p 1 -race -count=3 -tags integration \
  -run '^Test(CanceledSweepResumesAfterReassignment|CanceledDispatchedRemoteDebtCollectsThroughFencedSweep|PublicationCollectionProgressSurvivesReassignment|PublicationCollectionReassignmentAfterSourceLoss)' \
  ./internal/machines
go vet -p 1 -tags integration ./internal/machines
```

The two node identities were fixtures in one process. This complements
[versioned MinIO testing](s24-minio-interrupted-collection-2026-12-14.md).
Installed reassignment on separate hosts, provider retention and physical
storage accounting remain open.
