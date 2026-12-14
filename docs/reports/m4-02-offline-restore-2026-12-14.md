# M4-02 offline restore after an interrupted publication, 14 December 2026

The [recovery test](../../internal/snapshotpublication/offline_restore_test.go)
uses the pinned restore entry point called by the node client. It exercises
both manifest versions with separate in-memory copies of the object store.

The first upload stopped before storing the data disk. The root chunk
survived and no manifest existed. A fresh publisher retried with the same
source and publication ID, reused the root chunk and stored the manifest
last. Verification returned the original publication pin. The fixture
then copied the objects and cleared both source disks and the original
store.

On restore, the root disk matched its digest before the missing or corrupted
data object caused an error. Neither failure wrote bytes to the data
output or returned a publication. Each attempt used new scratch outputs.
After the fixture reinstated the exact data object, both disk digests
and the manifest pin matched. Restore issued no object writes.

All six cases passed under the race detector on macOS ARM64 with Go 1.27.3.
The full publication package passed in 9.117 seconds.

```sh
go test -count=1 -race -v -run '^TestOfflineRestoreAfterInterruptedPublication$' ./internal/snapshotpublication
go test -count=1 -race ./internal/snapshotpublication
```

This checks engine behavior only. The fixture supplies the repair bytes.
M4-02 still needs installed recovery on an independent host with the
source unavailable, independent storage and guest verification. The
same-host beta scope is unchanged.
