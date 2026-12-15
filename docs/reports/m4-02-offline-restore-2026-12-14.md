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

## Recovery across two MinIO processes

At `a227caf26` the [two-store test](../testing/s3-contract-suite.md#paired-disk-recovery-from-a-second-store)
passed three race-enabled repetitions for each manifest version on macOS
ARM64 with Go 1.27.3. The two MinIO processes used separate temporary
data directories and loopback ports. Neither endpoint listed the other
endpoint's objects under its test prefix.

Each publication recovered from cancellation after each object write.
The fixture removed the synthetic disk files, copied the two chunks to
the second store and retained the verified manifest in memory. It purged
the original prefix before checking that the second store still reported
the publication missing. After the manifest write, a fresh client restored
both disks to their original sizes and SHA-256 digests. The destination
had three objects and the source prefix remained empty. Both processes
were removed after the test.

The [SDK response-loss test](../../internal/snapshotstore/publication_test.go)
also closed the HTTP connection after storing the manifest. Exact readback
returned the committed pin. HTTP 503 or corrupt readback withheld the pin.
Conditional replay recovered the same pin and both disks without another
chunk upload for either version.

## Multipart sweep limits

The [collector test](../../internal/nodeclient/publication_multipart_retry_test.go)
used eleven stale uploads on eleven simulated pages. The node had reported
success after ten pages. It now reports an incomplete sweep and releases
the transfer slot. An immediate call leaves the store closed. Moving the
recorded sweep time back by the normal interval allowed the next listing
to remove the eleventh upload. The [operator guide](../operator/bucket-protection.md)
describes the remaining risk from repeatedly skipped entries.

The storage suite passed under the race detector. The node multipart tests
passed five race-enabled runs. These results cover local process separation
and injected responses. Installed collection, provider replication, a second
physical host and guest boot remain unverified.

## S3 client recovery after a full store

The [SDK test](../../internal/snapshotstore/publication_test.go) uses the
production S3 client against loopback HTTP fixtures. The first endpoint
returned HTTP 507 on the data chunk. Publication reported
`ErrStorageFull`, returned no pin and issued no manifest PUT. The retry
reused the root chunk and stored the failed chunk at its original key.
Across both attempts the fixture saw three chunk PUTs and one manifest PUT.

After a successful restore at the first endpoint, the test closed that
endpoint, copied the stored objects and cleared the original objects,
source disks and restored disks. Each subsequent restore used a fresh
endpoint and client. Version 1 used raw data and version 2 used gzip.

| Data object at the new endpoint | Result with either version |
| --- | --- |
| Missing | `ErrNotFound`, no publication and unchanged data scratch |
| One byte changed | `ErrIntegrity`, no publication and unchanged data scratch |
| Intact | Both disk digests, version, publication ID and manifest pin matched |

Each case completed the root disk, made three GETs and issued no PUTs.
The focused test passed ten consecutive runs under the race detector
on macOS ARM64 with Go 1.27.3. The full snapshotstore package passed
with the same race checks.

```sh
go test -count=10 -race -run '^TestSDKPublicationResumesAfterStorageFull$' ./internal/snapshotstore
go test -count=1 -race ./internal/snapshotstore
```

The HTTP 507 response was injected. Both endpoints ran in one process.
A real provider at capacity and a restore on independent hardware remain
separate acceptance checks.

## Linux helper retry on the same pair

At `5098a01db`, a [writer subprocess](../../internal/hostruntime/publication_import_retry_linux_test.go)
used the fleet import method to sync the 4 KiB root and the first 8 MiB
of data. It exited with status 74 before the last 4 KiB. A fresh fleet
object reopened the receiving operation. Repeating Begin preserved the
root, the data prefix and the unwritten zero tail.

Seal returned `ErrRecoveryRequired` for the incomplete pair and again
after a full-length write of incorrect tail bytes. Lookup still reported
`receiving` after each failure. Replaying all three writes with the right
bytes sealed the pair. Another reopen found `prepared`, the original
disk ownership record was byte-identical and a late write failed.

On Linux ARM64 with Go 1.27.3, the following selection passed three times
in an offline container with a private root-owned tmpfs. The standalone
subprocess entry point `TestPublicationImportCrashChild` skipped on each
pass as expected. All 17 other top-level tests passed each time.

```sh
go test -count=3 -v -run '^Test(PublicationImport|PublicationPreparedSeal|CheckpointClock)' ./internal/hostruntime
```

Use the [Linux hostruntime environment](../testing/hostruntime-test-environment.md).
The test seeds the allocation and fleet route. It exercises process exit
between writes with synthetic bytes. It does not involve a running helper
service, physical power loss, a second host or a guest boot.

## Source changes and interrupted cleanup on 15 December 2026

The [offline sweep test](../../internal/snapshotpublication/offline_sweep_restore_test.go)
interrupted an upload before the data chunk. On retry the final data byte
had changed. Both formats stored the changed chunk but refused to publish
a manifest or return a pin. Reinstating the original byte let the same
publication reuse its root and commit the correct pair. A second upload
shared the root but stopped before its manifest.

The fixture copied the objects and cleared both source disks and the
original store. A sweep removed one of the two orphan chunks before its
reply was lost. The first pinned restore succeeded at this point. A corrupt
manifest then blocked further deletion. With the original manifest back,
the sweep resumed from saved progress and removed only the second orphan.
The final restore reproduced both disk digests, including an 8 MiB zero
extent written over nonzero scratch. The resumed report counted only the
second deletion. The test recorded both at the storage boundary.

Both versions passed five race-enabled runs on macOS ARM64 with Go 1.27.3.
The full publication package passed under the race detector in 8.669 seconds.
This in-memory fixture simulates the project fence and progress store.
Independent storage, an installed second host and guest boot remain open.

```sh
go test -race -count=5 -run '^TestOfflineRestoreAfterChangedSourceAndInterruptedSweep$' ./internal/snapshotpublication
go test -race -count=1 ./internal/snapshotpublication
```

## Interrupted data responses on 15 December 2026

The [SDK restore test](../../internal/snapshotstore/publication_read_interruption_test.go)
published a pair to a loopback HTTP fixture. It closed that endpoint,
copied the objects into a separate fixture and cleared the original
objects and both source disks. Each pinned restore used fresh scratch
outputs. Version 1 used raw data and version 2 used gzip.

For the first five attempts the replica advertised the full data chunk
length, flushed half of the bytes and aborted the connection. Before the
fix, both versions reported an integrity mismatch on the first attempt.
That class counts toward the [five failures that trigger an abort](../publication-managed-restore.md).
The [chunk reader](../../internal/snapshotexport/stream.go) now preserves
the store error so a broken transfer can be retried.

| Data GET | Result in both versions |
| --- | --- |
| Attempts 1–5, aborted response | `ErrUnavailable` each time |
| Attempt 6, complete response advertising half the expected object length | `ErrIntegrity` |
| Attempt 7, complete original object | Both disk digests, publication ID, version and manifest pin matched |

All seven attempts made exactly three GETs each and no writes to the
replica. The root digest matched every time. Failed attempts returned
no publication and left the prefilled data output unchanged. Separate
[decoder tests](../../internal/snapshotexport/pipeline_test.go) required
integrity failures for a damaged gzip checksum, a truncated trailer,
extra bytes and a second gzip member after a complete object transfer.

The SDK test passed ten race-enabled runs on macOS ARM64 with Go 1.27.3.
All three storage packages passed with the race detector. These fixtures
do not establish installed recovery, provider behavior or guest boot.

```sh
go test -race -count=10 -run '^TestSDKRestoreAfterInterruptedDataGET$' ./internal/snapshotstore
go test -race -count=1 ./internal/snapshotstore ./internal/snapshotexport ./internal/snapshotpublication
```

### Node retry and abort threshold

At `42dc8f20e` the [node test](../../internal/nodeclient/publication_restore_failure_test.go)
returned a single byte before the store reported unavailability. This
exercise uses a simulated control plane and helper. With the original
readers from `fbaa0087b`, the first attempt reported
`integrity_mismatch` on both manifest versions. With the corrected
readers, five successive attempts each reported `store_unreadable`.
The simulated control plane counted zero failures toward abort.
Neither disk received partial bytes. After the backoff, restoring
normal reads produced one seal of the expected disk pair and no abort.

Ten shuffled race runs on isolated Linux ARM64 with Go 1.27.3 also
checked the terminal threshold for missing and corrupt data, mixed
failure classes and recovery after repairing a second disk.

```sh
go test -race -count=10 -shuffle=on -run '^TestPublicationRestore(InterruptedChunk|LateDataFailure|TerminalAtFifth|MixedClasses)' ./internal/nodeclient
```
