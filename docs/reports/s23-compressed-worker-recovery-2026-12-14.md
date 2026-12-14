# Compressed publication recovery in the node worker, 14 December 2026

**SNP-07 and SNP-15 remain open.** The new `damaged_gzip_v2` case in the
[node worker test](../../internal/nodeclient/publication_test.go) checks the
production reconciliation and journal path with a synthetic v2 command,
a loopback control plane, a simulated helper and an in-memory object store.
The earlier four-byte v2 inputs take the raw fallback. This case verifies a
gzip extent for a 64 KiB root disk and retains a four-byte data disk.

1. The store accepted both chunks and the manifest. It lost the manifest
   PUT reply and refused the immediate manifest readback. The worker
   stopped before reporting completion.
2. With the client reopened on the same journal, the fixture read the
   canonical manifest and changed one byte in the stored gzip object.
   Reconciliation refused byte verification. The original prepared command
   remained in the journal without a result. The worker made no additional
   begin request, source read, completion request, helper release or PUT.
3. The fixture supplied the original object at the same key. Another
   reopened client recovered the original manifest digest. Across the
   attempts the worker made three PUT attempts, two source reads, one
   helper begin, one completion request and one helper release. The
   [restore engine](../../internal/snapshotpublication/versioned.go)
   reconstructed both scratch disks byte for byte from the released
   decision's manifest digest.

## Reproduction

Go 1.27.3 on Linux ARM64, using isolated containers with external networking
disabled and disposable scratch space. The focused test passed ten times
and three more times under the race detector. The publication selection
passed 66 top-level tests. Its subprocess helper skipped standalone and
the parent process-death test passed.

```sh
CGO_ENABLED=0 go test -count=10 -run '^TestPublicationWorkerRecoversLostManifestAndAcknowledgements$' ./internal/nodeclient
go test -race -count=3 -run '^TestPublicationWorkerRecoversLostManifestAndAcknowledgements$' ./internal/nodeclient
CGO_ENABLED=0 go test -count=1 -run '^TestPublication' ./internal/nodeclient
```

A macOS attempt stopped at the journal's Linux openat2 requirement.
The worker restart here reopens the client within one process. The fixture
models repair and supplies command authority. Fresh managed v2 admission
remains disabled. Installed publication and guest restore, provider
qualification and independent-host recovery still require separate evidence.
