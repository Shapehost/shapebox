# Checkpoint export exclusion, 14 December 2026

Revision `1faf90fe4` implements a [local hold](../../internal/checkpoint/export_hold.go)
for a source that has exited. No production caller opens a hold. This
covers part of [S2](../design/m5-06-durable-suspend-fenced-recovery.md#8-slices).
There is no helper grant, artifact read, control-plane accounting,
upload worker or admission for real guest memory.

## Why the record lives beside provenance

A first test placed an extra directory among the five sealed artifacts.
The damage reader classified an intact checkpoint as D3 and the metadata
reader could no longer recover the reservation. A corrupted state byte
then blocked release because release repeated full content verification.

The new record lives at `<checkpoint-id>.export-hold.json` in the store
root, under the owner and store locks. Begin verifies all sealed bytes
and binds the checkpoint, manifest, operation, command and provenance.
An exact retry repeats verification. A competing operation cannot replace
the record. A missing, malformed or conflicting identity cannot authorize
removal. After a successful unlink a retry may confirm absence. This
does not establish upload success.

Diagnosis waits until release. Accounting metadata remains readable.
A damaged artifact blocks another begin. Release checks provenance,
ownership and directory identity without approving the damaged contents.
The disk recovery reader then detects the changed bytes. If provenance,
ownership or directory identity itself is lost, the hold needs separate
recovery. There is no timeout that clears these records.

## What was exercised

The [hold tests](../../internal/checkpoint/export_hold_test.go) cover
source exit, read-only contexts, immutable replay, competing retirement,
changed identities, malformed records, conflicting collection history,
a lone record during abort discovery, and the damaged state case.
The process test kills disposable child processes before link, after
link, after temporary removal and after release unlink. Six additional
I/O failures cover uncertain writes and syncs. This models process death
on a live kernel. Physical power loss remains untested.

The [interrupted collection tests](../../internal/checkpoint/export_collection_test.go)
injected a conflicting record after three collectors had persisted their
plans. Before adding explicit checks, replay could bypass initial payload
verification and remove the files. Generic, ordinary terminal and
transition collection now return busy with the held tree unchanged.
Removing the injected record in each fixture allows exact replay.

Go 1.27.3 on macOS arm64 passed 36 top-level cases in 22.643 seconds,
including the compile refusal for mutations through a reader. A separate
run of 63 cases included damage diagnosis and publication trace checks.
Native and Linux amd64 vet passed.

The full Linux ARM64 checkpoint suite at `1faf90fe4` passed 137
top-level tests in 596.826 seconds. Two child-only entries skipped
when invoked directly. The guarded container used a private 2 GiB
tmpfs for the fixtures. The two recorder controls passed again outside
the fixture tmpfs. The Linux owner-lock test confirmed that release
after lock loss preserves the hold and begin requires the lock.

```sh
go test -p 1 -race -count=3 ./internal/checkpoint \
  -run '^Test(ExportHold.*|ReaderHasNoMutations|OwnerlessMutationDoesNotCompile|StoreMutation.*)$'
```

The future grant issuer must prevent late begin commands after cancellation
and coordinate release with any active reads. A local hold cannot fence
another host or invalidate a bucket credential.
