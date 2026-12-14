# Relinquishing a suspended source, 14 December 2026

The [local store](../../internal/checkpoint/relinquish.go) can record
that a suspended source has given up its local claim. The operation has
no production caller. No VM was launched or moved. It is one prerequisite
for the [planned move](checkpoint-fence-evidence-2026-12-14.md).

## Storage choice

The ordinary claim uses version 1 and retries use version 2. Version 3 is
already the transition ownership format. This prototype uses **version 4**
for the single `relinquished` phase at revision 2. The new optional field
is omitted from historical records. There is no import format here.

The original source must have exited, with no claim, export hold, prior
retirement or collection record. The saved receipt binds both manifest
pins, prior ownership digest, node generation, command, operation and the
digest of runtime absence evidence. The executor must authenticate and
measure that evidence before invoking the store. A digest supplied by a
caller cannot prove that a runtime is gone.

The [tests](../../internal/checkpoint/relinquish_test.go) race relinquishment
with an ordinary claim. Exactly one wins. They also stop a child process
after syncing the temporary record and after rename. The old or new
ownership survives and retry converges. Lost sync responses on first
write and replay yield no provisional receipt. A conflicting operation,
invalid prior identity or changed evidence refuses. So do four forms of
collection history before and after the write.

## Runtime checks

The [Linux fixture](../../internal/hostruntime/checkpoint_relinquish_linux_test.go)
showed why checking only the absence of a resume claim is unsafe.
Without the projection guard, an ordinary suspended lookup succeeded
and cleanup wrote a deletion intent before the store refused retirement.
The corrected projection refuses the source before that write.
A manager that already held the workspace lock could also replay a
previous suspend receipt without reading the projection. The replay
path now checks relinquishment directly. Recovery
and teardown inventory report `checkpoint_export_history` for the
actual ownership file. The test verifies both leave it unchanged.

The Linux ARM64 fixture, cleanup and retained-session controls, export
hold and transfer inventory tests passed twice at `3e782bfd7`. All ten
executions passed with no skips. Linux host runtime vet passed.

On macOS arm64 with Go 1.27.3, the store selection passed 66 top-level
executions under race detection in 40.777 seconds.

```sh
go test -p 1 -race -count=3 ./internal/checkpoint \
  -run '^Test(Relinq.*|ExportHold.*|Ownership.*|ReaderHasNoMutations|OwnerlessMutationDoesNotCompile|StoreMutation.*)$'
```

No live authority or cleanup procedure is enabled by this change.
The helper command, independent runtime observation, control-plane
receipt transaction, typed collection, import and second-host proof
remain open. Preserve an unresolved record for review.
