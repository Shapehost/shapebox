# Local snapshot admission and recovery, 14 December 2026

**A snapshot marked ready could admit both a fork and an export after its
disk reservation disappeared.** The same missing row made the entire
recovery query fail when PostgreSQL returned a null charge. The
[regression tests](../../internal/machines/snapshot_backing_integration_test.go)
use a synthetic offline capture of two 128 MiB disks and a real disposable
PostgreSQL database.

## Reproduced behavior

Five independent changes to the database each admitted both operations
before the fix. Each case used a fresh fixture.

| Change after successful capture | Earlier recovery catalog |
| --- | --- |
| Missing reservation | Failed to scan the entire list |
| Premature reservation release | Offered all three local actions |
| Reservation reduced from 256 MiB to 255 MiB | Offered all three local actions |
| Missing capture operation | Offered all three local actions |
| Different data digest with a valid recomputed manifest pin | Offered all three local actions |

A second fixture lost the reservation after delete admission. The node
received both a delete command and authorization. A third fixture reduced
the reserved size after capture admission and before dispatch. It also
received a command and authorization.

## Corrected behavior

At `065f254f5`, the [local backing check](../../internal/machines/snapshot_backing.go)
binds the snapshot to its capture command, completion time, result manifest
and digest, and the receipt of the original hold. It compares the current
unreleased charge with the two logical lengths rounded together to MiB.
Admission holds the rows through the decision.

The [recovery view](../../internal/machines/snapshot_recovery.go) keeps
the affected item visible, disables local restore, publication and deletion,
and reports the inconsistent reservation or capture evidence. The view
counts live references by snapshot identity even if the charge is missing.
The tests check that refusal creates no machine, operation, publication
reservation or transfer or restore reference.

At `0f56e9fee`, [capture authorization](../../internal/machines/snapshot_delivery.go)
also checks the charge against the original stopped filesystems before
delivery, authorization and completion. Existing restore and export requests
can replay their historical admissions after charge loss, but pending work
cannot dispatch. The existing references remain visible. A separately
verified publication continues to offer and admit remote restore.

## Verification and limits

A clean archive of `0f56e9fee` passed vet, the machines race suite and
34 selected top-level tests with the integration tag and race detector,
without skips. Go 1.27.3 ran on macOS ARM64. PostgreSQL 16 used a private
Unix socket with TCP disabled. The server stopped and the temporary
cluster was removed.

```sh
go vet ./internal/machines
go test -race -count=1 ./internal/machines
go test -p 1 -race -tags integration -count=1 -timeout=5m \
  -run '^Test(Snapshot|PublicationAdmission|PublicationRestoreSourceUnavailable|PublicationDefaultDisabled|PublicationPendingSlot|PublicationDispatch|PublicationDelivery)' \
  ./internal/machines
```

The corruption was injected in disposable database fixtures. The tests
exercise control-plane admission with synthetic node receipts. They do
not read physical disk contents, repair damaged accounting or establish
independent-host recovery. At this revision a malformed manifest still
failed the catalog read. The [follow-up](s22-manifest-recovery-2026-12-14.md)
isolates that damage in the recovery projection. The installed interrupted
capture and independent restore tests for SNP-11 and SNP-04 remain open.

## File sync after interrupted local capture

The [capture writer](../../internal/hostruntime/persistent_snapshot_linux.go)
can find a complete copy of either disk when replaying an interrupted
capture. The original process may have stopped between copying the last
byte and syncing the file. On `39524513a`, replay checked the size and
hash and continued without syncing the existing file. Syncing the
directory alone does not establish that the copied data reached storage.

The [Linux regression](../../internal/hostruntime/persistent_snapshot_capture_replay_linux_test.go)
interrupted capture before the file sync, first for the root disk and then
for the data disk. Before the fix, both replays returned success without
reaching the expected sync. Replay now syncs the verified file through
the same open descriptor before proceeding. Injecting an error immediately
before that sync prevented publication of the pair seal. The original
intent, disk charge and source fence remained in place.

After the fixture removed the injected error, replay synced and reused
the same inode. The snapshot stayed pending until the fixture wrote the
ready record. The disk charge remained. In separate cases a one-byte
partial copy of either disk blocked two consecutive attempts. Both left
the partial file and intent unchanged.

Ten selected snapshot tests passed three times without skips on Linux
arm64 with Go 1.27.3. The [restore tests](../../internal/hostruntime/persistent_snapshot_restore_liveness_linux_test.go)
included 33 process interruptions per run. Both slice 5f journal path
guards passed separately. Linux amd64 compilation and vet passed.

The isolated test workspace used byte copies because it lacked reflink
support. Capture interruption and sync errors were simulated. This
does not establish recovery from power loss, actual writeback failures
or malformed journals. The scope remains a source-host disk pair from
a cleanly stopped machine. No running memory or application consistency
is covered. Installed interruption evidence for SNP-11 remains open.
