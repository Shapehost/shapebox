# Publication import abort — 14 November 2026

Status: implemented and source-tested; live interrupted-import acceptance pending. This does not close the full M4 or M0–M7 gates.

A user can abort a never-started publication restore through `POST /v1/projects/{project}/machines/{machine}/publication-restore-abort` with a stable request `key`, or `vmctl user publication-restore-abort --machine ... --request ...`. Admission persists a distinct abort operation and denies fresh import/start grants. Command delivery remains available so a node can discover an abort requested before its first command acknowledgment.

An independent node watcher cancels reconstruction and joins helper/backend calls before recording drain. The helper receives a dedicated grant bound to the exact abort digest, original command/node generation and abort operation. Cleanup does not require current storage credentials or current artifact readiness. The helper records an immutable closing tombstone, fences delayed imports/starts, joins only the matching seal, verifies disk ownership and removes only the exact recorded pair. It checks device, inode, owner, mode, link count and size; unknown or substituted files remain held. Partial-unlink replay fsyncs the owned directory and records a durable removal receipt.

Only the exact helper receipt releases the machine reservation and publication import reference. Remote objects and their charge remain unchanged. If authenticated runtime evidence wins a race with an already-issued start grant, the abort becomes explicitly superseded and releases nothing itself; normal lifecycle/deletion retains responsibility. No normal boot or deletion receipt is fabricated for an aborted import.

## Validation

First isolated Linux Go 1.27.3 pass:

- `go test -p 1 -race -count=1 -timeout=5m ./internal/hostruntime ./internal/executiongrant ./internal/localhelper -run 'Publication|FleetCloseWaitsForImportSeal'`: passed (2.311 / 1.029 / 1.152 seconds).
- `go test -p 1 -tags=integration -race -count=1 -timeout=5m ./internal/machines ./migrations -run 'PublicationRestore|Publication.*Restore|RestorePublication|ImportAbort'`: passed with real PostgreSQL (19.830 / 2.595 seconds).
- `go test -p 1 -race -count=1 -timeout=5m ./internal/nodeclient ./internal/userclient ./internal/httpapi ./cmd/node-agent ./cmd/vmctl`: passed (node 20.456 seconds).
- 30 Python publication/restore/paired/cancellation/crash fixture tests passed. Review found and fixed an observation race: the fixture now checks absent prepared/start markers using lstat before and after the imported chunk read.

Final HTTP/PostgreSQL integration passed in 27.816 seconds. Affected vet checks, Linux builds and Darwin ARM64 CLI build passed. All 600 implementation/harness hashes match the lab source. The 30 Python fixture checks also passed inside the Linux VM. Guest-agent SHA-256 is unchanged (`d6f4b1735d1d56fcf7bcbf7f27933ad42cf3ce0e2384e23e4cee65e72a5a974e`), permitting reuse of the qualified guest candidate.

Coverage includes missing/replaced/symlink/hardlinked/extra disks, late grants, lost replies, canceled/joined work, exact accounting, pre-ACK delivery, startup races and explicit supersession. Live exact-process interruption remains a separate gate.

## Remaining limits

When a crash leaves materialized disks before their ownership record is durable, this path does not infer ownership from their names or UID. It retains reservations and refuses cleanup. An empty or absent pair is safe to abort; a complete ownership record enables exact partial-import cleanup. Closing the initial allocation crash window requires a separately qualified allocation/journaling change.

Independent storage/second-host qualification, comprehensive import crash recovery, remote retention/GC, full RAM/session snapshots and full milestone acceptance remain open.
