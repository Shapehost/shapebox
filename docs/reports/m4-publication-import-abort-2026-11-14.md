# Publication import abort — 14 November 2026

Status: bounded live import-abort acceptance passed at `6cdb67c438d39354a8d5c03bb799b79362c743a4`. This does not close the full M4 or M0–M7 gates.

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

Coverage includes missing/replaced/symlink/hardlinked/extra disks, late grants, lost replies, canceled/joined work, exact accounting, pre-ACK delivery, startup races and explicit supersession. Live exact-process interruption passed as detailed below.

## Live acceptance

Run `service-split-4cb9df1b2f5f` passed in **1173.557880 seconds**, with cleanup verified and 49 guest executions. After the source machine, local snapshot and earlier restored machine were deleted, publication `d93df0a4048b070eb2b8aa40fd457e22` admitted import operation `ad7fac0a28d885a13aaf3a2015243dbb` for machine `37d7374320bd52dc507ba1317ee6031e`.

The fixture observed an exact nonzero **8 MiB** reconstructed root chunk, paused the exact node process through a pidfd, and repeated the observation. The chunk SHA-256 was `d98f994b426d3ac57cfef191c91b7c1b432929ea680b8c9c16bfd8aad0dad804`; prepared and runtime-start records were absent. Abort operation `0c7162c0012879bad2ea2cd580bcce64` replayed identically, and machine/import/remote holds remained before drainage. Resuming the same process allowed cancellation, join, helper cleanup and CP receipt acceptance. The guest never booted, both owned disks were removed, and only the target machine reservation/import reference was released. Node/helper/gateway identities and configuration were preserved, and peer checks passed.

Receipt order, 13 November UTC: requested `23:27:24.827580`, drained `23:27:25.098794`, helper removal `23:27:25.128188450`, CP release `23:27:25.146565`. These are one observed trace, not latency guarantees. Original command digest: `b7322f34e7b64ec5bca4252f8d14b5fc619623345b2e9453dabeec80ad6cca72`.

The remote 3072 MiB charge and objects remained after import abort. A subsequent separate scratch reconstruction verified the entire published pair, then deleted exactly **41** known disposable objects. Only then did the fixture explicitly dispose of the remote charge. This proves abort preserved the publication; it does not implement product GC or boot the aborted import.

All **600 implementation/harness hashes** matched before and after, with no source changes during the run. Current parent containers, services and firewall matched the before-run snapshot. Earlier historical baseline differences are not claimed repaired. See [acceptance and full receipt](evidence/m4-publication-import-abort/acceptance.json), [source comparison](evidence/m4-publication-import-abort/source-verification.json), and parent [before](evidence/m4-publication-import-abort/parent-before.json)/[after](evidence/m4-publication-import-abort/parent-after.json).

## Review and delivery

Source review of the integrated CP/node/helper paths found no remaining blocker. The observer race was fixed and regression-tested before the committed live run. [PR #74](https://github.com/ccycv/agents-cloud/pull/74) contains this increment; no hosted workflow was added.

## Remaining limits

When a crash leaves materialized disks before their ownership record is durable, this path does not infer ownership from their names or UID. It retains reservations and refuses cleanup. An empty or absent pair is safe to abort; a complete ownership record enables exact partial-import cleanup. Closing the initial allocation crash window requires a separately qualified allocation/journaling change.

Independent storage/second-host qualification, comprehensive import crash recovery, remote retention/GC, full RAM/session snapshots and full milestone acceptance remain open.
