# Host path inventory (SEC-16)

This is the inventory behind [SEC-16](findings-register.md#sec-16): every
`path/filepath.Join` and `path.Join` call in `internal/` and `cmd/` (non-test
files, `GOOS=linux`), classified by where each argument comes from. It is
produced by the source analysis in `internal/hostpath` and enforced by
`TestHostPathInventoryGuard`; this page is a summary of the run at the commit
that added it. Regenerate the full per-site table with:

```sh
HOSTPATH_INVENTORY=/tmp/host-path-inventory.tsv go test -count=1 -run TestHostPathInventoryDump ./internal/hostpath
```

## Categories

- **(a) constants or configuration**: constants, package variables and
  tables, fields of the root-owned configuration types listed in
  `inventoryTables.configTypes`, and the root operator's command-line flags.
  The one-run lab tools (`m3teardown`, `d03teardown`, `m3purge`, `m5purge`)
  are listed as configuration packages: their inputs are compiled-in specs and
  their own root-owned plans, tracked in the LAB register group.
- **(b) host-generated**: integers, hex encodings, temporary directories, and
  values the host builds itself; fields only ever assigned from (a)/(b) values
  are followed to every assignment and composite literal.
- **(c) less trusted**: fields of records decoded from the wire or from disk
  (any struct field with a `json` tag outside the configuration types),
  parameters of entry points that have no static caller in the analyzed code
  (called through a function value, an interface or by another process),
  directory entry names and link targets.

A (c) value is **validated** when an accepted validator is applied to it:

- a package-level regular expression whose pattern `hostpath.SafePattern`
  accepts (anchored, bounded to at most 255 bytes, printable ASCII without `/`
  or `\`, never matching `""`, `.` or `..`); the analysis compiles and checks
  each pattern itself, so a loose pattern such as `^[a-z./]{1,64}$` is not
  accepted;
- a function that only returns such a match (for example `guestfile.ValidName`);
- `hostpath.Component`, `hostpath.ID` or `hostpath.Join`, the central
  validator added for new code;
- two reviewed multi-component path validators, `release.validPath` and
  `hostruntime.rebootPath`;
- equality with a validated value in a refusing comparison (`x.F != y.G` in a
  refusing `if`, `x.F == y.G` in a bool `return`);
- for a directory entry name, the kernel contract: readdir never returns `.`,
  `..`, `/`, NUL or more than NAME_MAX bytes. What the name points to (a
  planted symlink or FIFO) is the open's concern; see the planted-link tests.

For a record field the validator may be anywhere in the analyzed code (the
convention is the command's `Valid` method, which every entry point calls
first); the runtime suites below show that the entry points do call it.

## Summary

| Package | Sites | (a) | (b) | (c) | unresolved |
|---|---:|---:|---:|---:|---:|
| `internal/hostruntime` | 638 | 195 | 5 | 438 | 0 |
| `internal/nodeclient` | 86 | 51 | 2 | 33 | 0 |
| `internal/serviceinstall` | 45 | 10 | 0 | 35 | 0 |
| `internal/releasebuild` | 22 | 13 | 6 | 1 | 2 |
| `cmd/vmctl` | 20 | 1 | 19 | 0 | 0 |
| `internal/m3teardown` | 18 | 3 | 0 | 15 | 0 |
| `internal/installer` | 16 | 14 | 2 | 0 | 0 |
| `internal/cprecovery` | 11 | 11 | 0 | 0 | 0 |
| `internal/d03teardown` | 9 | 2 | 0 | 7 | 0 |
| `internal/hostpath` | 9 | 2 | 6 | 1 | 0 |
| `internal/soak` | 9 | 8 | 1 | 0 | 0 |
| `internal/m5purge` | 8 | 0 | 0 | 8 | 0 |
| `cmd/android-acceptance` | 6 | 6 | 0 | 0 | 0 |
| `internal/m3purge` | 5 | 0 | 0 | 5 | 0 |
| `cmd/node-agent` | 3 | 3 | 0 | 0 | 0 |
| `internal/guestfilestreamidentity` | 3 | 3 | 0 | 0 | 0 |
| `cmd/lab-publication-verify` | 2 | 0 | 2 | 0 | 0 |
| `internal/guestdesktopbridge` | 2 | 0 | 1 | 1 | 0 |
| `internal/diagnostics` | 1 | 1 | 0 | 0 | 0 |
| `internal/localhelper` | 1 | 1 | 0 | 0 | 0 |
| `internal/release` | 1 | 0 | 0 | 1 | 0 |
| **Total** | **915** | **324** | **44** | **545** | **2** |

The two unresolved sites are in the release build tool (`releasebuild.readLicenseFiles` and
`releasebuild.moduleComponent`): module cache paths built from the
repository's own `go.mod` with `escapeModule`. Two (c) sites keep
unvalidated leaves by review: `hostpath.Join` (the central validator checks
its own arguments) and `hostruntime.fleetRetiredRoutePath`, which has no
product caller yet (only the fleet route retention tests call it; the product
reader `retiredRoute` checks owner and id before its own join). All four are
listed in `reviewedSites` with the exact leaves reviewed, so a change at the
site (a new caller, a new argument) fails the guard again.

## Category (c) values and their proof

"Leaves" counts every (site, origin) pair that reaches the value. Directory
entry names (290 leaves) are omitted from this table; they are all validated
by the readdir contract.

| Category (c) value | Leaves | Proof |
|---|---:|---|
| `parameter components of hostpath.Join` | 1 | the central validator itself (reviewed site) |
| `parameter fleetDir of hostruntime.fleetRetiredRoutePath` | 1 | no product caller (reviewed site, leaves pinned) |
| `parameter id of hostruntime.fleetRetiredRoutePath` | 1 | no product caller (reviewed site, leaves pinned) |
| `parameter owner of hostruntime.fleetRetiredRoutePath` | 1 | no product caller (reviewed site, leaves pinned) |
| `parameter root of hostpath.Join` | 1 | the central validator itself (reviewed site) |
| `checkpoint.Manifest.CheckpointID` | 31 | regexp checkpoint.identifier |
| `checkpoint.ResumeIdentity.OperationID` | 173 | regexp checkpoint.ownerID |
| `checkpoint.Source.DiskOwnerOperationID` | 121 | regexp checkpoint.identifier |
| `checkpoint.Source.StartOperationID` | 21 | regexp checkpoint.identifier |
| `checkpoint.Source.SuspendOperationID` | 5 | regexp checkpoint.identifier |
| `closure parameter id in localhelper.Serve` | 2 | regexp hostruntime.operationPattern in (*hostruntime.PersistentFleet).runQualification in (*hostruntime.PersistentFleet).RunQualification |
| `closure parameter id in localhelper.Serve` | 2 | regexp hostruntime.operationPattern in hostruntime.Fence |
| `closure parameter id in localhelper.Serve` | 2 | regexp hostruntime.operationPattern in hostruntime.RunWithPolicy |
| `guestexec.Command.ExecID` | 3 | regexp guestexec.idPattern |
| `guestexec.RetirementEntry.ExecID` | 8 | regexp guestexec.idPattern |
| `guestexecjob.Command.JobID` | 2 | regexp guestexecjob.idPattern |
| `guestfile.Command.FileID` | 3 | regexp guestfile.identifier |
| `hostruntime.CheckpointCleanupCommand.DiskOwnerOperationID` | 4 | regexp hostruntime.operationPattern |
| `hostruntime.CheckpointCleanupCommand.StartOperationID` | 5 | regexp hostruntime.operationPattern |
| `hostruntime.CheckpointColdOrigin.ColdCommandSHA256` | 5 | regexp hostruntime.digestPattern |
| `hostruntime.CheckpointColdOrigin.ColdOperationID` | 5 | regexp hostruntime.operationPattern |
| `hostruntime.CheckpointColdOrigin.SourceDiskOwnerOperationID` | 103 | regexp hostruntime.operationPattern |
| `hostruntime.CheckpointPin.CheckpointID` | 8 | regexp hostruntime.operationPattern |
| `hostruntime.ExportCommand.PublicationID` | 6 | regexp hostruntime.operationPattern |
| `hostruntime.ExportCommand.SnapshotID` | 3 | equal to snapshotexport.SourceSpec.SnapshotID (regexp snapshotexport.snapshotPattern) |
| `hostruntime.ExportStatus.State` | 3 | reviewed |
| `hostruntime.OrdinaryResumeCleanupCommand.DiskOwnerOperationID` | 3 | regexp hostruntime.operationPattern |
| `hostruntime.PersistentOwnership.OperationID` | 19 | regexp hostruntime.operationPattern |
| `hostruntime.PersistentStatus.OperationID` | 9 | regexp hostruntime.operationPattern |
| `hostruntime.RecoveryOwnerClaim.OwnerOperationID` | 1 | regexp hostruntime.operationPattern |
| `hostruntime.RecoveryOwnerProfile.OwnerOperationID` | 5 | regexp hostruntime.operationPattern |
| `hostruntime.RecoveryRequest.OperationID` | 7 | regexp hostruntime.operationPattern |
| `hostruntime.RecoveryRootComponent.Path` | 9 | hostruntime.rebootPath |
| `hostruntime.RecoveryRuntimeContext.OperationID` | 3 | regexp hostruntime.operationPattern |
| `hostruntime.RecoveryRuntimeContext.OwnerOperationID` | 3 | equal to hostruntime.RecoveryGraphNode.OwnerOperationID (regexp hostruntime.operationPattern) |
| `hostruntime.RestartSpec.CommandSHA256` | 5 | regexp hostruntime.digestPattern |
| `hostruntime.RestartSpec.OperationID` | 27 | regexp hostruntime.operationPattern |
| `hostruntime.RestartSpec.PreviousCommandSHA256` | 5 | regexp hostruntime.digestPattern |
| `hostruntime.RestartSpec.PreviousOperationID` | 12 | regexp hostruntime.operationPattern |
| `hostruntime.ShutdownEvidence.StartOperationID` | 3 | equal to hostruntime.PersistentStatus.OperationID (regexp hostruntime.operationPattern) |
| `hostruntime.SnapshotCommand.OperationID` | 1 | regexp hostruntime.operationPattern |
| `hostruntime.SnapshotCommand.SnapshotID` | 10 | regexp hostruntime.operationPattern |
| `hostruntime.SnapshotCommand.SourceStartOperationID` | 4 | regexp hostruntime.operationPattern |
| `hostruntime.SnapshotRestoreSpec.OperationID` | 25 | regexp hostruntime.operationPattern |
| `hostruntime.TransitionCleanupCommand.DiskOwnerOperationID` | 4 | regexp hostruntime.operationPattern |
| `hostruntime.fleetEntry.OperationID` | 7 | regexp hostruntime.operationPattern |
| `hostruntime.fleetEntry.Owner` | 127 | regexp hostruntime.operationPattern |
| `hostruntime.guestExecIntent.ExecID` | 6 | equal to validated parts (regexp hostruntime.operationPattern) |
| `hostruntime.guestFileIntent.FileID` | 5 | regexp hostruntime.operationPattern |
| `hostruntime.ordinaryCleanupShard.ID` | 3 | regexp hostruntime.operationPattern |
| `hostruntime.poolClaim.ID` | 3 | regexp hostruntime.operationPattern |
| `hostruntime.poolClaim.Namespace` | 1 | reviewed |
| `hostruntime.resumeRetirementObject.Name` | 2 | reviewed |
| `machines.Command.OperationID` | 4 | regexp machines.commandID |
| `machines.RuntimeObservation.OperationID` | 1 | regexp machines.commandID |
| `nodeclient.checkpointState.Phase` | 2 | reviewed |
| `nodeclient.checkpointState.SHA256` | 2 | equal to validated hash (regexp nodeclient.qualificationHex64) |
| `nodeclient.deletionState.OperationID` | 1 | equal to machines.Command.OperationID (regexp machines.commandID) |
| `nodeclient.execState.ID` | 1 | regexp nodeclient.qualificationHex32 |
| `nodeclient.fileState.ID` | 1 | regexp nodeclient.qualificationHex32 |
| `nodeclient.qualificationProgress.Key` | 2 | regexp nodeclient.qualificationHex32 |
| `nodeclient.stopState.OperationID` | 1 | equal to machines.Command.OperationID (regexp machines.commandID) |
| `parameter id of (*hostruntime.PersistentFleet).Delete` | 10 | regexp hostruntime.operationPattern in (*hostruntime.PersistentFleet).lookup |
| `parameter id of (*hostruntime.PersistentFleet).DeleteRetainedStopped` | 13 | regexp hostruntime.operationPattern in (*hostruntime.PersistentFleet).retainedPeer |
| `parameter id of (*hostruntime.PersistentFleet).FenceQualification` | 3 | regexp hostruntime.operationPattern in (*hostruntime.PersistentFleet).fenceQualification |
| `parameter id of (*hostruntime.PersistentFleet).LookupRetainedStopped` | 6 | regexp hostruntime.operationPattern in (*hostruntime.PersistentFleet).retainedPeer |
| `parameter id of (*hostruntime.PersistentFleet).Start` | 17 | regexp hostruntime.operationPattern in (*hostruntime.PersistentFleet).StartProfile in (*hostruntime.PersistentFleet).StartNetwork |
| `parameter id of (*hostruntime.PersistentFleet).StopAuthorized` | 4 | regexp hostruntime.operationPattern in (*hostruntime.PersistentFleet).lookup |
| `parameter id of (*hostruntime.persistentSession).CaptureCheckpoint` | 2 | regexp hostruntime.operationPattern |
| `parameter id of (hostruntime.LinuxRunner).Run` | 10 | regexp hostruntime.operationPattern in hostruntime.validPoolIdentity in hostruntime.NewPersistentNetwork in hostruntime.newProfilePersistentNetwork |
| `parameter id of hostruntime.Run` | 2 | regexp hostruntime.operationPattern |
| `release.Entry.Path` | 2 | release.validPath |
| `serviceinstall.<anon:forwarding_runtime_linux.go:336>.Owner` | 127 | regexp serviceinstall.regexpOperation |
| `serviceinstall.<anon:forwarding_runtime_linux.go:337>.OperationID` | 1 | regexp serviceinstall.regexpOperation |
| `serviceinstall.<anon:forwarding_runtime_linux.go:463>.StartOperationID` | 1 | regexp serviceinstall.regexpOperation |
| `serviceinstall.ForwardingSnapshot.BootID` | 10 | regexp serviceinstall.bootPattern |
| `serviceinstall.forwardingFileIntent.StartOperationID` | 1 | regexp serviceinstall.regexpOperation |

## Runtime suites

| Suite | What it calls | Asserts |
|---|---|---|
| `internal/hostpath` `TestComponentRefusesHostileComponents`, `TestIDRefusesEveryHostileComponent`, `TestJoinStaysBelowRoot`, `TestSafePattern`, `FuzzJoinStaysBelowRoot` | the central validator | typed `*ComponentError` wrapping `ErrUnsafeComponent`; no echo of the value |
| `internal/hostruntime` `TestSEC16HostileComponentsRefusedByHelperEntryPoints` | 23 public helper entry points taking an identifier (`PersistentFleet` start, inspect, stop, delete, retained-stopped, snapshot, suspended, qualification; `PersistentManager.Delete`/`StopAuthorized` for the second identifier; `Run`, `RunWithPolicy`, `Fence`, `Lookup`) | `ErrInvalid` for each of the 33 hostile components; nothing below the temporary base created, changed, deleted, opened or read (tree snapshot + inotify on the sentinels) |
| `TestSEC16HelperEntryControlsReachPastValidation` | the same calls with a well-formed id | not refused with `ErrInvalid`, so the refusal is the component's; six entries whose minimal fixture refuses first are listed explicitly (`Fence` and `Lookup` among them are isolated by the inspection-profile suite below) |
| `TestSEC16HelperEntryPointsDoNotFollowPlantedLinks` | the same calls with a well-formed id after planting `<id>` and `<id>.json`-style symlinks to the sentinels in nine state families | refusal; no sentinel opened |
| `TestSEC16InspectionEntryPointsRefuseHostileComponents` | `Fence` and `Lookup` over an inspection-valid profile (root-owned workspace below `/run`), which the minimal fixture above refuses first | `ErrInvalid` for each hostile component with nothing touched; a well-formed control id reaches the workspace (`Lookup` answers `ErrNotFound`, `Fence` succeeds) |
| `TestSEC16HostileComponentsRefusedByCommandValidators` | 15 helper command fixtures (suspend, resume, manifest, collect, cold recovery, ordinary cleanup/disposal/recovery, resume disposal, transition collect/resume/predecessor/terminal, snapshot, export) | every hostile component in every (c) field, nested included, is refused by `Valid` |
| `TestSEC16HostileFleetRecordRefused` | `Inspect`, `Stop`, `LookupRetainedStopped`, `Delete` over a planted fleet record whose owner is hostile | `ErrRecoveryRequired`; nothing touched |
| `TestSEC16ConsoleTailRefusesHostileRuntimeIDs`, `TestSEC16ConsoleTailRefusesHostileOwners`, `TestSEC16ConsoleTailDoesNotFollowPlantedLinks` | `openConsoleTail`, the guest console tail's only entry point (CKP-12, [#663](https://github.com/ccycv/agents-cloud/pull/663): `<consoleDiagnosticsRoot>/<owner>/<runtime>.log`), with the diagnostics root moved below the temporary root | every hostile runtime id refused with nothing created; a hostile owner element is refused, falls back to the non-fleet `base` tail, or (`//<id>`, `./<id>`, which clean to the valid owner's own workspace) uses that owner's tail, never another directory; symlinks to the sentinels planted at the root, the owner directory, the tail file, the rotated half and every runtime and owner name the pruning enumerates are refused, replaced or skipped, and a link planted at the live tail name disables the tail; no sentinel created, changed, deleted, opened or read |
| `guestexec`, `guestfile`, `guestexecjob`, `machines` `TestSEC16HostileComponentsRefused` | the command validators | every hostile identifier refused |
| `internal/release` `TestSEC16HostileEntryPathsRefusedByExtract` | `Extract` with a trusted-key-signed manifest naming a hostile path | `ErrInvalid`; nothing created beside the destination |

What is not exercised at run time is listed in [SEC-65](findings-register.md#sec-65).

## Limits of the analysis

- It is flow-insensitive for fields: a field validated by one function counts
  as validated everywhere. The runtime suites check that the entry points call
  the validator.
- `hostruntime.Profile` is a configuration type, but the fleet derives
  per-owner copies whose `Workspace` is `filepath.Join(<fleet dir>, owner)`
  with a validated owner; that join is a (c) site with its proof. A value
  derived from such a `Workspace` later is classed (a): the console tail's
  owner element (`filepath.Base(workspace)`, `console_tail_linux.go`) is one.
  `openConsoleTail` checks it with `operationPattern` itself, and the console
  tail suites above exercise it with the hostile set.
- It analyzes `GOOS=linux` files only (the host is Linux); darwin-only files are not scanned.
- Exported struct fields without a `json` tag that `encoding/json` would still
  decode by name are treated as host values; the code base tags every decoded
  field it was checked against.
- Interface calls are matched by method name and signature spelling, which
  over-approximates callers.
