# Host path inventory (SEC-16)

This is the inventory behind [SEC-16](findings-register.md#sec-16): every
`path/filepath.Join` and `path.Join` call in `internal/` and `cmd/` (non-test
files, `GOOS=linux`), and every filesystem path built without Join (see
[below](#paths-built-without-join)), classified by where each argument comes
from. It is produced by the source analysis in `internal/hostpath` and
enforced by `TestHostPathInventoryGuard`; this page is a summary of the run at
the #655 review head. Regenerate the full per-site table with:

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
| `internal/releasebuild` | 22 | 12 | 6 | 2 | 2 |
| `cmd/shapebox` | 20 | 1 | 19 | 0 | 0 |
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
| **Total** | **915** | **323** | **44** | **546** | **2** |

The SEC-65 harness (`hostpathtest.RunRecords` in `internal/hostpath/hostpathtest/records_linux.go`, imported only by test files) adds joins below a test's own `t.TempDir()` layout; the guard classifies the whole `hostpath/hostpathtest` package as category (a) through `configPackages`, with that reason.

The two unresolved sites are in the release build tool (`releasebuild.readLicenseFiles` and
`releasebuild.moduleComponent`): module cache paths built from the
repository's own `go.mod` with `escapeModule`. Three (c) sites keep
unvalidated leaves by review: `hostpath.Join` (the central validator checks
its own arguments), `hostruntime.fleetRetiredRoutePath`, which has no
product caller yet (only the fleet route retention tests call it; the product
reader `retiredRoute` checks owner and id before its own join), and
`releasebuild.vendoredComponents` (the release build tool joins keys of the
repository's own vendor `manifest.json`, each of which must be a file
`listFiles` found in that directory first). All five are listed in
`reviewedSites` with the exact leaves reviewed, so a change at the site (a new
caller, a new argument) fails the guard again.

`vendoredComponents` was category (a) before the #655 review: its
`var manifest map[string]vendorEntry` is filled only through
`strictJSON(raw, &manifest)`, and a variable with no assignment had no origin,
which counted as a constant. That is the one product site the review's
soundness fixes (below) moved.

## Paths built without Join

The guard also covers path text that reaches a filesystem call without
`filepath.Join`: every path argument of the `os` and `golang.org/x/sys/unix`
calls in `fsSinks` (open, create, read, write, remove, rename, mkdir, stat,
readlink, link, chmod, chown, mount and their `*at` forms) that is built with
`+` or `fmt.Sprintf` around a `/` literal, directly or through a local
variable assigned in the same function. At this commit there are 57 such
sites (10 (a), 31 (b), 16 (c), all validated); the dump lists them after the
join sites. Concatenations that do not reach a listed call (map keys, prefix
comparisons, URLs, CIDRs) are not checked.

## Category (c) values and their proof

"Leaves" counts every (site, origin) pair that reaches the value. Directory
entry names (290 leaves) are omitted from this table; they are all validated
by the readdir contract.

| Category (c) value | Leaves | Proof |
|---|---:|---|
| `address of manifest taken in releasebuild.vendoredComponents` | 1 | release build tool: a key of the repository's own vendor `manifest.json` that must be a file `listFiles` found in that directory (reviewed site, leaves pinned) |
| `checkpoint.Manifest.CheckpointID` | 31 | regexp checkpoint.identifier |
| `checkpoint.ResumeIdentity.OperationID` | 173 | regexp checkpoint.ownerID |
| `checkpoint.Source.DiskOwnerOperationID` | 121 | regexp checkpoint.identifier |
| `checkpoint.Source.StartOperationID` | 21 | regexp checkpoint.identifier |
| `checkpoint.Source.SuspendOperationID` | 5 | regexp checkpoint.identifier |
| `closure parameter id in localhelper.Serve` | 12 | regexp hostruntime.operationPattern in (*hostruntime.PersistentFleet).runQualification in (*hostruntime.PersistentFleet).RunQualification |
| `closure parameter id in localhelper.Serve` | 2 | regexp hostruntime.operationPattern in hostruntime.Fence |
| `closure parameter id in localhelper.Serve` | 12 | regexp hostruntime.operationPattern in hostruntime.RunWithPolicy |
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
| `hostruntime.RecoveryRuntimeContext.OwnerOperationID` | 3 | equal to hostruntime.RecoveryGraphNode.OwnerOperationID (equal to hostruntime.fleetEntry.Owner (regexp hostruntime.operationPattern)) |
| `hostruntime.RestartSpec.CommandSHA256` | 5 | regexp hostruntime.digestPattern |
| `hostruntime.RestartSpec.OperationID` | 27 | regexp hostruntime.operationPattern |
| `hostruntime.RestartSpec.PreviousCommandSHA256` | 5 | regexp hostruntime.digestPattern |
| `hostruntime.RestartSpec.PreviousOperationID` | 12 | regexp hostruntime.operationPattern |
| `hostruntime.ShutdownEvidence.StartOperationID` | 3 | equal to hostruntime.PersistentStatus.OperationID (regexp hostruntime.operationPattern) |
| `hostruntime.SnapshotCommand.OperationID` | 1 | regexp hostruntime.operationPattern |
| `hostruntime.SnapshotCommand.SnapshotID` | 10 | regexp hostruntime.operationPattern |
| `hostruntime.SnapshotCommand.SourceStartOperationID` | 4 | regexp hostruntime.operationPattern |
| `hostruntime.SnapshotRestoreSpec.OperationID` | 25 | regexp hostruntime.operationPattern |
| `hostruntime.SuspendCommand.CheckpointID` | 2 | regexp hostruntime.operationPattern |
| `hostruntime.TransitionCleanupCommand.DiskOwnerOperationID` | 4 | regexp hostruntime.operationPattern |
| `hostruntime.fleetEntry.OperationID` | 7 | regexp hostruntime.operationPattern |
| `hostruntime.fleetEntry.Owner` | 127 | regexp hostruntime.operationPattern |
| `hostruntime.guestExecIntent.ExecID` | 6 | equal to validated parts[0] (regexp hostruntime.operationPattern) |
| `hostruntime.guestFileIntent.FileID` | 5 | regexp hostruntime.operationPattern |
| `hostruntime.ordinaryCleanupShard.ID` | 3 | regexp hostruntime.operationPattern |
| `hostruntime.poolClaim.ID` | 3 | regexp hostruntime.operationPattern |
| `hostruntime.poolClaim.Namespace` | 1 | reviewed |
| `hostruntime.resumeRetirementObject.Name` | 2 | reviewed |
| `machines.Command.OperationID` | 34 | regexp machines.commandID |
| `machines.RuntimeObservation.OperationID` | 1 | regexp machines.commandID |
| `nodeclient.checkpointState.Phase` | 2 | reviewed |
| `nodeclient.checkpointState.SHA256` | 2 | equal to validated hash (regexp nodeclient.qualificationHex64) |
| `nodeclient.deletionState.OperationID` | 1 | equal to machines.Command.OperationID (regexp machines.commandID) |
| `nodeclient.execState.ID` | 1 | regexp nodeclient.qualificationHex32 |
| `nodeclient.fileState.ID` | 1 | regexp nodeclient.qualificationHex32 |
| `nodeclient.qualificationProgress.Key` | 2 | regexp nodeclient.qualificationHex32 |
| `nodeclient.stopState.OperationID` | 1 | equal to machines.Command.OperationID (regexp machines.commandID) |
| `parameter components of hostpath.Join` | 1 | the central validator itself (reviewed site) |
| `parameter fleetDir of hostruntime.fleetRetiredRoutePath` | 1 | no product caller (reviewed site, leaves pinned) |
| `parameter id of (*hostruntime.PersistentFleet).FenceQualification` | 3 | regexp hostruntime.operationPattern in (*hostruntime.PersistentFleet).fenceQualification |
| `parameter id of hostruntime.Run` | 12 | regexp hostruntime.operationPattern |
| `parameter id of hostruntime.fleetRetiredRoutePath` | 1 | no product caller (reviewed site, leaves pinned) |
| `parameter owner of hostruntime.fleetRetiredRoutePath` | 1 | no product caller (reviewed site, leaves pinned) |
| `parameter root of hostpath.Join` | 1 | the central validator itself (reviewed site) |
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
| `TestSEC16ConsoleTailRefusesHostileRuntimeIDs`, `TestSEC16ConsoleTailRefusesHostileOwners`, `TestSEC16ConsoleTailDoesNotFollowPlantedLinks`, `TestSEC16ConsoleTailRefusesPlantedParentLink` | `openConsoleTail`, the guest console tail's only entry point (CKP-12, [#663](https://github.com/Shapehost/shapebox/pull/663): `<consoleDiagnosticsRoot>/<owner>/<runtime>.log`), with the diagnostics root moved below the temporary root | every hostile runtime id refused with nothing created; a hostile owner element is refused, falls back to the non-fleet `base` tail, or (`//<id>`, `./<id>`, which clean to the valid owner's own workspace) uses that owner's tail, never another directory; symlinks to the sentinels planted at the root, the owner directory, the tail file, the rotated half and every runtime and owner name the pruning enumerates are refused, replaced or skipped, and a link planted at the live tail name disables the tail; a symlink planted as a parent of the diagnostics root (with the root's own directory present or missing) is refused before anything is created through it ([SEC-69](findings-register.md#sec-69)); no sentinel created, changed, deleted, opened or read |
| `guestexec`, `guestfile`, `guestexecjob`, `machines` `TestSEC16HostileComponentsRefused` | the command validators | every hostile identifier refused |
| `internal/release` `TestSEC16HostileEntryPathsRefusedByExtract` | `Extract` with a trusted-key-signed manifest naming a hostile path | `ErrInvalid`; nothing created beside the destination |
| `internal/hostruntime` `TestSEC65HostileRecordsRefusedByHelperReaders`; `internal/serviceinstall` `TestSEC65HostileRecordsRefusedByForwardingDrain`; `internal/nodeclient` `TestSEC65HostileRecordsRefusedByNodeJournals` (all through `hostpathtest.RunRecords`) | over full fixtures written by the product writers: the helper's network pool claims, guest exec and file journals, ordinary cleanup journal, resume retirement plan, reboot inventory and recovery runtime context; the forwarding drain's guest file and stopped-status records; the node agent's checkpoint, stop, deletion, guest exec, guest file and qualification history journals | for a symlink to a byte-identical copy at the record and each ancestor, a foreign root, hard links, a FIFO, device, socket or directory, an oversized record, mode 0640, a foreign owner and a record exchanged with a symlink or FIFO while the reader runs: a typed refusal, no sentinel opened or read, nothing changed beside the planted object, no call blocking ([SEC-65](findings-register.md#sec-65)) |
| `internal/hostruntime` `TestSEC65QualificationLane*` | `FenceQualification`, `RunQualification`, `LookupQualification` and `RunWithPolicy` over an inspection-valid fleet with the qualification lane set up by `laneWorkspace` and a policy observer | a well-formed id reaches past validation; every hostile component is refused with `ErrInvalid` with nothing touched; links planted at the fleet and lane journal names are not followed |
| `internal/hostruntime` `TestSEC82HostileRecordsRefusedByMoreHelperReaders`, `TestSEC82AncestorAndRootRacesAgainstHelperReaders`, `TestSEC82HistoryBarriersStayOnOpenedDirectories` | Snapshot, export, restart and settled-suspend history through their production readers | Genuine records replay with the expected state. Invalid records produce a recognized refusal. Moving the workspace after the first file sync leaves the remaining reads and directory syncs on the opened tree. |
| `internal/hostruntime` `TestSEC82ProfileUsesCheckedFilesThroughHashAndBudget`, `TestSEC82RunWithPolicyProtectedInputs` | Serial and paired validation of protected profile files | Renaming the inputs after the checked open leaves hashing and the disk budget on the original files. Read-only and executable modes remain valid. A symlink in the input path is refused without opening the test sentinel. |
| `internal/hostruntime` `TestSEC82RunWithPolicyWorkspaceBusy` | [Release-pinned offline inputs](../reports/sec82-route-suspend-2026-12-15.md#reproducing-the-selections), a workspace lock and a linked recovery fence | The public call refuses the invalid release before locking, reports contention for the pinned pair and rejects the fence after locking. The operations-journal subtest uses a fixture host generation and checks that the linked intent is refused before runner dispatch. |
| `internal/hostruntime` `TestSEC82RunWithPolicyDelegatedJournal` | [Dedicated offline systemd guest](../reports/sec82-delegated-policy-2026-12-28.md) with a real delegated cgroup and a fixture policy digest | The fenced public operation reaches the observer and returns `ErrFenced` before and after the linked intent. Its presence produces `ErrRecoveryRequired` with no receipt, change or sentinel access. |

Profile verification holds each checked descriptor through the read. That guarantee ends when validation returns. It does not extend to later launches or to a separate caller that opens a path again. Both release-pinned tests need `SHAPEBOX_TEST_POLICY_ARTIFACTS` to name the protected inputs. The delegated test additionally requires the explicit `SHAPEBOX_TEST_POLICY_DELEGATED` opt-in.

What is not exercised at run time is listed in [SEC-82](findings-register.md#sec-82).

## Limits of the analysis

- It is flow-insensitive for fields: a field validated by one function counts
  as validated everywhere. The runtime suites check that the entry points call
  the validator.
- A validator counts only where its verdict decides a refusal (#655 review):
  an invalid value must force an `if` or tagless `switch` case condition true,
  a bool return false or an error return non-nil, through `!`, `&&`, `||`,
  `== nil`/`!= nil`, `len(m)` comparisons and variables the verdict is stored
  in. An inverted, discarded or logged verdict, a conjunction in a refusing
  condition (`strict && !re.MatchString(x)`) and a check of a slice or split
  of the value (`name[:32]`, `strings.Split(name, "/")[0]`) do not validate
  it; trimming a constant prefix or suffix does. Whether the caller of a
  `Valid() bool` or an error-returning validator acts on it is not checked
  (the runtime suites do).
- Writes the assignment index cannot see are not trusted (#655 review): a
  value received from a channel and `new(string)` are unresolved; a local
  whose address is taken is a less-trusted out-parameter unless the function
  validates it (a root operator flag such as `flag.StringVar(&dir, ...)` is
  configuration, as is an out-parameter in a configuration package); a field
  whose address is taken is unresolved; every exported field of a type passed
  to `encoding/json.Unmarshal` or `(*json.Decoder).Decode` is less trusted,
  tagged or not; a struct conversion `T2(t1)` carries `t1`'s field origins
  into `T2`; an assignment to a package-level variable inside a function is
  an origin of that variable.
- A function used as a value (a method value, a function stored in a
  variable or field) is an entry point whose parameters must be validated in
  the function itself, whatever its static callers pass. A function passed as
  a call argument is followed to the calls the callee makes through that
  parameter, also when the callee passes it on and through interface
  methods; a parameter that is stored or used otherwise is an entry point.
- Not modelled: `copy` into a slice, `reflect`, `unsafe`, writes through a
  pointer parameter of a module function into the caller's struct fields
  other than through `&x.F`, and decoders other than `encoding/json`.
- `hostruntime.Profile` is a configuration type, but the fleet derives
  per-owner copies whose `Workspace` is `filepath.Join(<fleet dir>, owner)`
  with a validated owner; that join is a (c) site with its proof. A value
  derived from such a `Workspace` later is classed (a): the console tail's
  owner element (`filepath.Base(workspace)`, `console_tail_linux.go`) is one.
  `openConsoleTail` checks it with `operationPattern` itself, and the console
  tail suites above exercise it with the hostile set.
- It analyzes `GOOS=linux` files only (the host is Linux); darwin-only files are not scanned.
- Interface calls are matched by method name and signature spelling without
  parameter names, which over-approximates callers. (Before the #655 review
  the spelling included names, so an interface that named its results
  differently from the method never matched and the method looked like an
  entry point.)
