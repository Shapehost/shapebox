# Hostruntime ownership-transfer journals: fsync faults, power loss and process death (M5-05)

Date: 2026-11-19 · Base: `codex/network-retention-integration` at `11cca350` (includes #439 `855710d4`, #437 and #450) · Scope: source level, `internal/hostruntime` plus one comment in `internal/checkpoint`. No lab access.

This follows PR #331 (process-death matrix at checkpoint-store boundaries) and PR #439 (fsync-error injection and a power-loss model for the checkpoint store). It applies the same discipline to the hostruntime journals that drive checkpoint ownership transfer:

- the transition launch, terminal and repair journals;
- resume retirement;
- transition, resume and ordinary disposal, with their repair generations;
- ordinary recovery and ordinary cleanup (#437);
- cold recovery;
- the persistent ownership records;
- the reboot recovery registry.

## Defects found and fixed

All six are the #439 bug class, or its "fsync retried after failure" variant. In each case a replay reported success, or went on to quarantine, unlink payload or act on a launch decision, on the strength of a record that a power cut could still remove.

| # | Where | Defect | Consequence before the fix | Fix |
|---|---|---|---|---|
| D1 | `readJournalMode(durable=true)` (`journal.go`), the `persistent-checkpoints` projection (`checkpoint_projection.go`), `readCheckpointCleanupFile` (`checkpoint_cleanup_manager.go`), `ordinaryReadAt` (`ordinary_resume_recovery_linux.go`), `ordinaryCleanupRead` (`ordinary_resume_cleanup_journal_linux.go`) | The "durable" read fsynced only the file. The other three readers fsynced nothing. Nothing fsynced the directory entry. Every Prepare loads `s.existing` and the predecessor intents through these readers, and every `Lookup*` reports success from them. | Lookups (`LookupCheckpointResumeRetirement`, `…Disposal`, `LookupTransitionTerminal`, `LookupOrdinaryResume*`, …) reported results whose names were only in the page cache. Replays acted on those records too: transition cleanup and cold recovery retire, collect and unlink on an `intent.json`/`drained.json`/`plan.json` replay. | Each reader fsyncs the file and its directory before the record is trusted. The projection takes one directory barrier before it reads any record. A failed barrier is returned, never retried. |
| D2 | `retirementWriteExactFrom` (`checkpoint_resume_retirement_linux.go`) | The equal-bytes replay returned `nil` without fsyncing the destination directory. The bytes were fsynced before the no-replace rename; the rename itself was not. | Used by resume retirement and disposal, transition never/repair/disposal/predecessor/ambiguous, and ordinary recovery and disposal. **Resume, transition and ordinary disposal replay the disposal intent with this call and then unlink `checkpoint-memory.bin` and the disks.** A power cut after a replay could leave payload deleted with no durable disposal intent. That is the premature-deletion defect #439 fixed in `Collect`. | The replay fsyncs the destination directory. |
| D3 | `writeColdRecoveryExact` (`checkpoint_cold_launch_manager.go`) | Same equal-bytes replay without a barrier (`kill-request`, `kill-issued`, `empty`, `intent`, `drained`, `receipt` records, and the `persistent-checkpoints` mirrors). | Cold launch and contained recovery replays drained, killed and removed files on unbarriered records. | Fixed through D1: the replay read is now `readCheckpointCleanupFile`, which barriers. |
| D4 | `writeExclusive` (`journal.go`), `ownershipWrite` (`persistent_ownership.go`) | An O_EXCL record whose write or data fsync failed was left in place with its full bytes. A replay compared those bytes, or fsynced them again, which on Linux returns success once the error has been reported, and accepted them. The comment said the next invocation fails closed; for byte-comparing replays it did not. | Covers `writeColdRecoveryExact`, every `readJournalMode` consumer, and the `.prepared`/`.launched`/`.containment` ownership records. Success could be reported for a record whose data never reached the disk. | A failed write or data fsync truncates the record to zero bytes (or, if truncation fails, unlinks it). An empty record never decodes, so every reader fails closed, as designed. |
| D5 | Quarantine rename in resume retirement, transition never/repair and the ambiguous executor (`Renameat2` + parent fsyncs), and ordinary disposal | Both parents were fsynced only right after a fresh rename. A replay that found the tree already in quarantine (a previous attempt died, or its fsync failed, after the rename) skipped both barriers. | The retirement receipt, and the store ownership commit (`Commit` → `RetireAfterResume…`), were published while the quarantine rename could still be undone by a power cut. Ordinary disposal unlinked payload from that state. | Both parents are fsynced on every pass, replay included. |
| D6 | Reboot recovery registry entry: `retireRegisteredRoot` (`reboot_retirement_executor_linux.go`) and the v2 cleaned-owner path of reboot collection (`reboot_collection_linux.go`, #437) | `mkdir <state>/<root-key>` was followed by an fsync of the state directory only when this call created it. A rerun after a death or a failed fsync found the entry, published `root.json` and its intents and results inside it (fsyncing only the entry's own directory), and reported success. Collection also deleted the cleaned owner's tree. | A power cut could remove the whole registry entry: the root fence, the retirement or collection intent and the result. For collection, that is after the payload was already deleted. | The state directory is fsynced whenever the entry exists, before anything in it counts. |

D1, D2, D4 and D5 are each caught by the matrices below, and each fails when only its fix lines are removed (see the revert table). D3 is covered by D1's revert row. D6 is fixed statically: its executor cannot run in this VM (see "Not run").

Also corrected: the `LookupTransitionOwnership` comment in `internal/checkpoint` called a plain read "durable". It now states that the read is volatile and that callers act only through the mutating calls, which barrier.

## Inventory and static audit

Every durable write or replay on these paths goes through one of these helpers, or through one of the loops listed after the table:

| Helper | Sequence | Replay / idempotent path | Status |
|---|---|---|---|
| `writeExclusive` | O_EXCL create → write → fsync → close → dir fsync | callers read first with `readJournalMode` or `readCheckpointCleanupFile` and skip on equal bytes | D1, D4 fixed |
| `retirementAtomicPublishFrom` / `retirementWriteExactFrom` | staging temp (truncate + rewrite) → fsync → staging dir fsync → `RENAME_NOREPLACE` → dst fsync → staging fsync | equal bytes → success | D2 fixed |
| `writeColdRecoveryExact` | equal bytes, otherwise `writeExclusive` | equal bytes → success | D3 fixed |
| `ownershipWrite` / `ownershipRead` | O_EXCL create → write → fsync → dir fsync | EEXIST → read (file + dir fsync) → equal bytes | barrier present; D4 fixed |
| `ordinaryCleanupWrite` (#437) | same as retirement publish, one directory | equal bytes → dir fsync | barrier present; read side D1 fixed |
| `writeRebootJournalWithHook` / `readRebootJournal` | `O_TMPFILE` → write → fsync → `linkat` → dir fsync; replay read fsyncs file and dir | registry entry mkdir | D6 fixed |
| `retirementEnsureDirectory`, `transitionEnsureDirectory`, `ordinaryCleanupDirectory`, `ownershipDir`, `checkpointDirectory` | mkdir → parent fsync, on every call | n/a | correct; now routed |

The loops are the quarantine renames (D5) and the payload unlink loops in resume, transition, predecessor, ambiguous and ordinary disposal, ordinary cleanup, cold launch, cold disposal and transition cleanup. Each unlinks a child and then fsyncs its parent. On an ENOENT replay they fsync the parent or remove the parent itself. None swallows an fsync error or loops on fsync.

Also checked, no defect:

- **Transition launch.** The core acts only on a fresh exclusive execution record and a fresh store claim (`fresh == false` refuses). The runtime starts after the resume intent's directory fsync.
- **Ordinary recovery and disposal executions.** They are always fresh (`execution-NN`), and the plan replays share their directory, so the barrier covers the plan before quarantine and unlink.
- **`persistent_recovery.go`.** It writes through `ownershipWrite`.

Residuals, documented and not changed:

- `retirementAtomicPublishFrom`: if the final staging fsync fails after the rename and the destination fsync, a later power cut may resurrect `.publish-<name>.tmp`. Staging is never authority, and any later inventory of the staging directory fails closed.
- A failed directory fsync is trusted to be sticky (ext4/jbd2 and XFS abort, btrfs aborts the transaction), as in #439. Data fsyncs are never retried on the same dirty pages: staging is truncated and rewritten, and in-place records are poisoned (D4).

## Seam

`internal/hostruntime/durable.go` adds `durableHook func(durableOp) error`, mirroring `internal/checkpoint/durable.go`. The two hooks are independent. The wrappers are `durableSyncFile`, `durableSyncDir`, `durableSyncDirFile`, `durableSyncFD` (file or directory), `durableNamespace` (create, rename, link, unlink, mkdir, rmdir), `durableTruncate`, `durableWriter` and `durableWriteAt`. They replace the direct calls in every helper and loop above.

When the hook is nil, each wrapper returns the original call: `durableWriter` returns the `*os.File` itself, and `Fd()`/`Fstat` are taken only on the hook path.

- `TestHostruntimeDurableSeamIsOnlyInstalledByTests` parses every non-test file. It fails on any assignment to, initialisation of, or address-of `durableHook`.
- `TestHostruntimeDurableSeamDefaultPathIsPassThrough` checks writer identity, identical results for write, truncate and fsync, identical errors on a closed file and on `fd -1`, and an unchanged namespace result.
- `TestHostruntimeDurableSeamHookOrderAndInjection` checks the before/after order, a suppressed operation (it does not run) and an ambiguous commit (it ran, and the error is reported).

## Harness

**Model** (`durable_model_linux_test.go`). It follows #439: volatile tree snapshots at each operation, and a durable model that changes only at successful barriers. Power-loss states are each directory's durable listing plus any subset of its unsynced changes (exhaustive up to 6 groups), with unsynced data lost, torn or complete. Three differences from #439:

1. **fsync poisoning.** After any failed or injected-failure data fsync, the inode is poisoned: a later fsync of it makes nothing durable until it is truncated to zero. This is how Linux behaves once a writeback error has been reported. It is what catches D4.
2. **Journal-atomic cross-directory renames.** A directory fsync that commits one side of a rename between two modelled directories commits the other side too. ext4 and XFS log both in one transaction. Without this, fsyncing the source parent first would make payload vanish from both directories, a state no journalling filesystem produces.
3. **Analytic checks.** States are checked analytically, not by reopening the executors on a materialised tree. Hostruntime journal records pin inode numbers throughout (plans, trees, executor identity), so a faithful re-execution would need inode-preserving restoration. Process death (live tree) covers re-execution instead.

The walk opens everything with `O_NOATIME`. The first version used `os.ReadDir`/`os.ReadFile`, and with it three fixtures refused (transition launch and repair, ordinary cleanup), even with inode pinning disabled. A no-op hook did not. The checkpoint store (`checkpoint-artifacts`) is excluded; #439's own matrices cover it.

**Sequences** (`durable_transfer_sequences_linux_test.go`). Each is a real fixture, plus the real Prepare and Execute, plus the control plane's retry rule:

- **transition-launch**: exclusive execution record, store claim, resume intent, start, running record, resumed receipt. The test backend publishes the prepared and launched ownership records through `ownershipWrite`.
- **transition-never**, and **transition-repair**, which waits for the original grant to expire as the repair contract requires.
- **transition-disposal**.
- **resume-retirement**, **resume-disposal**.
- **ordinary-recovery**: a retry after a durable execution intent is an explicit repair, sequence 1, bound to the prior execution digest.
- **ordinary-disposal** and **ordinary-cleanup**: a retry after a recorded execution is a repair of the next generation, bound to the last execution digest.
- **reboot-retirement**.

**Invariants**, checked in every power-loss state:

- A payload file (the copy's disks, memory and state, or the cleaned owner's root) may be missing only while that sequence's deletion intent is present with its full bytes. Retirement sequences have no deletion intent, so their payload must never be missing.
- A reported success is durable. The state equals the live tree that success was reported against, ignoring unpublished staging.
- A runtime starts only when its execution record and resume intent are durable in every state, and it never starts twice.
- A replay either converges on a result that a lookup returns unchanged, or fails closed with `ErrRecoveryRequired`.

**Matrices** (`durable_transfer_fault_linux_test.go`, `durable_transfer_death_linux_test.go`):

- **Power loss** at every operation of an uninterrupted run.
- **I/O errors.** For every operation:
  - an interruption with no I/O error (process death standing in for an in-process replay);
  - EIO and ENOSPC before it;
  - EIO after it, for every namespace operation, fsync and truncate (an ambiguous commit).
  
  Each is followed by the retry under the continuing durable model, then power loss at every point of both attempts.
- **Process death.** The existing crash children are armed by `armJournalDeath`, which SIGKILLs the child before its Nth journal operation (no deferred cleanup runs). The parent replays on the surviving tree. It checks payload against intent, convergence, lookup stability, or fail-closed refusal. N runs from 0 until the child completes.

## Results

All runs use `golang:1.27.3` with the source streamed, in a `--privileged` container (root) with `--tmpfs /root` and `TMPDIR=/root/tmp`. The memory cap is 1.25 GB per container (two at a time), or 2.0–2.4 GB for single runs.

**Power loss** (`TestHostruntimeTransferPowerLossAtEveryDurableBoundary`, final head): 10 sequences, 1,037 journal operations, 1,263 distinct power-loss states, **0 violations**, 14.7 s.

| Sequence | Operations | States |
|---|---|---|
| transition-launch | 102 | 119 |
| transition-never | 58 | 77 |
| transition-repair | 273 | 300 |
| transition-disposal | 67 | 88 |
| resume-retirement | 42 | 61 |
| resume-disposal | 43 | 57 |
| ordinary-recovery | 63 | 85 |
| ordinary-disposal | 185 | 226 |
| ordinary-cleanup | 190 | 234 |
| reboot-retirement | 14 | 16 |

**I/O errors and interruption** (`TestHostruntimeTransferIOErrorInjectionAtEveryDurableBoundary`): 2,486 injections and 623,535 power-loss states, **0 violations**.

| Sequence | Injections (stride) | States | Retries failed closed |
|---|---|---|---|
| transition-launch | 372 (1) | 27,987 | 366 (by design: an existing execution record refuses relaunch) |
| transition-never | 200 (1) | 26,787 | 0 |
| transition-disposal | 225 (1) | 32,671 | 0 |
| resume-retirement | 142 (1) | 15,440 | 0 |
| resume-disposal | 148 (1) | 15,680 | 0 |
| ordinary-recovery | 214 (1) | 33,263 | 0 |
| transition-repair | 500 (2) | 227,200 | 4 |
| ordinary-disposal | 311 (2) | 114,258 | 0 |
| ordinary-cleanup | 328 (2) | 129,140 | 0 |
| reboot-retirement | 46 (1) | 1,109 | 0 |

- No runtime was started twice.
- No launch started before its execution record and resume intent were durable.
- No payload file disappeared without a durable deletion intent.
- Every reported success was durable.
- Stride 2 (every other injection) bounds the three slow fixtures (66 min for that batch). The transition repair fixture waits about 30 s for the launch grant to expire.
- These matrices ran on the branch before the last harness-only commits: the `O_TMPFILE` identity in the model, which affects only the reboot row, and the quarantine test.

**Process death** (`TestHostruntimeTransferProcessDeathAtEveryDurableOperation`): 403 SIGKILL deaths. Every replay converged on a result that two lookups returned unchanged, except one transition-repair replay, which failed closed with `ErrRecoveryRequired`. No payload was missing without its intent.

| Kind | Deaths |
|---|---|
| transition-never | 31 |
| transition-repair | 27 (stride 8) |
| transition-disposal | 37 |
| resume-retirement | 31 |
| resume-disposal | 23 |
| ordinary-disposal | 124 |
| ordinary-cleanup | 116 |
| reboot-retirement | 14 |

**Revert sensitivity.** For each row, only that defect's fix lines were removed and the seam routing was kept. A script edited a copy of the tree, and the PR description lists the removed lines:

| Removed | Result |
|---|---|
| D1 read barriers | `TestJournalReplayReportsSuccessOnlyAfterADirectoryBarrier`: 5/6 rows fail (`readJournalMode`, `readCheckpointCleanupFile`, `writeColdRecoveryExact`, `ordinaryReadAt`, projection); the `ownershipWrite` control passes. I/O matrix at stride 3: 3 failing injections, where the `resume-disposed`/`transition-disposed` receipts are reported by a replay whose name is not durable. |
| D2 publish-replay barrier | The `retirementWriteExactFrom` row fails. The matrices alone stay green: D1's barriered Prepare reads re-fsync the same directories, so each fix masks the other. |
| D1 + D2 | I/O matrix at stride 2: 10 failing injections. Example: `abort#23 dirfsync publish:<id>.json`, then the replay unlinks `partial-memory.bin` with the disposal intent not durable (resume-disposal, 14 violations). Transition disposal: `root.ext4`/`data.ext4`, 35 violations. Ordinary disposal: 2 receipt rows. |
| D4 poison | `TestJournalFailedDataFsyncIsNeverAcceptedOnReplay`: 4/4 rows fail ("replay accepted a record whose data fsync failed"). |
| D5 quarantine barrier | `TestQuarantineReplayFsyncsBothParents`: 3/3 fail (resume retirement, transition never, ordinary disposal). |
| D6 registry barrier | Reboot I/O matrix: 4 failing injections ("registry entry … name not durable" after `EIO-after mkdir`, `abort`/`EIO`/`EIO-after dirfsync reboot-root`). |

**Package suites:**

- `gofmt -l`: clean.
- `go vet ./internal/hostruntime ./internal/checkpoint`: clean.
- `go build ./...` and `GOOS=darwin go build ./internal/hostruntime ./internal/checkpoint`: OK.
- `go test ./internal/checkpoint -run TestDurableSeam`: PASS (comment-only change there).
- On the final head, the seam, replay, quarantine and power-loss tests pass, as do the existing crash tests whose children are now armed:
  - `TestTransitionTerminalSubprocessCrashReplay`, `TestTransitionTerminalRepairProcessDeath`;
  - `TestClaimedRetirementSubprocessCrashReplay`, `TestResumeDisposalSubprocessCrashReplay`;
  - `TestOrdinaryDisposalSubprocessCrashRepair`, `TestOrdinaryCleanupSubprocessRepair`;
  - `TestRebootRetirementCrashReplayAtJournalBoundaries`;
  - plus `TestTransitionLaunchCoreClaimsOnceAndRecordsExactExecution`.
- Full `go test ./internal/hostruntime` (the two long matrices skipped, since they ran separately): 22 failures on head and the **identical 22 on base** `1782c1ed`. 20 are cold recovery and cold launch fixtures that need reflink (`FICLONE` returns `operation not supported` on tmpfs). 2 are host-generation tests that need a qualified amd64 host.
- `-race -p 1` (2.4 GB): PASS, no data race, 623 s. It covered the seam, replay, quarantine and power-loss tests (all sequences), and the resume-disposal and reboot rows of the I/O and process-death matrices.

## Not run / limits

- **Cold recovery and cold launch sequences.** Their fixtures need reflink, which this arm64 VM's filesystems lack, and they fail identically on base. Their writers (`writeColdRecoveryExact`, the cold unlink loops) are fixed statically and routed through the seam; D3 is covered by D1's revert row. There are no cold matrix rows.
- **Transition ambiguous and predecessor disposal executors.** Fixed by the shared helpers (D1, D2, D5) and routed, but not added as matrix rows.
- **Transition launch has no process-death row.** It has no crash child. Its interruption rows in the I/O matrix stand in, with deferred cleanup running.
- **Reboot collection (v2 cleaned owner).** D6 there is fixed statically; its executor needs the control-plane fixture. **Ordinary recovery has no death row** (no crash child).
- **Power loss is checked analytically.** Executors are not reopened on materialised crash states (records pin inode numbers). Process-death replays exercise re-execution on surviving trees.
- **Fixture quirks** (none is a defect in the code under test):
  - The ordinary fixtures record a historical source PID of 100 (`persistent_checkpoint_test.go`). In a container PID namespace a live thread can hold that PID, and Prepare then correctly refuses at `ordinary_resume_cleanup_pins_linux.go:29`. The death harness retries such a child on a fresh fixture: 0 retries in the final run, and the existing `TestOrdinaryCleanupSubprocessRepair` hit the same refusal once in one run.
  - The reboot fixtures create their root under `/root`. Without tmpfs there, `O_TMPFILE` returns `EOPNOTSUPP` on overlayfs, and `TestRebootRetirementCrashReplayAtJournalBoundaries` fails the same way on base.
  - The model walk must not perturb the fixtures. With plain `os.ReadDir`/`os.ReadFile`, three fixtures refused. A single read of any one path did not reproduce it, so the trigger is not pinned; with `O_NOATIME` reads none refuses.
- **No lab.** Helper and VMM boundaries under load, and real power cuts, remain lab items.

## Independent review (2026-11-19)

**Verdict:** D1–D6 are correct, and all but two of the rows are revert-sensitive (the two gaps are listed under follow-ups). The review fixed two things on the branch. First, a performance regression that D1 introduced in directory scans. Second, the same D1/D4 defect class in qualification provenance records, which gate transition launches.

### R1. D1 cost: one directory barrier per scan, not per record

D1 made `readJournalMode(path, true)` fsync the record's directory as well as the record. Ten scan loops call it once per record in the same directory:

- fleet entries, on every fleet operation, under `f.mu`;
- the smoke journal (`scanJournal`, up to 2048 records);
- the network pool and the restart lineage;
- the snapshot store, export, restore-reference and publication import/allocation scans;
- the resume fence.

On ext4, `fsync` of a directory always calls `ext4_force_commit`, a full jbd2 commit. Fast commit does not apply to directories. On XFS a directory fsync forces the log.

Benchmark: 200 records on the Docker VM's ext4-backed overlay, with a background writer emulating VM I/O. The PR head's per-record barrier took 160–210 ms, against 25–36 ms before the PR and 25–36 ms with the fix. With no background writer it was 24 ms against 17–22 ms. Extrapolated, the 2048-record journal costs about 1.6 s more per scan on a busy host.

**Fix.** Scans read with `readJournalFile` (the file fsync is kept) and call `syncDir(dir)` once, after the last read and before any record is trusted. That is the same guarantee: a directory fsync persists the directory's current listing, which contains every name read, because callers hold the profile or fleet lock. The projection already did this, but it barriered before its reads. Its `.resume-recovery.json` reads now use `readCheckpointCleanupData`, so they no longer add a barrier per record. `readPool` and `readRestartLineage` already ended in `syncDir(dir)`, so only their per-record barriers were dropped.

A per-process "fsync each directory once" cache was rejected. A record created later by another process, or left by a dead writer, would never be covered.

Tests:
- `TestJournalDirectoryScansFsyncTheDirectoryOnceAfterReading` covers fleet entries and `scanJournal`. It requires every record fsynced and exactly one directory barrier, issued after the last read.
- `TestJournalScanReadersBarrierTheirDirectory` is an AST guard. Every function that reads with `readJournalFile`, `readCheckpointCleanupData` or `readQualificationProvenanceData` must barrier the same directory expression after its last read. The projection is allowed to barrier before.

### R2. Qualification provenance: the D1 and D4 class on a launch-gating path

`capture.json` and `accepted.json` under `qualification-provenance/` are read by:

- `LookupQualificationProvenance`;
- the acceptance replay (`AcceptQualificationProvenance` returns the existing record as success);
- `LookupAcceptedQualificationProvenance`;
- transition evidence and current retirement, which gate a transition launch and a retirement on them.

The readers fsynced the file only. A writer that died between its file fsync and its directory fsync left a name that a power cut could remove after a launch had been authorized on it.

The writers wrote the record in place with `O_EXCL` and left the full bytes after a failed write or data fsync. A later read's fsync then succeeds on Linux, so the record was accepted (D4).

**Fix.**
- Both readers fsync the capture directory.
- The two capture scans read with `readQualificationProvenanceData` and call `qualificationCaptureBarrier` once.
- Both writers route through the seam and poison a failed record (truncate it, or unlink it if truncation fails), as `writeExclusive` does. Readers already refuse an empty record (`st.Size < 1`).

Tests:
- `TestQualificationProvenanceReadsBarrierTheCaptureDirectory` (4 rows).
- `TestQualificationProvenanceFailedFsyncIsNeverAccepted` (capture and acceptance).

### R3. Coverage

`ordinaryCleanupRead` (D1) had no row in `TestJournalReplayReportsSuccessOnlyAfterADirectoryBarrier`. Its revert was caught by nothing. Its replay twin, `ordinaryCleanupWrite`, has its own barrier. The row is added.

### Audit, no further defect

- **Completeness.** I checked every exact-match early return (`bytes.Equal`, `existing != nil`, `os.IsExist`, `EEXIST`) in `internal/hostruntime`:
  - every `s.existing` comes from a barriered `readJournalMode`;
  - `writeColdRecoveryExact` goes through `readCheckpointCleanupFile`;
  - `ownershipWrite`'s `EEXIST` goes through `ownershipRead` (file and directory);
  - every mkdir/`EEXIST` helper fsyncs its parent on every call.
- **The unrouted sequences, statically:**
  - *Cold launch and contained recovery.* `drained.json` is read through a barrier, and `intent.json` shares its directory and was completed before the drain. The fence in `persistent-checkpoints` was fully written, directory fsync included, before `intent.json`.
  - *Transition ambiguous and predecessor disposal.* The intent replays through `retirementWriteExact` (D2), the receipt through `readJournalMode`, and the unlink loop fsyncs each parent.
  - *v2 reboot collection.* D6 barriers before any registry read. A fresh entry gets mkdir and then an fsync. Intents, markers and results are published by `linkat` and then a directory fsync, and read through `readRebootJournal` (file and directory).
- **`checkpointResumeRetirement` current-writer `Revalidate`** reads `resume-intent.json` without a barrier. It is only a still-present check during execution. Prepare already read the intent durably through the projection. Not changed.
- **D4.** An empty or short record is refused by every reader:
  - `readCheckpointCleanupFile`, `ownershipRead`, `ordinaryReadAt`, `ordinaryCleanupRead` and the qualification readers check `st.Size < 1`;
  - every `readJournalMode(...) == nil` branch decodes and returns `ErrProfileConflict` or `ErrRecoveryRequired` on failure (14 sites checked);
  - the reboot inventory fails closed on undecodable records.

  An empty record is never treated as absent, so it is never re-created with different content. After a power cut the name may vanish, which is safe because nothing acted on it. The bytes may also survive torn or zero-filled, which fails to decode. Or they may survive complete, in which case the record is durable and is what the writer intended.

  Truncate-or-unlink is sound. A concurrent reader between the failed fsync and the truncate is excluded: writers and readers hold the profile flock (`persistentProfileLock`), or `f.mu` plus the fleet lock.
- **Seam.**
  - With a nil hook, each wrapper is exactly the original call. `durableWriter` returns the `*os.File`, and `Fstat`/`Fd()` are taken only on the hook path.
  - The guard rejects assignment, initialisation and taking the address in production files.
  - The writer-side poison truncation is a deliberate production change, not seam behaviour.
- **Model fidelity.** It is pessimistic where it matters:
  - No credit is given to a file fsync for its directory entry, or to a journal commit for unrelated directories.
  - A failed fsync vouches for nothing.
  - Poisoning is cleared only by truncating to zero. Linux would also write later new dirty pages, so the model is stricter than the kernel.

  Two limits are optimistic:
  - (a) With more than 6 change groups, only the empty, full, single-group and all-but-one subsets are enumerated.
  - (b) Unsynced data is lost, torn or complete as one choice per state, not per file. Uniform loss is the worst case for "intent present" invariants, but a mix such as receipt complete with intent lost is not enumerated.

  Neither hides a defect found here.

  **Cross-directory rename atomicity** holds on:
  - ext4: a directory fsync is a full jbd2 commit, and fast commit marks cross-directory directory renames ineligible;
  - XFS: a rename is one transaction, and a directory fsync forces the log to the directory's LSN.

  It was not assessed for btrfs. Cold recovery needs reflink, so the workspace is XFS (or btrfs). `HostGeneration.FilesystemType` is recorded but not restricted.

### Revert sensitivity (re-run on the review head)

Each row removes only that fix and keeps the seam routing.

| Removed | Result |
|---|---|
| D1 `readJournalMode` barrier | killed: `TestJournalReplay…/readJournalMode` |
| D1 `readCheckpointCleanupFile` barrier (covers D3) | killed: `readCheckpointCleanupFile` and `writeColdRecoveryExact` rows |
| D1 `ordinaryReadAt` barrier | killed |
| D1 `ordinaryCleanupRead` barrier | killed (new row; survived before the review) |
| D1 projection barrier | killed: `projection` row and the scan guard |
| D2 replay barrier | killed: `retirementWriteExactFrom` row |
| D4 `writeExclusive` truncation | killed: `TestJournalFailedDataFsyncIsNeverAcceptedOnReplay/writeColdRecoveryExact` |
| D4 `ownershipWrite` truncation | killed: `…/ownershipWrite` |
| D5: resume retirement, transition never, ordinary disposal | killed: `TestQuarantineReplayFsyncsBothParents` (one row each) |
| D5: ambiguous executor | **survives**: no fixture or row (follow-up) |
| D6: retirement executor (barrier only when created) | killed: reboot-retirement I/O matrix, `EIO-after#0 mkdir reboot-root` |
| D6: v2 collection | survives, as documented: static only, with no executor fixture |
| R1: every scan barrier (11 sites), and per-record barriers restored in fleet or journal | killed: scan guard or the once-after-reading test (13/13) |
| R2: capture or acceptance poison, read barriers, and the two capture-scan barriers | killed (6/6) |

### Results on the review head

All runs used `golang:1.27.3` in a `--privileged` container (root), with `--tmpfs /root`, `TMPDIR=/root/tmp`, the Go build cache on disk and a 1.5 GB cap.

| Run | Result |
|---|---|
| `gofmt -l`, `go vet` (hostruntime, checkpoint), `go build ./...`, `GOOS=darwin` build | clean / OK |
| Power loss, all 10 sequences | 1,038 operations, 1,264 states, **0 violations** |
| I/O errors and interruption, stride 3, all 10 sequences | 1,214 injections, 363,065 states, **0 failing injections**. Retries failed closed: transition-launch 122 (by design), transition-repair 3. |
| Process death, stride 3 | 200 deaths, PASS. One transition-repair replay failed closed. |
| `-race -p 1`: seam, journal, scan-barrier, replay, quarantine, qualification and power-loss tests | PASS, no data race |
| Full `go test ./internal/hostruntime` (I/O and death matrices skipped; they ran above) | 22 failures on head and the **identical 22 on base** `11cca350` under the same environment: reflink (`FICLONE`) cold fixtures and the qualified-amd64 host tests. |

Environment note: with `GOTMPDIR` on overlayfs, `go test` placed temp directories there and `TestRebootJournalPublicationIsExclusiveAndCanonical` failed on base with `EOPNOTSUPP` (`O_TMPFILE`). Keep the test temp directory on the `/root` tmpfs.

### Follow-ups (not in this PR)

1. A fixture and D5 row for the transition ambiguous executor's quarantine replay.
2. A v2 reboot collection executor fixture, so that D6 there becomes revert-sensitive.
3. Restrict `HostGeneration.FilesystemType` to XFS and ext4 (or assess btrfs) for the rename-atomicity assumption.
4. `captureDirectory(create)` mkdir/fsync is not routed through the seam.

## Commands

```
git ls-files -z --cached --others --exclude-standard | COPYFILE_DISABLE=1 tar --no-xattrs --null -T - -cf - | \
  docker run -i --rm --privileged --memory 1250m --tmpfs /root:rw,exec,size=900m,mode=0700 -e TMPDIR=/root/tmp golang:1.27.3 \
  bash -c 'mkdir /src && cd /src && tar -xf - && cd internal/hostruntime && mkdir -p -m 700 /root/tmp && \
    go test -count=1 -run "TestHostruntimeDurableSeam|TestJournal|TestQuarantineReplay|TestHostruntimeTransferPowerLoss" -v . && \
    AGENTS_HJ_STRIDE=2 go test -count=1 -timeout 110m -run TestHostruntimeTransferIOErrorInjection -v . && \
    go test -count=1 -timeout 110m -run TestHostruntimeTransferProcessDeath -v .'
```

`AGENTS_HJ_SEQUENCES=<name,…>` selects sequences, and `AGENTS_HJ_STRIDE=<n>` samples every nth injection or death.
