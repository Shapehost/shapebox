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
