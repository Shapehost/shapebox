# M5 G15: ordinary resume of a transition successor (19 November 2026)

Base: `codex/network-retention-integration` at `343c0bc5` (PR #489 merged),
merged forward to `5be8fa8e`. That brought in #494 (the minimal Linux profile:
G3's shape is now 1 vCPU, 512/512 MiB, 3072/512 MiB, chain 25472 MiB) and #483
(G4, which added a host-compatibility observer seam to `Resume`). The tests
use both.
Finding: G15 from the PR #489 review, runbook
[`m5-lab02-installed-transition.md`](../runbooks/m5-lab02-installed-transition.md)
step K.1. No lab access; nothing was sent to lab02.

## Answer

**It was a product bug in the helper, not a wrong K order.** The K order and
commands stay as they are. Three helper defects were on the K path; this PR
fixes all three:

1. The ordinary consumers on the successor path were fenced by the legacy
   transition fence, so K.1's ordinary resume was refused (`fleet_lookup`).
2. A transition owner kept its compute until K.2's collection, so the
   one-machine G3 fleet refused the resume (`fleet_capacity`) even with (1)
   fixed.
3. K.3's final cleanup re-retired the capture K.2 had already collected and
   failed on the removed payload (`ENOENT` from the store's `verifyLocked`).
   The new end-to-end test found this one. It was not in the G3 review.

The CP was already correct: it holds one compute row per machine and releases
it when the successor suspend completes. The CP is unchanged; a PostgreSQL
assertion now pins that behaviour.

## (1) Intended semantics

The design allows an ordinary resume of the successor checkpoint once the
transition runtime has exited into that successor. It does not wait for
collection.

- `docs/checkpoint-transition-launch.md:50-55`: "A successor suspension binds
  the transition runtime; its later ordinary v5 resume preserves the target
  artifact policy and drops the transition payload. Existing collection,
  ownership observation, disposal and final cleanup routes remain the recovery
  and resource-release mechanisms." Installed acceptance (`:86-89`) lists
  "successor suspend and ordinary resume, then receipt-backed collection and
  cleanup". The order is resume, then collection.
- `docs/checkpoint-transition-execution.md:184-186`: the composed PostgreSQL
  path is "transition running to successor suspend, ordinary resume, old
  capture collection, ordinary stop and final cleanup". `:126-127`: "ordinary
  successor resumes clear the transition payload". `:405-407`: "a successor
  capture continues through ordinary resume and stop".
- Helper collection already expects a live successor.
  `CollectTransitionCheckpoint` notes "Exact durable exit plus absent kernel
  resources is required even when a newer runtime is live". Its authority
  (`transitionCollectMatches`) requires the exact successor suspend receipt.

### What made the projection refuse

`readCheckpointProjectionBound` (`internal/hostruntime/checkpoint_projection.go:75-81`
at base) returns `ErrRecoveryRequired` whenever `transitionOwners`,
`transitionAuthorizations` or `transitionPredecessorDisposed` is non-empty.
Its comment reads: "Legacy mutation/recovery consumers remain closed until they
explicitly support v3". The fence keys on the records simply existing:

- The transition owner record (`<checkpoint>.ownership.json`, v3) and the
  `.transition-execution.json` authorization are written at I.5. Nothing
  removes them. K.2's collection moves the owner to `transition_retired` and
  keeps it (the existing collection test reads it back), and K.3 keeps it as
  history.
- So no settlement step was skipped. Collecting first does not help, and no
  K order reaches an ordinary resume. The fence was never relaxed for the
  ordinary successor consumers:
  - `PersistentManager.LookupResume`, through `PersistentFleet.Resume`, stage
    `fleet_lookup`;
  - `PersistentManager.Resume` at `manager_projection`;
  - `checkpointOpenLocked` after a helper restart;
  - the ordinary branch of `stopCheckpointAuthorizedLocked` (K.3's stop);
  - `Inspect` with no session.

  Only the successor **suspend** had been made transition-aware
  (`transitionSuspendParent`, over the accounting projection).
- `TestTransitionLaunchHTTPAndOrdinaryLifecycle` covers the order on the CP
  with synthetic node receipts, so the helper gap went unseen.

## (2) Compute accounting

**The compute is meant to be released when the successor suspend completes.**

- CP: `CompleteSuspend` (`internal/machines/checkpoint_delivery.go:213`) sets
  `compute_released_at` on the machine's single reservation row. This is the
  same row transition admission re-held
  (`checkpoint_transition_admission.go:174`). The ordinary resume re-holds it
  (`checkpoint_resume.go:163,247`). The CP never counts the transition's and
  the resume's compute together.
- Helper, at base: an ordinary owner releases compute on its exact resume exit
  (`exited` equals `owner.ResumeExit`). A transition owner instead stayed
  `active` until collection or a terminal copy disposal
  (`checkpoint_projection.go:814-821`), even though Suspend had recorded the
  same evidence: `RecordTransitionExit`, the `resume-exited` proof, and the
  successor receipt whose source exit is that proof.
  `PersistentFleet.Resume` adds the resume's compute to a usage in which the
  owner was already active. On the desktop shape that checked 4 vCPU /
  5120 MiB against 2 / 2560. On the minimal profile it checks 2 vCPU /
  2048 MiB against the 1 / 1024 fleet.
- Fix: a transition whose runtime exited into its exact successor is
  **settled** and holds no compute. Its old capture (2 copies) and target copy
  (1 copy) stay charged until K.2, exactly as before.

## The fix

`internal/hostruntime/checkpoint_transition_successor_projection.go` (new):

- `transitionSuccessorSettled(g, owner)`: true only if all of these hold:
  - the phase is `transition_exited` or `transition_retired`;
  - the runtime and exit are set, with no unlaunched, ambiguous or transition
    disposal;
  - the `transition-resumed` receipt exists, and its runtime equals the owner's
    runtime and exit runtime;
  - the `resume-exited` proof equals the owner's exit;
  - there is no stop intent, stopped record, terminal intent or ambiguous
    intent for that runtime;
  - there is exactly one complete successor suspend whose source exit is that
    exit and which passes the existing `transitionSuccessorJournalMatches`.
- `transitionHistorySettled(g)`: true if there are no transition records, or if
  all of these hold:
  - the terminal, ambiguous and disposal families are empty;
  - every owner is settled;
  - every authorization, transition resume intent and typed predecessor
    disposal belongs to a settled owner.
- `readCheckpointSuccessorProjection(ctx, p)`: the accounting projection, which
  is `ErrRecoveryRequired` unless the history is settled. With no transition
  records it equals `readCheckpointProjection`.

Consumers switched to it:

- `LookupResume`
- `PersistentManager.Resume`
- `checkpointOpenLocked`, which now also skips transition-consumed captures
  when it picks the suspended checkpoint
- the ordinary branch of `stopCheckpointAuthorizedLocked`
- `Inspect` with no session
- the close report of a helper shutdown with no session (`stopCheckpointLocked`;
  added in the independent review, see below)

`PersistentManager.Resume` also refuses a resume of the transition-consumed
capture before any claim.

Every other `readCheckpointProjection` consumer keeps the legacy fence:

- abort
- ordinary collect/cleanup
- cold recovery and disposal
- resume retirement and disposal
- ordinary cleanup pins
- retained peer
- cgroup-contained startup

`checkpoint_projection.go`: a settled owner no longer sets `g.active`.

`checkpoint_transition_cleanup_manager.go` (as revised in the independent
review): a typed pin whose projected owner is already `transition_retired` is
not retired again. A retirement replay re-verifies the store payload, which
K.2's collection (or this cleanup before a crash) has unlinked. Instead:

- the owner's prior disposals and transition disposal must be exactly the ones
  this cleanup would retire it with;
- the store's `CollectTransition` is called with that owner's hash, and it
  replays only a collection intent or receipt that names that owner.

`CollectTransitionCheckpoint` (K.2) does the same for its own retry. The
author's first version checked only the protected K.2 collection record and so
missed the crash cases; see the review section.

Every other step is unchanged: capture/backing/runtime removal (replays of
the collector's inode plans) and the final receipt checks.

### Fences and durability (#439/#453)

- No new write, journal, or rename.
- The new reader is the existing accounting projection, with its one directory
  barrier for every record read (#453). An ordinary lookup that reports a
  receipt therefore reports durable state, as before.
- The cleanup branch only reads: the protected collection record (already
  revalidated by the projection's `transitionCollectedDisk`) and the store
  receipt (`ReadTransitionCollectionMetadata`). The store's collection replay
  barrier (#439) is untouched.
- Any record outside a settled successor edge keeps every ordinary consumer
  `ErrRecoveryRequired`:
  - a running transition;
  - a crashed successor suspend (intent without receipt);
  - a stopped, terminal, ambiguous or never-launched transition;
  - an authorization or predecessor disposal that is not owned.
- The reboot-inventory transition refusal (#445) and its AST guard are
  unaffected.

### Behaviour changes to note

- `validateCheckpointTransitionProbe` requires `g.active`. A transition settled
  by its successor is no longer active, so a graceful-exit ownership probe of
  that transition is now refused. Before, the probe would have classified an
  already-settled runtime as "dead, requires terminal authority". After
  collection it was already refused.
- `g.active` for such a workspace is false after the successor suspend, where
  it used to be true. This is the intended compute release.

## (3) Runbook

The K section and the G15 row are updated:

- [`#g3-k1-resume`](../runbooks/m5-lab02-installed-transition.md) records the
  defects, the fix, and the helper accounting on the G3 fleet.
- K.1 adds pass criteria from `observe-holds.sh`:
  - after the suspend: `compute_holds` 0, `held_vcpus` 0;
  - after the resume: `compute_holds` 1, `held_vcpus` 1 (one machine of the
    minimal shape).

  A helper refusal is a stop.
- K.2 runs with the successor running.
- K.3 notes that the cleanup pins the collected capture and the helper
  verifies it.
- G15 is placed before G14/G12 in the order, because it changes `REV_S`.

The K order is unchanged. The new test shows that collecting before the
resume is also accepted (`collected-first`), but the runbook keeps the
designed order.

## Tests

### Linux root

New file `internal/hostruntime/checkpoint_transition_successor_resume_linux_test.go`.
The fixture is the on-disk transition fixture on the G3 (minimal-profile) shape, 1/512/512/3072/512:

- the F.3 predecessor retired and disposed;
- I.5 launched;
- a successor suspend written in Suspend's order by the shared
  `writeTransitionSuccessor`, which now also writes the backend capture and a
  store-verifiable payload;
- the helper fleet routes for the owner, the F.3 resume and the transition;
- fleet limits 1 vCPU / 1024 MiB / 25472 MiB;
- the G3 qualification reserve (1 / 1024 / 3584), with the host memory/statfs check recorded
  rather than measured.

`TestTransitionSuccessorOrdinaryResumeOnG3SizedFleet`:

- `live` and `reopened` (helper restart, no lock or session):
  - after the K.1 suspend: 0 vCPU, 21824 MiB, settled, and the legacy
    `readCheckpointProjection` still refuses;
  - the fleet resume, with only the host compatibility observation
    substituted (#483's seam), passes every fleet and manager gate;
  - it really claims the successor (`resume_claimed`, intent written) and
    stops at `backend_start`, where `checkpointSpace` refuses on the non-XFS
    test filesystem;
  - the claimed resume holds exactly 1 / 1024 / 25472;
  - the host check sees one machine plus the reserve.
- `collected-first`: K.2 then the resume is accepted (reaching `backend_start`), at 10880 MiB.
- `disk-below-chain`: at 25471 MiB the resume is refused at `fleet_capacity`
  and no route is written.

`TestTransitionSuccessorLifecycleThroughCleanup`:

1. K.1 admission, claim and intent by the real `resume` as above. The VMM
   launch is replayed as the backend and `Resume` record it: the
   prepared/launched/backing tree, `RecordResumeRunning`, the receipt.
2. Fleet lookup and `Resume` replay return the receipt; usage is 1 vCPU and
   25472 MiB.
3. K.2 collection with the successor running; 14528 MiB.
4. K.3 `StopAuthorized` of the ordinary resume, its replay, and `Inspect` of
   the stopped receipt; 0 vCPU.
5. `CleanupTransitionCheckpoint` with every pin, and its replay; no usage
   remains.

`TestTransitionSuccessorSettlementIsExact`:

- On disk: a running transition, and a successor receipt removed (crash
  before the receipt). Both keep compute held and the fence closed; the
  resume is refused.
- In memory, 16 single-field breaks. Each must unsettle the history. 12 also
  unsettle the owner itself and so keep its compute held; 4 are history-only.

`TestTransitionConsumedCaptureNeverResumes`: an ordinary resume of the capture
the transition consumed is refused at `manager_projection`.

### Other tests

Existing tests updated:

- `TestTransitionSuccessorCollectionRemovesOnlyConsumedEdge` now uses the
  shared successor helper.
- The fixtures gained an options struct (`checkpointFixtureOptions`: shape,
  profile artifact pins). Its zero value is the old fixture.

PostgreSQL: `TestTransitionLaunchHTTPAndOrdinaryLifecycle` now asserts:

- the successor `CompleteSuspend` releases the machine's compute;
- with the node capacity lowered to exactly that one reservation, the
  ordinary successor resume is admitted;
- after it completes, the node holds exactly one compute row.

The CP is unchanged; this pins the parity the helper fix mirrors.

### Results

All runs used disposable `golang:1.27.3` containers (privileged, root, `/root`
on tmpfs, Go build cache on a volume), with the source streamed from
`git ls-files` of this branch. The CP runs used a tmpfs `postgres:16.15`
(`max_wal_size=96MB`). The Docker host is arm64.

**New and changed helper tests (Linux root):** all pass.

- `TestTransitionSuccessorOrdinaryResumeOnG3SizedFleet`: 4 subtests.
- `TestTransitionSuccessorLifecycleThroughCleanup`.
- `TestTransitionSuccessorSettlementIsExact`: 2 on-disk cases and 16 matrix
  cases.
- `TestTransitionConsumedCaptureNeverResumes`.
- `TestTransitionSuccessorCollectionRemovesOnlyConsumedEdge`, plus the
  existing transition cleanup, collection and successor tests.

**Race:** `go test -race -p 1` of the G15 tests passes (181 s).

**Full `internal/hostruntime` package:**

- `go build ./...` and `go vet ./internal/... ./cmd/...` pass.
- The package was run without the two durable-transfer matrices (695 s):
  2681 PASS, 46 SKIP, 25 failing top-level tests.
- All 25 fail identically on base `343c0bc5`, run in the same container
  setup. The causes are environmental:
  - an arm64 host ("only qualified amd64 generation supported");
  - no reflink on tmpfs ("operation not supported", the cold-contained,
    cold-disposal and cold-launch families);
  - no exec from tmpfs (`TestCheckpointBinaryVersionSeparatesBoundedDiagnosticStream`);
  - the `internal/m3purge` owner-lock guard baseline
    (`TestOwnerLock*`, an earlier known failure on base).

**Durable-transfer matrices:**

- `TestHostruntimeTransferProcessDeathAtEveryDurableOperation` passes in full
  (1268 s).
- `TestHostruntimeTransferPowerLossAtEveryDurableBoundary` passes.
- `TestHostruntimeTransferIOErrorInjectionAtEveryDurableBoundary` is too slow
  here at full stride; it hit the 45-minute limit inside transition-repair. It
  was run with `AGENTS_HJ_STRIDE`, split by sequence:

| Sequence | Stride | Injections | Failing injections |
| --- | --- | --- | --- |
| transition-launch | 5 | 75 (5675 power-loss states) | 0 |
| transition-never | 10 | 20 | 0 |
| transition-repair | 10 | 100 (44543 states) | 0 |
| transition-disposal | 10 | 23 | 0 |
| resume-retirement | 10 | 14 | 0 |
| resume-disposal | 10 | 15 | 0 |
| ordinary-recovery | 10 | 24 | 0 |
| reboot-retirement | 10 | 5 | 0 |
| ordinary-disposal | 10 | 62 (22432 states) | 0 |
| ordinary-cleanup | 10 | 66 (26702 states) | 0 |

The first ordinary-disposal and ordinary-cleanup shard ran beside three other
privileged containers and failed in fixture setup ("prepare ordinary smoke
recovery required") before any injection. Run alone, both pass (804 s).

**PostgreSQL:** these pass:

- `TestTransitionLaunchHTTPAndOrdinaryLifecycle`
- `TestTransitionRecoveryHTTPAuthorityAndReplay`
- `internal/machines`
  `^Test(TransitionCollectionPreserves|TransitionDisposalReleases|TransitionAmbiguousExact|TransitionOwnershipObservation)`

`go vet -tags integration ./internal/httpapi/` is clean. Two CP mutations were
tried against the new assertion:

- Counting the machine's compute twice in the resume admission
  (`2*old.ReservedVCPUs`, `checkpoint_resume.go:181`) fails the changed test
  at the ordinary successor resume ("no eligible node capacity"). The base
  version of the test passes with the same mutation.
- Dropping the compute release in `CompleteSuspend` also fails it, but already
  at the fixture's first suspend, so it does not isolate the new assertion.

**Mutation testing of the helper change** (each mutation applied alone; the
G15 tests were rerun):

- **Killed (25):**
  - Fence and reader: M1 (the successor reader behaves as the legacy fence),
    M2 (compute held until collection), M3 (open does not skip the consumed
    capture), M4 (no consumed-capture guard in `Resume`), and M5–M9 (each of
    `LookupResume`, `Resume`, stop, `Inspect` and open reverted to
    `readCheckpointProjection`).
  - Cleanup: M10 (cleanup re-retires the collected capture).
  - Settlement predicate: S1 (phase), S2 (absent runtime, killed by the
    `owner-runtime-absent` case added for it), S3–S5 (unlaunched, ambiguous
    and transition disposal), S6 (exit equality), S8–S11 (stop, stopped,
    terminal and ambiguous intent), S12 (exactly one successor), S13 (failure
    families), and S14–S16 (authorization, resume intent and predecessor
    disposal ownership).
- **Survived, equivalent in reachable states (6):**
  - M11 (cleanup receipt owner) and M12 (cleanup retired phase): the
    projection already binds the store collection receipt to the host
    collection record, and that record's command to the current retired
    owner, through `readTransitionCollected` and `transitionCollectMatches`.
  - S7 (owner runtime equals the receipt runtime), S17 (successor exit equals
    the owner exit) and S18 (journal match): the projection refuses every
    transition-started suspend that fails `transitionSuccessorJournalMatches`,
    which checks these same fields.
  - S19 (launch receipt present): a missing receipt fails the runtime equality
    check.

  These clauses are kept as explicit bindings.
- After the merge forward (minimal shape; the resume driven through the
  #483 observer seam to `backend_start`), M1–M9 were rerun and are all killed
  again. The package rerun (without the two matrices) has 2682 PASS and the
  same 25 base failures. The matrices and the other mutations above ran on
  the pre-merge tree. That tree had the desktop shape, and the resume stopped
  at `manager_compatibility` before the claim.
- Removing a clause outright left four mutations that did not compile (an
  unused variable). They were rerun as `false &&` variants; the results above
  are those variants.

## Not proven here

- No real Firecracker restore. The host compatibility observation is
  substituted, and the real resume stops at `backend_start` after its claim
  and intent. The launch and running records are replayed through the same
  calls the backend and `Resume` make.
  The real KVM resume of a successor is K.1 itself on lab02 (W5).
- The host memory and filesystem check for the K.1 resume (`fleet_linux.go`)
  is recorded, not measured. G3's `data-fs` sizing covers it.
- Not changed and not tested (observed while reading; **both fixed in the
  independent review below**):
  - `stopCheckpointLocked` with no session (service shutdown) still reads the
    legacy projection. After any transition, helper shutdown with no live
    child therefore reports `ErrRecoveryRequired` as its close error. This is
    outside K, but it matters to r4 (G10).
  - A cleanup retried after a crash that followed its own store
    `CollectTransition`, but came before its receipt, appears to reach the
    same `RetireTransition` on a removed payload. That case has no host
    collection record, so this PR's branch does not cover it. It is not
    verified here.

## Independent review (20 November 2026)

Reviewed at head `29e6aa35`, then merged forward over #496, #497, #499/#502
and #500 (G18). No lab access.

### Verdict on the relaxed fence

No way was found for a non-settled, partial or crash-state record set to
satisfy `readCheckpointSuccessorProjection`, and none for compute to be
admitted while the transition runtime or its target copy is in use.

- **Every field binds.** The owner's runtime, its exit, the `resume-exited`
  proof and the successor's `SourceExit` are written by one Suspend after
  `CheckpointExit`. That is the same exact owned-process exit proof
  (`Stop()`, then `processExited && stopped`) that releases an ordinary
  owner's compute. The successor must carry this transition's operation ID
  as its start and pass `transitionSuccessorJournalMatches`.
  - Every crash point of the successor suspend is unsettled: intent only;
    capture published; `RecordTransitionExit`; `resume-exited` written. All
    of these have no receipt, so the count is 0.
  - A successor of a different transition, or a stale exit, fails the exit
    equality.
  - Two successors are impossible on disk (`sourceSeen`). An in-memory case
    now pins the count anyway.
  - A second transition that is not settled keeps the history unsettled
    (new case).
- **Survivors are equivalent in reachable states.** These author mutations
  survive: S7, S17, S18, S19, the nil exit check, the missing exit proof and
  the missing successor intent. The accounting projection already refuses
  every such state before the predicate runs: the suspended-without-intent
  check, `transitionSuccessorJournalMatches` on every transition-started
  suspend, and `validateTransitionProjection`.
- **CP parity holds.** The helper writes the successor receipt, and so
  releases compute, before it returns the suspend result. The CP's
  `CompleteSuspend` release comes after that. The window is therefore
  "helper free, CP still held", which is conservative. The CP never admits
  a resume while the helper still counts the transition.
  - The ordinary resume restores from the successor capture. The
    transition's target copy and old capture stay charged until K.2.
  - A graceful-exit ownership probe of the settled transition is refused in
    both cases. While the successor runs, the probe's open-ordinary-resume
    check refuses it. Once the successor has stopped, `g.active` is false.
- **The reboot fences are unchanged.** The reboot inventory has its own
  reader and still refuses every transition family (#445, AST guard green).
  The CP single-generation refusals (#464) are untouched.
- **`g.active` consumers.** The only accounting-projection consumers of
  `g.active` are fleet usage (the intended release), the transition probe
  (above), and the consumers moved to the successor reader. Every other
  consumer reads the legacy fence, which still refuses any transition record.

### Defects found and fixed

1. **K.2 and K.3 retried after a crash during their own store collection
   were refused.**
   - The cause was the store's `RetireTransition`. Its replay re-verifies
     the payload (`verifyLocked`), which `CollectTransition` had partly or
     wholly unlinked, so it returned `ENOENT`.
   - K.2 (`CollectTransitionCheckpoint`) had this defect before this PR.
   - For K.3, the author's collected-record branch covered only the
     "K.2 finished" case.
   - Fix: both collectors no longer retire an owner the projection already
     shows as `transition_retired`.
     - K.2: `transitionCollectMatches` binds that owner to the command's
       exact retired form.
     - K.3: the owner's prior disposals and transition disposal must equal
       the ones it would retire with.
     - The store's `CollectTransition(owner hash)` then replays only an
       intent or receipt naming that owner.
   - This replaces the author's branch.
   - Tests:
     - `TestTransitionCollectionRetryAfterStoreCollection`
     - `TestTransitionCleanupRetryAfterOwnStoreCollection`
     - the new HJ sequences below
   - Both tests fail on `29e6aa35` with `no such file or directory`.
2. **A collection replay could report success before the capture
   directory's removal was durable** (`checkpointRemoveArtifactFiles`; it is
   shared with ordinary collect and cleanup, and the defect predates this
   PR).
   - An I/O error at the capture `rmdir`, or at the directory fsync after
     it, left a retry that found the directory gone and returned with no
   parent barrier. A power loss could then resurrect an empty capture
   directory after K.2/K.3 reported success. Collection and cleanup would
   then fail closed; it is a liveness gap, not a safety gap, because the data
   unlinks were already durable.
   - Fix: a replay barriers the parent when the directory is gone, and the
     directory when a file is gone.
   - Found by the new `transition-collect`/`transition-cleanup` I/O-error
     rows: 4 failing injections each before the fix, 0 after. Mutation F1
     (no parent barrier) is killed there.
   - F2 (no file barrier) survives. On every transition path, the later
     `rmdir` plus parent barrier, or `removePersistentOwned`, covers it. It
     is kept as a cheap general barrier.
3. **Shutdown with no session after any transition reported
   `ErrRecoveryRequired`** (the author's follow-up, which matters to G10 r4).
   - `stopCheckpointLocked` now reads the successor projection.
   - A settled successor closes cleanly, exactly as the live helper's
     suspended successor already did.
   - An unsettled transition, or a claimed successor resume, still reports
     recovery.
   - Test: `TestTransitionSettledShutdownWithoutSession`. It has three
     cases, which kill R3 (legacy reader) and R4 (ignore `active`).

### New matrix rows

`hjSequences` gains two rows on the G3 shape:

- `transition-collect`: K.2 on the settled chain.
- `transition-cleanup`: K.3 with its own collection, without K.2.

The runtime trees under `persistent-disks` are excluded from the model.
`removePersistentOwned` unlinks them and fsyncs `persistent-disks` with raw
`unix` calls outside the `durableHook` seam, so the model cannot see that
real barrier. Routing it through the seam is a follow-up.

### Mutations

Each mutation was applied alone and the G15, review, collect and cleanup
tests were rerun.

**Killed (40):**

- M1–M9 (fence, reader and consumers).
- M10, now "re-retire a retired owner" in cleanup, and R1, the same in
  collect.
- REV-collect and REV-cleanup, the author's two collectors restored.
- R3 and R4 (shutdown).
- S1–S6, S8–S16, and S12b (`>= 1`).
- X3 (count successors of any start), X5 (owner identity), X6 (an unsettled
  owner skipped) and X7 (the terminated family).
- F1 (I/O matrix).

**Equivalent in reachable states (12):**

- S7, S7b, S17, S18, S19 and the nil exit check, as argued above.
- X1 (exit proof absent) and X2 (successor intent absent).
- X4: `owned` ignores the settled flag, which every owner already passed.
- X8: the history-wide predicate instead of the per-owner one, which is the
  same with one transition.
- X9: an existing line in the suspend loop; the owner is unsettled anyway.
- R2: the cleanup's retired-owner disposal check, which
  `transitionCleanupMatches` already binds.
- F2: see defect 2.

### Results (golang:1.27.3, privileged, root; arm64 Colima)

- **`internal/hostruntime`**, without the three matrices: head and base
  fail the identical 24 environmental tests (reflink cold families, the
  arm64 qualified-generation tests, the m3purge owner-lock baseline). Head
  adds 7 passing tests.
  - The 25th failure in the author's list, the binary-version exec test,
    passes here with `/root` mounted `exec`.
- **Targeted suite on the merged tree:** 32 top-level tests pass. They cover
  G15, review, collect, cleanup, never-launched, reboot transition refusals
  and the scan-barrier guards. `gofmt` is clean, and `go build ./...` and
  `go vet ./internal/... ./cmd/...` pass.
- **Process death:** every kind passes. `ordinary-cleanup` failed in fixture
  setup beside parallel containers (the author's note), and passes run
  alone (116 deaths).
- **Power loss:** all 12 sequences have 0 violations; the two new rows have
  72 and 97 states.
- **I/O errors** at stride 10: all 12 sequences have 0 failing injections.
  The new rows have 18 and 23 injections.
- **The new rows at full stride (stride 1)**, on the merged tree:
  - `transition-collect`: 175 injections, 16938 states.
  - `transition-cleanup`: 228 injections, 33627 states.
  - Both have 0 failing injections.
  - 28 and 35 retries failed closed with `ErrRecoveryRequired`, which the
    harness allows: a poisoned record, or a read barrier that failed during
    the retry itself.
- **PostgreSQL 16.15** (tmpfs, `max_wal_size=96MB`), on the merged tree:
  - `TestTransitionLaunchHTTPAndOrdinaryLifecycle`
  - `TestTransitionRecoveryHTTPAuthorityAndReplay`
  - the four `internal/machines` transition tests and G18's three cancel
    tests

  All pass. `go vet -tags integration` is clean.

### Remaining follow-ups

- Route `removePersistentOwned` (`persistent_delete_linux.go`) through the
  `durableHook` seam, so the model can check the `persistent-disks` removal.
- A two-transition chain (a second transition from the successor) has no
  on-disk fixture. The predicate and the open skip handle it by
  construction, but X8 cannot be killed without one.
