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
