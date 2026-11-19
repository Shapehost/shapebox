# Multi-generation reboot contract: steps 1 and 2 (2026-11-19)

Design: [docs/design/multi-generation-reboot-contract.md](../design/multi-generation-reboot-contract.md)
(merged in #450, status "Proposed — requires human security review before implementation
steps 3+"). Base: `codex/network-retention-integration`. The work was written against `11cca350` and
rebased onto `d8f4c148`.

This change implements **only** steps 1 and 2 of design §7, as scoped by the workstream
brief: the real two-generation fixture, the two guards that the #450 review moved into step
2, and a two-connection race test for the fence/grant serialization that exists today.

**No production code changes.** The diff touches only `_test.go` files, one testdata golden
file and this report. Two existing test helpers gained default-off hooks (below). Nothing in
`docs/implementation-tracker.md` changed.

Not in this change: the version 3 DTOs and refusal gates that design §7 step 2 also lists
(`OldGenerations`, `RecoveryTransitionBinding`, `TestRebootV3RefusedEverywhere`). The brief
limited step 2 to the two guards and the race test. Those DTOs still have to land, refusing
everything, before step 3.

## Files

| File | Kind | What |
|---|---|---|
| `internal/hostruntime/multi_generation_lineage_test.go` | unit (portable) | The shared generation-pair constructor, its validity assertions, and the golden test |
| `internal/hostruntime/testdata/multi-generation-lineage.json` | golden | The pinned pair that the PostgreSQL fixture consumes |
| `internal/hostruntime/reboot_inventory_multi_generation_linux_test.go` | Linux root | Host lineage fixture (real executors) and the inventory refusal test |
| `internal/hostruntime/reboot_inventory_linux_test.go` | helper hook | `inventoryFixtureCompatibility` (nil by default) |
| `internal/hostruntime/reboot_inventory_resume_retirement_linux_test.go` | helper hook | `newRetiredResumeInventoryConfigured`; `newRetiredResumeInventory` calls it with `nil` |
| `internal/machines/reboot_multi_generation_lineage_integration_test.go` | PostgreSQL | Control-plane lineage fixture, refusal tests, dynamic incarnation check |
| `internal/machines/multi_generation_guards_test.go` | unit (portable) | Step 2 guards (a) and (b), each with its own mutation table |
| `internal/machines/reboot_fence_grant_race_integration_test.go` | PostgreSQL | Two-connection fence/grant race, both lock orders |

## Step 1: the real two-generation lineage

### One constructor, two consumers

`newMultiGenerationLineage` (hostruntime, test-only) builds the two qualification-lane
generations of one boot from observed facts: fleet profile, root and lane directory
identities, boot, machine ID, kernel, CPU, preflight policy, resource envelope, two helpers and
two delegated cgroups. Every digest comes from its preimage:

- the lane `ProfileSHA256` is `profileHash(qualificationLaneProfile(fleet))`;
- the artifacts are the fleet profile's;
- the lane workspace identity is the lane directory;
- `ResourceEnvelope.NodeExecutableSHA256` is the helper;
- the node generation digests are the generation hashes.

The root (fleet-base) generations that the transition evidence pairs with each lane are built
the same way.

#445 found that the existing transition fixture uses synthetic digests (its `ProfileSHA256`
is not a profile hash). That is why it could not form a registration. This constructor fixes
that.

- **Golden.** `TestMultiGenerationLineageGolden` builds the pair from fixed inputs, asserts
  validity, and compares the result byte-for-byte with
  `testdata/multi-generation-lineage.json`. The fixed inputs match the PostgreSQL control
  plane: `admissionFixture`'s artifact digests, the legacy shape, and the collection envelope.
  The PostgreSQL fixture reads that file (with `DisallowUnknownFields`) and re-checks every
  digest against its preimage. Constructor drift therefore fails the golden test before it can
  silently diverge from the control-plane fixture. Regenerate with
  `AGENTS_CLOUD_UPDATE_GOLDEN=1`.
- **Linux root.** The host fixture calls the same constructor with live identities: the real
  root and lane inodes, and the fixture's boot.

Validity assertions (`requireMultiGenerationLineageValid`, run on both the golden pair and the
live host pair):

- all four generations pass `rebootGenerationValid` and `transitionGenerationComplete`;
- both lane generations pass `qualifiedLaneBinding` against the same lane directory;
- neither root generation does (design §6, "root vs lane");
- `ValidateCheckpointTransitionDiff(policy, evidence) == nil`, and both environments pass
  `transitionEnvironmentValid`;
- the pair is equal in every B10 field (boot, machine ID, kernel, profile, lane device and
  inode, filesystem) and differs in helper and node generation digest.

The golden test also pins B1 at the DTO layer: `generationGraphMatches` binds a version 2
graph only to its own member.

### PostgreSQL lineage (`newMultiGenerationLineagePG`)

Everything below goes through the real control-plane functions. No row is emulated:

1. **Artifact approval.** `enrollment.ApproveArtifacts` approves the source and target
   artifact manifests.
2. **Source qualification.** The node is qualified on the source lane generation through the
   real `enrollment.Heartbeat` → `Challenge` → `AcceptQualification`, with a smoke receipt that
   passes `ValidQualificationEvidence`. The node becomes Ready on it. The design allowed direct
   row inserts if `AcceptQualification` could not be used under test. It could, so that
   fallback was not needed.
3. **Source lineage.** `Create` → `NextCommand` → `AckCommand` → `ObserveRuntime`. The runtime
   reports the owner's derived workspace profile hash, so every checkpoint binds the exact
   owner profile that a reboot graph derives. Then `Suspend` → `CompleteCheckpointDiscovery` →
   `AuthorizeSuspend` → `CompleteSuspend` → `Resume` → `disposalRetireAttempt`, which leaves a
   retired ordinary attempt.
4. **Helper upgrade on the same boot.** A second real qualification of the target lane
   generation, which becomes the current Ready generation.
5. **Transition.** `ApproveCheckpointTransitionPolicy` → `PrepareCheckpointTransition` →
   `AcceptCheckpointTransitionPreparation` → `admitCheckpointTransitionTx`. Then the
   predecessor disposal (request, prepare, authorize, complete) and `prepareTransitionResume` →
   `authorizeTransitionResume` → `completeTransitionResume`.
6. **Successor and collection.** The successor suspends on the target generation, then
   `requestTransitionCollect` → `authorizeTransitionCollect` → `completeTransitionCollect`.

`TestMultiGenerationLineageFixtureIsRealCollectedTransition` pins what that produced, from the
control plane's own rows:

- the machine has three incarnations, on the generations [source, source, target];
- each lane generation has exactly one accepted qualification whose
  `receipt->'host_generation'` is the exact preimage;
- the transition is in the design's **collected** class: an accepted attempt result, exactly
  one `collection` lifecycle row with a result, no pending or terminal-kind lifecycle row, a
  `checkpoint_resume_copy_releases` row released by the collection operation, the source
  checkpoint `retired`, and the successor `suspended` on the target generation;
- `assertIncarnationsQualified` passes (step 2, dynamic half).

`TestRebootRegistrationRefusesMultiGenerationLineage` drives the real `RegisterRebootRoot`.
Each graph is built from the database, as in #427's `newRebootLineage`: a route for every
incarnation (through `loadCommand`) and a manifest node for each checkpoint. Every case is
refused and writes no registration row:

| Case | DTO valid | Refusal |
|---|---|---|
| v2, source lane, graph with the source checkpoint | yes | `ErrConflict` |
| v2, target lane, graph with the successor checkpoint | yes | `ErrConflict` |
| v2, source lane, both manifests | no (B1: a v2 manifest must be on the qualified generation) | `ErrInvalid` |
| v2, target lane, both manifests | no (B1) | `ErrInvalid` |
| v1, source fleet-base (root) generation | yes | `ErrConflict` (B2: the root generation was never qualified) |

The test also pins two facts beforehand, through the same SQL that `validateRebootOwnership`
uses: both lane generations have an exact accepted qualification, and the held-owner query
holds the machine under each. So neither the qualification check nor held-owner omission is
what refuses.

**Finding: the v2 refusal is overdetermined.** This was checked with temporary, uncommitted
instrumentation of `validateRebootOwnership`:

- unchanged code refuses both v2 cases first at the per-incarnation rule B4
  (`reboot_ownership.go:135`);
- with B4 removed, the per-command rule B5 refuses;
- with both removed, the checkpoint-manifest closure refuses (`reboot_ownership.go:190`),
  because a v2 graph cannot carry the other generation's checkpoint (B1).

Accepting this lineage therefore needs B1, B4, B5 and the closure changed together, which
matches design steps 3 to 5. As the design says, step 1 has no production change to
revert-test. Removing a single CP rule leaves the test passing, by design.

### Linux-root lineage (`newMultiGenerationRoot`)

It is built on a real protected root (`/root` tmpfs), in order:

1. **Source lane.** `laneWorkspace` creates the lane. The **production qualification
   journal** (`run`) records the source lane generation in it, and the inventory request
   becomes version 2 (`qualification_lane`). This is the same pattern as
   `configureInventoryLane`, but with the shared constructor's full transition-grade
   generation.
2. **Checkpoint and retired attempt.** A real checkpoint is published through
   `checkpoint.Store`, and a claimed never-launched resume is created. The **production**
   never-launched retirement and copy-disposal executors run on it
   (`newRetiredResumeInventoryConfigured`, #413). **Baseline:** `InspectRecoveryInventory`
   accepts this root as a version 2 graph qualified on the source lane.
3. **Helper upgrade.** The production qualification journal runs again in the same lane, for
   the target lane generation.
4. **Transition launch.**
   - The `TransitionResumeCommand` is built exactly as the control plane builds it. It passes
     `Valid()` and binds the store's real `resume_retryable` ownership.
   - The fleet's two durable writes before the launch core are made exactly as
     `ExecuteTransitionResume` makes them: `<op>.transition-execution.json` and the
     transition route `fleet/<op>.json`.
   - Then the **production launch core** `executeTransitionResumeLocked` runs. It makes the
     store's version 3 `ClaimTransitionResume`, writes `.transition-resume-intent.json`, makes
     `RecordTransitionRunning`, and writes `.transition-resumed.json`. Its source fence is the
     real `transitionLaunchSourceFence`.
5. **Successor and collection.** The successor's suspend records go on the target
   generation, the store records the transition exit, and the **production**
   `CollectTransitionCheckpoint` runs: version 3 `RetireTransition` and `CollectTransition`,
   `checkpoint-transition-collections/<cp>.{intent,completed}.json`, and capture, backing and
   runtime removal.

What is not production-run, and why:

- The fleet's live preparation session (provenance resolution against a live lane) writes
  nothing durable, and it needs a running helper. It is replaced by its two durable writes,
  as in `TestTransitionLaunchCoreClaimsOnceAndRecordsExactExecution`.
- The VMM start is injected, which `executeTransitionResumeLocked` supports directly. It
  writes the prepared and launched journals around the real guard, and the restored
  memory/state backing in the jail, as `launchAfterRetirement` does.
- The suspend executor's capture (`checkpoint-captures/<cp>`), which the inventory fixture
  publishes from outside the root, is placed where that executor leaves it, so the collector
  removes a real object.

`TestRebootInventoryRefusesCollectedMultiGenerationLineage` first checks that the
executor-written records exist: `.transition-execution.json`,
`.transition-resume-intent.json`, `.transition-resumed.json` and
`checkpoint-transition-collections/`. It then requires `RecoveryRefusalTransitionHistory`
(`transition_history_cross_generation`), naming a path under the owner, for:

- the v2 request on the **source** lane generation;
- the v2 request on the **target** lane generation;
- the v1 fleet-base request.

The logged refusal path, the same in all three cases, is
`fleet/<owner>/checkpoint-transition-collections`. That is the walk-time family refusal of the
collector's own directory.

Revert-sensitivity: with the transition family and phase refusals removed from the inventory
(temporary mutation), all three cases fail. The base inventory then refuses with
`unsupported_family`, which is not the typed reason.

## Step 2 (a): transition grant signing requires its ledger row

`TestTransitionGrantSigningRequiresLedgerRow` parses the non-test sources of
`internal/machines` with `go/parser`. Expression comparison resolves simple local aliases
(`c := input.Request.Command`).

**Scopes.** Every `executiongrant.CheckpointTransition*Scope` referenced in production is
classified as one of:

- **ledger**: resume, terminal, disposal, ambiguous, ambiguous-disposal,
  predecessor-disposal, collect, cleanup;
- **unledgered**: the six prepare scopes and ownership observation, which confer no durable
  host authority (design F5, "Prepare").

A new transition scope fails the guard until it is classified.

**Signers.** A ledger scope is signed only by a pinned signer:

| Signer | Mode | Key |
|---|---|---|
| `authorizeTransitionResume` | insert | resume operation |
| `signTransitionLifecycle` | insert | lifecycle operation, through its parameter scope |
| `LookupCheckpointTransitionAuthorization` | existing | resume operation (re-signs an existing row only) |

A lifecycle scope signed anywhere else is a violation.

For each pinned signer, the guard requires all of the following:

1. **Exact keyed read.** Before the sign there is a top-level
   `QueryRowContext(... FROM checkpoint_transition_execution_grants WHERE operation_id=$1 AND execution_sha256=$2 ...).Scan`.
   Its `$1` and `$2` arguments are the same expressions as the signed operation and execution
   digest.
2. **No-row branch.** The read is immediately followed by `if errors.Is(err, sql.ErrNoRows)`.
   - **insert** mode: that branch contains the one `INSERT INTO checkpoint_transition_execution_grants(operation_id,execution_sha256,…)`,
     keyed by the same operation and digest.
   - **existing** mode: that branch inserts nothing and ends with a `return`, so no signature
     is reachable without an existing row.
   - In both modes, no ledger write appears anywhere else in the signer.
3. **Sign before commit** (design F5). The grant is followed only by its error return and
   `return …, tx.Commit()` as the function's last statement. For the lifecycle helper, the
   guard checks this in each of its 7 pinned callers, and checks the scope each one signs.

Outside `internal/machines`, a module-wide walk finds a ledger-scope signature only in
`internal/transitiontest/fixture.go`. That is synthetic test support with no host access or
execution authority, and it is pinned as the only exclusion.

Mutation table, built into the test. Every row is rejected, for the reason shown in its log
line:

| Mutation | Violation |
|---|---|
| resume grant without its insert (the statement deleted) | no-row branch does not insert the exact ledger row |
| resume insert replaced by a read | ledger row written outside its no-row branch |
| lifecycle grant without its insert | no-row branch does not insert the exact ledger row |
| resume insert keyed by another execution digest | no-row branch does not insert the exact ledger row |
| resume read keyed by `operation_id=$1 OR …` | signed without an exact keyed read of its row |
| re-signer signs without a row (no-row branch falls through) | re-signer reaches the grant without an existing row |
| re-signer creates the row | ledger row written outside its no-row branch |
| resume grant returned without `tx.Commit()` | not followed only by its error return and `tx.Commit()` |
| collect scope signed directly | lifecycle scope signed outside `signTransitionLifecycle` |
| new resume signer (seeded file) | unpinned transition ledger signer |
| new transition scope | unclassified transition scope |

## Step 2 (b): every machine incarnation is on a qualified generation

The design (§4.2, §7 step 3b) adds the `generation_unqualified` *registration refusal* in
step 3b, not in step 2. This change therefore implements guard (b) as a **test-only guard**.
A refusal added now would be a new registration refusal path ahead of the reviewed step. It
would also be unreachable for valid states: the static and dynamic checks below show that no
valid path creates such an incarnation.

`TestEveryMachineIncarnationIsOnAQualifiedGeneration` checks three things.

**The 7 call sites are pinned.** Every string literal matching
`insert into machine_incarnations` must be the SQL argument of a direct `ExecContext` inside
a function body, so the insert cannot hide in a constant or a fragment. Each such call must
be one of these 7 sites. For each site, the expression bound to `node_generation_sha256`
(parsed from the column and `VALUES` lists) is pinned, and so is the proof, before the
insert, that it is the node's current Ready generation:

| Site | Generation | Proof before the insert |
|---|---|---|
| `admission.go:createOnce` | `generation` | Ready-generation read scanned into `&generation` (the `node_inventory` Ready join on `qualification_id`) |
| `snapshot_restore.go:RestoreSnapshot` | `generation` | the same |
| `publication_restore.go:RestorePublication` | `generation` | the same |
| `restart.go:Start` | `generation` | the same |
| `checkpoint_resume.go:resumeTx` | `c.NodeGeneration` | `checkpointResumeEligible(ctx, tx, c)` |
| `checkpoint_cold.go:ColdRecoverCheckpoint` | `currentGeneration` | `c.NodeGeneration = currentGeneration`, then `checkpointColdEligible(ctx, tx, c)` |
| `checkpoint_transition_admission.go:admitCheckpointTransitionTx` | `c.NodeGeneration` | `transitionPreparationFresh(ctx, tx, prep)`, then `buildTransitionCommand(…, prep, …)` |

**The helper bodies are pinned too:**

- `checkpointResumeEligible` and `checkpointColdEligible` delegate to
  `checkpointLaunchEligible(ctx, tx, c, …)` without rewriting `c.NodeGeneration`.
- `checkpointLaunchEligible` reads the Ready generation and refuses
  `generation != c.NodeGeneration`.
- `buildTransitionCommand` assigns `c.NodeGeneration` only from
  `prep.Evidence.TargetNodeGenerationSHA256`.
- `transitionPreparationFresh` calls `transitionQualificationsFresh`, whose Ready query binds
  `$2 = r.Evidence.TargetNodeGenerationSHA256` with
  `n.reported_generation=$2 AND q.generation_sha256=$2 AND v.state='Ready'`.

Ready implies an accepted qualification of that generation. The `node_inventory` view
requires `q.generation_sha256 = n.reported_generation` for `q.id = n.qualification_id`
(`migrations/0007_node_artifact_policy.sql`), and `qualification_id` is set only by an
accepted qualification, in the same transaction that sets `accepted_at` (`internal/enrollment/qualification.go:165`, `:169`; every other write clears it).

**No insert outside the control plane.** A module-wide walk of non-test `.go` and `.sql`
files outside `internal/machines` finds incarnation inserts only in
`migrations/0014_machine_incarnations.sql`, the historical one-time backfill.

Mutations, built into the test. Each one is rejected:

- the Ready read dropped from create;
- snapshot restore inserting `m.NodeGeneration`;
- resume without its eligibility call;
- launch eligibility no longer comparing the generation;
- cold recovery on `old.NodeGeneration`;
- transition admission on `old.NodeGeneration`;
- the transition Ready query keyed by the source generation;
- the restart insert moved behind a constant;
- a seeded new incarnation site.

**Dynamic half.** `assertIncarnationsQualified` runs on the real create, resume and transition
admission paths of the PostgreSQL lineage. `TestIncarnationQualificationCheckRefusesSeededRow`
seeds an incarnation on a generation the node never qualified, and the check reports it. That
row has to be emulated, because no real path reaches that state, and the test says so.

**Suite-wide audit (evidence only, not committed).** A temporary patch added a cleanup to
`admissionFixture`, run inside the container only. It logged every incarnation whose
generation had no accepted qualification on its node at teardown. The full `internal/machines`
integration suite ran with it: 325 tests passed, and 456 fixture instances were audited. Five
tests reported such incarnations, and every one of them is caused by the test rewriting
history, not by a production path:

- `TestCheckpointColdRecoveryAuthorityAndHolds`, `TestCheckpointColdOwnerLifecycle` and
  `TestCheckpointIntegrityColdRecoveryAuthorityAndHolds` (via `testCheckpointColdRecovery`)
  rewrite the node's existing qualification row in place
  (`UPDATE node_qualifications SET generation_sha256=…`) after the machine was created on the
  old generation.
- `TestResourceCapacityPublicationAdmissionAndCleanupAfterDrift` does the same through
  `installResourceEvidence`.
- `TestColdRestartAfterOnlyDelegatedCgroupInodeReplacement/historical_unaccepted`
  deliberately un-accepts the historical row (`accepted_at=NULL`) to test a refusal.

Production never rewrites or un-accepts a qualification row. Its only writes to an existing
row are acceptance and retirement (design §4.1). The audit therefore found no incarnation
created on an unqualified generation by a real path, including the restart, cold-recovery,
snapshot-restore and publication-restore paths that the lineage fixture does not drive. These
fixtures are the ones a future CP-side `generation_unqualified` refusal (step 3b) would have to
account for.

## Two-connection race: today's fence/grant serialization

The design's "zero grant rows" check in the fence transaction is step 4/7 work and does not
exist yet. Per the brief, `TestRebootFenceSerializesWithCheckpointGrantPrologue` pins the
**existing** serialization instead, using real functions and no production hooks.

- **Grant side.** `checkpointNode`, the prologue that every checkpoint grant runs first,
  including both resume-scope signers. It takes `project_quotas` `FOR UPDATE`, then
  `authenticate` → `enrollment.lockIdentity` takes `nodes … FOR UPDATE`, then `machines … FOR
  UPDATE`, then `rebootUnfenced`.
- **Fence side.** The real `AdmitRebootRetirement` on a registered, confirmed root
  (`newRebootCollectionCP`).
- **Forcing the order.** A third connection holds the machine row. Each contender is observed,
  through `pg_blocking_pids` and `pg_stat_activity.query`, parked on the other's lock before
  the hold is released.

The two orders:

- **Fence first.** The fence transaction holds the node row and waits on the machine row. The
  grant prologue parks on `SELECT id FROM nodes WHERE id=$1 FOR UPDATE` behind it. After the
  fence commits, the prologue refuses with `ErrConflict`.
- **Grant first.** The prologue holds the node row and parks on the machine row. The fence
  parks on its own `nodes … FOR UPDATE` behind the prologue. The prologue passes and commits,
  and then the fence succeeds.

  Both succeed in this order because no existing grant writes state that makes the retirement
  refuse. "Never both" for transition grants is step 7's check.

In both orders, a later prologue is refused. The test passes three times in a row
(`-count=3`).

**Finding for the design's §4.5 step 1.** The serializing lock today is the **node row**,
taken by both sides before anything else that matters: by `lockIdentity` on every
node-authenticated grant path, and by `AdmitRebootRetirement` at `reboot_retirement.go:170`,
before `validateRebootOwnership`. It is not the machine row. Consequences:

- The READ COMMITTED trap described in §4.5 applies to whichever statement *first* waits on
  the other transaction. Today that is the `nodes … FOR UPDATE` statement. Every later
  statement in either transaction, including the held query's `FOR UPDATE OF m,r` and any
  subquery of it, starts after the other side committed.
- A step 7 zero-grant check is therefore safe anywhere after the node lock. It would be unsafe
  as a subquery of the node-locking statement itself, or if a grant path ever stopped taking
  the node lock first.
- The design's mutation "move the check into the `FOR UPDATE` statement as a subquery" has to
  target the node lock to be meaningful. A step 7 race test should pin "both sides take
  `nodes FOR UPDATE` first".

Mutations (temporary, in the test container only):

| Mutation of `checkpointNode` | Result |
|---|---|
| M1: `rebootUnfenced` removed | **killed on outcome**: "grant prologue passed after the fence committed" |
| M4: an unlocked fence read moved before `authenticate` (an early snapshot) | **killed on outcome**, fence-first order |
| M2: `rebootUnfenced` (which itself takes `machines FOR SHARE` first) moved before `authenticate` | caught only by the statement-shape pins. Semantically safe today: its own `FOR SHARE` lock serializes |
| M3: the fence read folded into the machine `FOR UPDATE` statement as a subquery | caught only by the statement-shape pin. Semantically safe today: that statement starts after the node lock is granted |

M2 and M3 are the reason for the finding above: they are harmless only because the node lock
comes first.

## No behaviour change

- **Production diff.** `git diff d8f4c148 --stat -- ':!*_test.go' ':!*/testdata/*' ':!docs/reports/*'`
  is empty. The two test-helper hooks are no-ops by default: `inventoryFixtureCompatibility`
  is nil, and `newRetiredResumeInventory` calls the configured variant with `nil`.
- **Vet and format.** `go vet` passes for `./internal/hostruntime/ ./internal/machines/`,
  with and without `-tags integration`. `gofmt -l` reports nothing for the touched packages.

**Regression runs.** The branch was rebased onto `d8f4c148`, the base after #451, #453,
#455 and #456 merged. All three runs below are on the rebased head. #453 touches hostruntime
transition executors and the journal, and `internal/checkpoint`. The production diff against
that base is still empty.

- **PostgreSQL.** The full `internal/machines` integration suite (`-tags integration`, `-p 1`),
  which includes every reboot, retirement, collection, transition, fence-coverage and guard
  test: **325 passed, 2 skipped, 0 failed** (689 s). Before the rebase, on `11cca350`, the
  same suite gave the same result, and so did the audit run above.
- **Linux root.** `internal/hostruntime` with
  `-run 'TestReboot|TestRecoveryInventory|TestRetainedRecoveryFleet|TestOwnerLock|TestTransition|TestCheckpointTransition|TestMultiGeneration'`:
  **190 passed, 5 skipped (crash-child helpers), 0 failed** (758 s), on an 1800 MiB `/root`
  tmpfs. Before the rebase the result was the same.
- **Vet and format.** `go vet` (with and without `-tags integration`) and `gofmt -l` are clean
  for both packages.

Two environment failures came up along the way. Neither is related to this change, and both
passed on re-run:

- **Disk space.** With a 400 MiB `/root` tmpfs, five collection and corpus tests failed with
  `no space left on device` while publishing dense memory files.
- **Fixed PIDs.** In a freshly started container, 10 transition launch, preparation and repair
  tests (and the new host lineage test) failed their source fence with `recovery required`.
  The fixtures use fixed "dead" source PIDs (around 100), and in a new container those PIDs can
  belong to live processes. With the PID counter past them (`ns_last_pid` 914), all of them
  pass. This is a pre-existing fragility of the fixtures, noted here for future runs.

## Environment

- `golang:1.27.3` (linux/arm64) as a privileged container, with source streamed from git
  (`git ls-files … | tar`), `/root` on an exec tmpfs, and `GOCACHE` on a container volume.
- `postgres:16.15` with data on a 1150 MiB tmpfs, `max_wal_size=96MB`, `wal_level=minimal`,
  `full_page_writes=off` and `fsync=off`.
- Container caps of 1300 MiB each (2.6 GB total), `-p 1`.
- The lab gate was open for every run. No lab access was used.

## Independent review (2026-11-19)

The review was made against head `4fa40522`. It checked the claims above and made two kinds
of fix: hardening the guards, and correcting the design doc. No production code changed in
either.

### Verified as claimed

- **No production change.** The diff against base `d8f4c148` touches only `_test.go`
  files, the testdata golden and docs. The two helper hooks default to off.
- **The golden file is derived, not hand-written.** `TestMultiGenerationLineageGolden`
  builds the pair from the constructor and requires byte equality with the file. The
  PostgreSQL fixture re-derives every digest from its preimage.
- **The fixtures use production functions.** Qualification goes through
  `enrollment.Heartbeat` → `Challenge` → `AcceptQualification`, and artifacts through
  `ApproveArtifacts`. Admission, delivery and collection are the real transactions. The
  only hand-inserted rows are:
  - project, membership and certificate setup;
  - the deliberately emulated incarnation in
    `TestIncarnationQualificationCheckRefusesSeededRow`, which the test documents.
- **The race test is deterministic.** Each order is forced by a third connection that holds
  the machine row. Each contender is observed parked through `pg_blocking_pids` before
  release. There are no sleeps on the decision path. Both orders passed at `-count=5`.
- **The race test pins the right lock.** The grant side reaches `nodes … FOR UPDATE`
  through `checkpointNode` → `authenticate` → `enrollment.LockIdentity`
  (`internal/enrollment/rotation.go:38`). The fence side takes it at
  `reboot_retirement.go:170`. Both happen before either side touches the machine row.

### Defects fixed: guard bypasses (test-only)

Guard (a), grant signing, had these gaps:
- It recognised a sign only as `<x>.signer.SignCheckpoint(...)` inside a function
  declaration. It missed a signer copied into a local, a signer passed as a parameter or
  interface, a method value (`f := s.signer.SignCheckpoint`) and a package-level function
  literal. Any of these let a new ledger-scope signer through. The same was true of
  references to `signTransitionLifecycle`.
- A renamed `executiongrant` import escaped the scope classification.
- The module-wide walk listed only constant ledger scopes, so it missed a variable scope.
- The ledger read and insert were not tied to the signing transaction.

The hardened guard:
- matches `SignCheckpoint` on any receiver;
- requires every `SignCheckpoint` and `signTransitionLifecycle` reference to be a direct
  call inside a function declaration;
- refuses a renamed or dot import of `executiongrant`;
- lists every non-constant or transition-scoped sign outside the package;
- requires `tx.QueryRowContext` and `tx.ExecContext` for the ledger read and insert.

It also pins the serialization that the §4.5 finding depends on:
- every ledger signer and every lifecycle caller runs `checkpointNode` before it signs,
  either directly or through its one-level `transition*Node` prologue;
- inside `checkpointNode`, `authenticate` (which calls `LockIdentity`, so it takes the node
  lock) comes before the machine lock, which comes before `rebootUnfenced`.

There are 10 new mutations, and all of them fail:
- lifecycle insert outside the transaction;
- collect without the prologue;
- prologue without the node lock;
- fence read before the node lock;
- signer copied into a local;
- signer as an interface;
- method value;
- package-level closure;
- lifecycle-helper method value;
- renamed import.

Guard (b), incarnation qualification:
- **It matched variables by name.** In `admission.go:createOnce`, the Ready-read proof was
  satisfied by the `generation` scanned inside the `fits` closure. The insert binds the
  *outer* `generation`, assigned from `g`. Any reassignment between proof and insert also
  passed: `node, generation = candidate, spec.Pool`, `currentGeneration = old.NodeGeneration`
  after the cold eligibility check, `c = old` after resume eligibility, and
  `json.Unmarshal(raw, &generation)`.
- The insert regex missed `public.machine_incarnations`, a quoted table name, and SQL
  assembled from fragments.

Each site now pins, in source order, every write to the expressions that carry the
generation. That covers assignments, definitions, var values, range variables and
address-taking. Every write before the insert must precede the site's proof call. `createOnce`
additionally requires the `fits` closure to return only the Ready-scanned `generation`, or
`""`. There are 8 new mutations, and all of them fail:
- the five reassignments above, plus `fits` returning an unchecked value;
- a schema-qualified new site;
- a quoted new site;
- a fragment-assembled insert.

### Is a source scan the right enforcement? (recommendation, not implemented)

A source scan catches drift, not a determined author: it cannot prove dominance, aliasing
through calls, or runtime values. The two guards should be backed as follows when steps 3+
land:

- **Grant signing (step 3 or 4).** Make the invariant type-enforced:
  - an unexported `transitionLedgerRow` value is returned only by one
    `insertOrLoadTransitionGrant(tx, operation, hash)` helper;
  - the only function that calls `SignCheckpoint` with a ledger scope takes that value, and
    signs the row's own key and interval.

  The compiler then enforces "a sign implies a row in this transaction", and the AST guard
  shrinks to "only this function signs ledger scopes". The 0062 trigger already refuses
  post-fence inserts at runtime. The §5.1 trigger adds the row-before-fence check in the
  database.
- **Incarnation qualification (step 3b, same migration as `generation_unqualified`).** Add
  a `BEFORE INSERT` trigger on `machine_incarnations`. It requires an accepted
  `node_qualifications` row with `node_id = NEW.node_id` and
  `generation_sha256 = NEW.node_generation_sha256`. That is a cheap runtime check that
  covers every present and future site, including SQL the scan cannot parse. It only
  constrains inserts, so the 0014 backfill and the five audited fixtures that rewrite
  qualifications after the fact are unaffected. Keep the source scan as the
  "Ready, not just accepted" check, which a trigger cannot express cheaply.

### Design doc corrections (in this PR)

- §2 F5, §4.4, §4.5 step 1, the §6 threat table, and §7/§8 now say the **node row** is the
  lock that serializes grant issuance against the fence. They also say:
  - the zero-grant check must be a separate statement after the fence's
    `nodes … FOR UPDATE`;
  - every grant path must keep the `checkpointNode` prologue;
  - the step 7 "fold into the locking statement" mutation must target the node-lock
    statement.
- §7 step 2 records an explicit **TODO**: the version 3 data types and refusal gates have
  not landed and must precede step 3.
- §7 records the **three independent refusal causes**: B4 at `reboot_ownership.go:133`,
  B5 at `:161`, and the manifest closure at `:190`. It also states the order for retiring
  them:
  - step 3b changes all three in one PR;
  - after it, exactly one named rule (§4.3 rule 3) refuses a transition-crossing owner,
    with a mutation per rule;
  - step 5 lifts only that rule, for `collected`.

### Re-runs on the reviewed head

- **PostgreSQL 16.15** (1150 MiB tmpfs, `max_wal_size=96MB`, `-p 1`): the full
  `internal/machines` integration suite on `4fa40522` gave **325 passed, 2 skipped,
  0 failed** (629 s). After the guard changes:
  - both guards and their 38 mutation subtests (21 for grant signing, 17 for incarnations) pass;
  - the lineage and refusal tests pass;
  - the race test passes at `-count=5`.
- `go vet`, with and without `-tags integration`, and `gofmt -l` are clean for both
  packages.
- **Linux root** (privileged, 1800 MiB exec `/root` tmpfs, GOCACHE on a volume, PID counter
  advanced past the fixtures' fixed PIDs): the `internal/hostruntime` subset
  `TestReboot|TestRecoveryInventory|TestRetainedRecoveryFleet|TestOwnerLock|TestTransition|TestCheckpointTransition|TestMultiGeneration`
  gave **190 passed, 5 skipped (crash-child helpers), 0 failed**.
- `docs/implementation-tracker.md` is unchanged.
