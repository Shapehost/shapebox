# Reboot inventory: transition group — 2026-11-19

Scope: the transition group that
[reboot-inventory-ordinary-resume-2026-11-18.md](reboot-inventory-ordinary-resume-2026-11-18.md)
left refused (9 families, 10 phases). Local source work only. No lab host was used.

Branch: `t3/reboot-inventory-transition-group`, from `codex/network-retention-integration`
at `96d9db74` (#441 merged), rebased onto `1782c1ed` (#440 and #443 merged; neither touches
`internal/hostruntime`). No migration and no control-plane production code changed.

## Outcome: every transition family and phase stays refused, now for a precise reason

The brief asked for a decision per family and phase: accept each with exact binding, or
keep it refused with a precise documented reason and a test. Reading the executors and the
control-plane admission showed that **no transition family or phase can be bound to a
reboot registration as the contract stands**. This includes the settled phases: a collected
transition, and a cleaned owner. The reason is the same for all of them, and it is
structural.

1. **Transition history always spans two node generations.**
   - A transition resumes a checkpoint captured on a source node generation into a target
     generation.
   - `checkpoint.ResumeTransitionProof.ValidFor` requires:
     - `SourceNodeGenerationSHA256 == Manifest.Source.NodeGenerationSHA256`;
     - `TargetNodeGenerationSHA256 != SourceNodeGenerationSHA256`;
     - the resume identity's `NodeGenerationSHA256` equals the target.
   - `CheckpointTransitionEvidence.Valid` requires the two generation digests to differ, and
     `ValidateCheckpointTransitionDiff` allows them to differ only in the helper and,
     optionally, the delegated cgroup identity.
2. **The control plane records the attempt on the target generation.**
   `admitCheckpointTransitionTx` inserts a `machine_incarnations` row with
   `node_generation_sha256 = c.NodeGeneration` (the target) after the source incarnations.
   This happens at admission, before anything is delivered to the host.
3. **The reboot contract is single-generation everywhere.**
   - A `RecoveryRootRegistration` binds one `OldGeneration`.
   - The host inventory requires every `.suspend-intent.json` of an owner to name
     `OldGeneration` (`suspend identity`).
   - `validateRebootOwnership` requires every incarnation of every graph owner to be on
     `OldGeneration`. Every held machine with an incarnation on that generation must be in
     the graph, so a held owner can never be omitted.

A transition-admitted machine therefore makes its root unregistrable under any single
generation, together with every peer on that root. That covers every phase:

- in flight (`transitioning`, launched);
- terminal or ambiguous, with or without disposal;
- successor-collected: the old checkpoint is `retired` and the machine is **not** CP-busy,
  so this is the state the brief preferred to accept;
- cleaned: the machine is deleted.

Even an attempt that was admitted but never delivered blocks the root. The host then holds
no transition record and its inventory would be accepted, but the control plane refuses.

Binding transition history safely needs a reviewed **multi-generation reboot contract**:
the registration, graph, fence, retirement receipt and closure would bind a
source/target generation pair and each owner's generation lineage. The design says the old
generation "is a scope boundary" and requires one bound old generation. That is a design
change to the recovery authority model, not a binding exercise. This slice does not make
that change.

## Per family and phase

Every row below is refused with `RecoveryRefusalTransitionHistory`
(`transition_history_cross_generation`), naming the path. "CP state" is the transition
checkpoint's state when the record is durable. Every state other than `retired`, `running`
and `suspended` is already CP-busy for reboot retirement and collection.

| Record | Writer (executor order) | CP state | Lifecycle | Decision |
|---|---|---|---|---|
| `persistent-checkpoints/<op>.transition-execution.json` | launch authorization (`checkpoint_transition_launch_linux.go`); repair authorization (`checkpoint_transition_repair_linux.go`) | `transitioning` | in flight | refused |
| `.transition-resume-intent.json`, `.transition-resumed.json` | launch | `transitioning` → `transition_running` | launched | refused |
| `.transition-terminal-intent.json`, `.transition-terminal.json` | terminal: never launched, dead exit, or no-delivery (`checkpoint_transition_never_linux.go`, `checkpoint_transition_terminal_dead.go`) | `transition_terminal` | terminal | refused |
| `checkpoint-transition-retirements/<op>.json`, `checkpoint-transition-quarantine/` | terminal executor plan and quarantined copy | `transition_terminal` | terminal | refused |
| `checkpoint-transition-disposals/<op>.json`, `.transition-disposed.json` | never-launched copy disposal (`checkpoint_transition_disposal_linux.go`) | `transition_terminal` | terminal | refused |
| `.transition-ambiguous-intent.json`, `.transition-ambiguous.json`, `checkpoint-transition-ambiguous-retirements/`, `checkpoint-transition-ambiguous-quarantine/` | ambiguous retirement (`checkpoint_transition_ambiguous_executor_linux.go`) | `transition_terminal` | terminal | refused |
| `checkpoint-transition-ambiguous-disposals/<op>.json`, `<op>.drained.json`, `.transition-ambiguous-disposed.json` | ambiguous disposal with resource drain | `transition_terminal` | terminal | refused |
| `checkpoint-transition-predecessor-disposals/<op>.json`, `.transition-predecessor-disposed.json` | original generation's retired-copy disposal | `transitioning`, `transition_running` or `transition_terminal` | settled per copy | refused |
| `checkpoint-transition-collections/<cp>.{intent,completed}.json` plus the store's version 3 `<cp>.collection-intent.json` / `<cp>.collected.json` | successor collection (`CollectTransitionCheckpoint`, `checkpoint.CollectTransition`) | old checkpoint `retired`, successor `suspended`/`running` | **settled, not CP-busy** | refused (cross-generation) |
| `checkpoint-transition-deletions/intent.json` and result | final cleanup (`checkpoint_transition_cleanup_manager.go`) | `transition_cleaning` → machine deleted | **settled** | refused (cross-generation; cleaned-owner rule is ordinary-only) |
| store `<cp>.ownership.json` version 3 (`TransitionOwnership`) | `ClaimTransition` onward | any transition state | any | refused |

The table gives the decision for each family's records. For the ambiguous and
predecessor-disposal families, the records also embed the transition command, so they
carry both generations themselves.

## What changed

### Host inventory (`internal/hostruntime`)

- `RecoveryRefusalTransitionHistory` (`reboot_inventory.go`): the typed reason, with the
  cross-generation argument documented next to it.
- `reboot_inventory_transition_linux.go`:
  - `inventoryTransitionFamily` covers every `checkpoint-transition-*` directory. The walk
    reports it in place of the generic `unsupported_family`.
  - `inventoryTransitionPhase` covers the 10 phases, by exact `<operation-id><suffix>`
    name.
  - `inventoryTransitionMetadata` covers the store's version 3 transition ownership and
    collection metadata. Only transition claims and collections use schema version 3
    under these names: ordinary collection records are version 1, and v1/v2 collections
    are versions 1 and 2.
  - `refuseTransitionHistory` runs right after the walk, before any record is decoded. It
    names the lexicographically first offending path, so the reason does not depend on
    which unrelated validator would have failed first.

  Previously, `.transition-resumed.json` matched the supported `.resumed.json` case and was
  refused by its identity check, and a version 3 ownership failed `checkpoint ownership`.
  Both were fail-closed, but neither said why. Nothing that was accepted before is refused
  now, and nothing that was refused before is accepted now.

### Control plane

No production change and no migration. The refusal is the existing single-generation rule
of `validateRebootOwnership`. A new PostgreSQL test pins that rule against the exact
transition admission write (below). No CP binding is added, because there is nothing safe
to bind: an accepted transition owner would have to pass a rule that requires every
incarnation on one generation.

- **Busy sets.** `rebootRetirementBusy` and `rebootCollectionBusy` do not list
  `checkpoint_transition_*` rows with a null result. That cannot matter today: a
  transition-admitted machine can never be in a confirmed registration, which every
  retirement and collection admission requires. Adding such clauses would be dead code
  that only a direct-function test could reach, which is the defect class #437's review
  flagged. They belong to the future multi-generation contract.
- The collection plan and registration binding already refuse a transition predecessor
  disposal in place of a resume disposal receipt (`rebootTypedResumeDisposals`, #427).
  That is unchanged.

## Tests

**Linux root** (`reboot_inventory_history_families_linux_test.go`, real retained-root
fixture published through `checkpoint.Store`):

- `TestRebootInventoryRefusesPendingHistoryFamilies`. Each of the 9 transition families,
  and each of the 10 transition phases, is now refused with
  `RecoveryRefusalTransitionHistory` naming the exact path. The phases are valid resume
  records under the phase name, and they are refused by name before decoding: the
  `.transition-resumed.json` case no longer reaches the `.resumed.json` validator.
- `TestRebootInventoryTransitionPhasesClassified` (new). A source scan checks every
  `.transition-*.json` literal in the runtime sources against the production refusal list,
  and that list against the pinned pending list in both directions. A new phase cannot
  appear without a decision.
- `TestRebootInventoryRefusesTransitionStoreMetadata` (new). The claimed checkpoint's
  ownership is rewritten with schema version 3. Version 3 collection intent and collection
  receipt metadata are refused too, and the untouched v1 fixture is accepted first.
- `TestRebootInventoryHistoryFamiliesClassified` (unchanged) still pins all 9 transition
  families as pending.

**PostgreSQL** (`reboot_transition_integration_test.go`):
`TestRebootRegistrationRefusesTransitionAdmittedOwner` builds a two-owner reboot fixture
and applies transition admission's exact `operations` and `machine_incarnations` writes,
on a target generation that differs only in the helper. It drives the real
`RegisterRebootRoot` call site. Each of these is refused with `ErrConflict`, and no
registration row is written:

| Case | Shows |
|---|---|
| source generation, full graph | the transition incarnation is off-generation |
| source generation, graph carries the transition attempt's route | a delivered attempt is still refused, by the generation rule alone, before the command lookup |
| source generation, peer-only graph | the peer cannot escape by omitting the transitioned owner |
| target generation (node qualified on it), full graph | the source history is off-generation, and the peer is not on it either |
| target generation, peer-only graph | the held transitioned owner cannot be omitted |

Deleting the two admission rows makes the identical source-generation registration succeed.

The full transition admission transaction is not used here, by necessity. Its fixture
(`transitionPreparationFixture`) uses synthetic generation digests (`ProfileSHA256` is not a
profile hash) that cannot form a valid reboot graph or registration
(`generationGraphMatches`, `qualifiedLaneBinding`). The test applies the admission's
incarnation write byte for byte instead.

**Mutation checks.** Each check below was disabled in turn, and each made the named test
fail:

| Disabled check | Failing test |
|---|---|
| typed family reason in the walk | `TestRebootInventoryRefusesPendingHistoryFamilies`, all 9 family cases |
| `refuseTransitionHistory` call | all 10 phase cases, and all 3 `TestRebootInventoryRefusesTransitionStoreMetadata` cases |
| phase probe | all 10 phase cases |
| version 3 metadata probe | all 3 `TestRebootInventoryRefusesTransitionStoreMetadata` cases |
| `validateRebootOwnership` incarnation generation rule | `TestRebootRegistrationRefusesTransitionAdmittedOwner/source-generation-with-transition-route` (the lookup then reaches the command and returns `ErrUnauthorized`). The other cases stay refused, because the missing route or the omitted held owner refuses them too |

## Validation

Go 1.27.3 linux/arm64 ran in bounded containers on the shared Colima VM. The Linux-root
container was privileged, capped at 2.6 GB, had `/root` on a 1.4 GB `exec` tmpfs with
`TMPDIR=/root/tmp`, and kept `GOCACHE` on a disk volume. PostgreSQL 16.15 ran on tmpfs with
`wal_level=minimal` and `max_wal_size=96MB`, capped at 512 MB, next to a 2.1 GB Go
container. The source was streamed into each container; nothing was bind-mounted.

| Check | Result |
|---|---|
| gofmt; `go vet` for linux and darwin, with and without `-tags integration` (`hostruntime`, `machines`); `go build ./...` | Clean |
| Linux root hostruntime: `TestReboot*`, `TestRebootInventory*`, `TestRebootCollection*`, `TestRetainedRecoveryFleet*`, `TestRecoveryInventory*`, `TestOwnerLock*` | 101 top-level tests pass. The only skips are 2 crash-child helpers that run solely as subprocesses |
| Linux root `-race`: `TestRebootInventory*`, `TestRebootCollectionRemoves*` | 52 top-level tests pass |
| New host tests (families, phases, phase guard, v3 metadata) | All 22 subtests pass, plus the 2 top-level guards |
| PostgreSQL `./internal/machines -run 'Reboot\|Retirement\|Collection\|CheckpointTransition\|TransitionAdmission'` | 52 top-level tests pass, including the new test (5 cases) |
| PostgreSQL `-race`: new test, `TestRebootRetirementRegistration*`, `TestRebootRegistrationAcceptsCleanedOrdinaryOwner` | Pass |
| Mutation checks (5) | Each fails its named test |

A first host run mounted only `/root/tmp` as tmpfs and failed 13
`TestRebootCollection*`/`TestRebootPrepared*`/`TestRebootRetirement*` tests with
`retire operation not supported`. Re-run on both base `1782c1ed` and this head with `/root`
itself on tmpfs, as #424 and #437 did, all 29 of those top-level tests pass on both (the
2 skips are crash-child helpers). This is the environment lesson already recorded by those
reviews, not a change in behavior.

## Remaining gaps

1. **A multi-generation reboot contract** is the prerequisite for registering, retiring or
   collecting any root that ever held a transition-admitted machine. Until it exists, such
   a root and every peer on it stay held. It would need all of the following:
   - a registration and graph that bind each owner's ordered generation lineage
     (source → target), each generation with its own accepted qualification;
   - a fence that covers incarnations on both;
   - executor-order binding of the transition records against the generation each record
     names. The validators are the ones the executors and `checkpoint_projection.go`
     already apply: launch authorization, terminal plan and quarantine, disposals, ambiguous
     drain, predecessor disposals, v3 ownership chain, `CollectTransition` receipt, cleanup
     deletion;
   - CP binding by digest of `checkpoint_transition_lifecycle` results at registration and
     in the collection plan, with transition busy clauses at the same time;
   - a cleaned-transition-owner rule analogous to 0067.
2. **Helper upgrades in general.** The same single-generation rule refuses any machine
   whose incarnations straddle a helper upgrade, transition or not. A registration on the
   new generation refuses every machine started before the upgrade. This is not new, but it
   bounds what (1) has to solve.
3. **No installed acceptance.** As for the rest of the reboot work.
