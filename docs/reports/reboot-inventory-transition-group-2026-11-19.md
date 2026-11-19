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
- cleaned: the machine is deleted and its reservation released, so the control plane no
  longer counts it as held. The root is still refused, by the host: the cleanup leaves the
  owner directory with `checkpoint-transition-deletions`, the inventory refuses that
  family, and an unclaimed owner directory refuses too. A graph that claims the owner is
  refused by `rebootCleanedOwner`, which accepts only an ordinary cleanup.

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
  - `refuseTransitionHistory` runs right after the walk, before any owner record is bound
    (the metadata probe reads only the `version` header). It names the lexicographically
    first offending phase or metadata path, so the reason does not depend on which
    unrelated validator would have failed first. A transition family is reported earlier,
    by the walk, in directory-read order, and a walk-level refusal of something else (an
    unsupported root context, a non-transition unsupported family, an unsafe object) can
    still be reported first. Either way the root is refused.

  Previously, every transition phase failed `unsupported checkpoint phase` (no phase
  suffix matches a supported one: `.transition-resumed.json` ends in `-resumed.json`, not
  `.resumed.json`), a version 3 ownership failed `checkpoint ownership`, and version 3
  collection metadata without a supported collection was an unconsumed record.
  Both were fail-closed, but neither said why. Nothing that was accepted before is refused
  now, and nothing that was refused before is accepted now.

  Why that holds: the only acceptance-relevant change is the early `return` of
  `refuseTransitionHistory` (the walk change only relabels a refusal it already returned).
  The base inventory requires every file to be consumed by a validator, and no validator
  can consume what the early check refuses: no supported phase suffix is a suffix of a
  `.transition-*` phase (the `persistent-checkpoints` switch falls to its default), and every
  ownership and collection consumer requires schema version 1 or 2 (`Ownership.valid`,
  `collectionVersionValid`, the `collected.Version != 1` check of ordinary cleanup). The
  review checked it empirically too (see Tests: the shadow differential and the
  cross-family corpus).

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
  records under the phase name, and they are refused by name before decoding. (Review
  correction: no phase ever reached a supported validator; on base all 10 fail
  `unsupported checkpoint phase`.)
- `TestRebootInventoryTransitionPhasesClassified` (new; hardened in review). It parses
  (`go/parser`) the non-test sources of `internal/hostruntime` and `internal/checkpoint`,
  unquotes every string literal (raw strings and escapes included) and folds every
  constant concatenation of literals. Every resulting string that contains
  `.transition-` must be exactly a phase refused by name, so a fragment that would
  assemble a phase at run time (`".transition-" + kind + ".json"`, a format string) fails
  until it is classified. The production list must equal the pinned pending list, and
  every pinned phase must still appear in the runtime sources. A transition record under
  a name without `.transition-` is outside this guard: it stays refused by the existing
  validators (unsupported checkpoint phase, unconsumed record), only without the typed
  reason.
- `TestRebootInventoryTransitionRefusalCorpus` (added in review). Nine accepted roots,
  one per supported history group: plain prepared owners, warm suspend/resume, a
  version 1 collection with real plans, retired and disposed never-launched resumes
  (#413), a version 2 collection bound to its disposal (#427), ordinary terminal recovery
  with and without failed-copy disposal (#424) and an ordinary cleaned owner (#437). In
  each, every exact transition record (10 phases, a family, version 3 ownership,
  collection intent and receipt) is refused with the typed reason naming its path, and
  17 near misses are refused with the pre-existing reason and never with the typed one:
  uppercase, short and prefixed ids, a differently cased phase or family, an unknown
  `.transition-` phase, a `.tmp` suffix, a nested phase, a phase in `checkpoint-artifacts`,
  a symlink under a phase name, version 3 under the `.ordinary-collection-intent.json`
  name, in `persistent-checkpoints`, nested, or under a prefixed or uppercase checkpoint
  id, a string `"3"` version and version 4.
  Every mutation is undone in place and the root must be accepted again. The plain root
  holds no checkpoint, so its ownership-based cases are skipped.
- `TestRebootInventoryRefusesTransitionStoreMetadata` (new). The claimed checkpoint's
  ownership is rewritten with schema version 3. Version 3 collection intent and collection
  receipt metadata are refused too, and the untouched v1 fixture is accepted first.
- `TestRebootInventoryHistoryFamiliesClassified` (unchanged) still pins all 9 transition
  families as pending.

**Shadow differential (review, not committed).** A temporary patch made every early
transition refusal re-run the same inventory with the early check skipped, which is the
base inventory apart from the family label, and panic if that run accepted the root. With
it, the Linux-root suite `TestReboot*|TestRecoveryInventory*|TestRetainedRecoveryFleet*|
TestOwnerLock*` (102 top-level tests pass, including the corpus; the 2 skips are
crash-child helpers) produced 127 early refusals, and the base run refused every one of
them: 100 `unsupported checkpoint phase`, 18 unconsumed version 3 collection records,
8 `checkpoint ownership` and 1 `ordinary_cleanup_chain`. None was accepted.

**PostgreSQL** (`reboot_transition_integration_test.go`):
`TestRebootRegistrationRefusesTransitionAdmittedOwner` builds a two-owner reboot fixture
and applies the `machine_incarnations` row transition admission writes (with a placeholder
`operations` row for its foreign key), on a target generation that differs only in the
helper. It drives the real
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
incarnation write instead. Only that row matters to registration:
`validateRebootOwnership` reads `operation_id` and `node_generation_sha256` of the
machine's incarnations on the node, and admission's other writes (`machines` current
operation and generation, compute un-release, checkpoint `transitioning`, attempt rows)
can only add refusal causes.

`TestTransitionAdmissionIncarnationIsCrossGeneration` (added in review) pins that premise
on the real `admitCheckpointTransitionTx` with `transitionPreparationFixture`: admission
appends exactly one incarnation (same machine and node, the current operation's
generation + 1, epoch 1, `previous_operation_id` = the current operation), on the target
generation, after source-generation incarnations it leaves untouched, so the machine's
incarnations on its node span two generation digests. If admission ever wrote the attempt
on the source generation or deferred it to delivery, this test fails, while the reboot
test, which only emulates the row, would keep passing.

**Mutation checks.** Each check below was disabled in turn, and each made the named test
fail:

| Disabled check | Failing test |
|---|---|
| typed family reason in the walk | `TestRebootInventoryRefusesPendingHistoryFamilies`, all 9 family cases |
| `refuseTransitionHistory` call | all 10 phase cases, and all 3 `TestRebootInventoryRefusesTransitionStoreMetadata` cases |
| phase probe | all 10 phase cases |
| version 3 metadata probe | all 3 `TestRebootInventoryRefusesTransitionStoreMetadata` cases |
| `validateRebootOwnership` incarnation generation rule | `TestRebootRegistrationRefusesTransitionAdmittedOwner/source-generation-with-transition-route` (the lookup then reaches the command and returns `ErrUnauthorized`). The other cases stay refused, because the missing route or the omitted held owner refuses them too |

Review mutations (each run on a fresh copy of the source; all killed):

| Mutation | Failing test |
|---|---|
| a runtime file assembling a phase, `".transition-" + kind + ".json"` | `TestRebootInventoryTransitionPhasesClassified` (the old regex scan passes it) |
| a phase spelled with an escape, `"\x2etransition-handoff.json"` | `TestRebootInventoryTransitionPhasesClassified` (the old regex scan passes it) |
| phase probe without the exact operation-id check | corpus `warm`: the uppercase, short and prefixed id near misses become typed |
| metadata probe accepting any version `>= 3` | corpus `warm`: version 4 becomes typed |
| metadata probe without the exact checkpoint-id check | corpus `warm`: the prefixed and uppercase id near misses become typed (this survived the first corpus, which had no such near miss; both cases were added) |
| phase probe dropped | corpus `ordinary-cleaned`: every phase falls back to `unsupported checkpoint phase` |
| admission writes the attempt's incarnation on the source generation (`old.NodeGeneration`) | `TestTransitionAdmissionIncarnationIsCrossGeneration`; `TestRebootRegistrationRefusesTransitionAdmittedOwner` still passes, which is why the premise test is needed |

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

Review validation (same environment, with the Linux-root container capped at 2.4 GB and
`/root` on a 1.3 GB `exec` tmpfs; PostgreSQL 16.15 on a 1.1 GB tmpfs, capped at 700 MB,
next to a 1.9 GB Go container), on the final tree:

| Check | Result |
|---|---|
| gofmt; `go vet` (`hostruntime` linux and darwin, `machines`, `checkpoint`, `machines -tags integration`); `go build ./...` | Clean |
| Linux root `TestReboot*\|TestRecoveryInventory*\|TestRetainedRecoveryFleet*\|TestOwnerLock*` | 102 top-level tests pass (2 crash-child skips); the corpus runs 268 subtests and skips 11 (the plain root's ownership and symlink cases) |
| Shadow differential over the same suite | 127 early refusals, every one refused by the base path too (above) |
| Linux root `-race`: corpus `warm` and `ordinary-cleaned`, the phase guard, families/phases, v3 metadata | Pass |
| PostgreSQL `./internal/machines -run 'Reboot\|Retirement\|Collection\|CheckpointTransition\|TransitionAdmission'` | 53 top-level tests pass, including `TestTransitionAdmissionIncarnationIsCrossGeneration` |
| PostgreSQL `-race`: both transition tests, `TestRebootRetirementRegistration*` | Pass |
| Review mutations (7) | Each fails its named test |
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

   The single-generation assumption is not one rule but a set of bindings, each of which
   the contract must replace with a per-record generation drawn from the bound lineage.
   Found in review (base `d8d94835`):
   - **Registration and authority.** `RecoveryRootRegistration` carries one
     `OldGeneration`/`OldGenerationSHA256`; `validateRebootOwnership` checks one accepted
     `node_qualifications` row for it; `RebootOwnershipClosure`, the retirement command and
     receipt, the collection command (`reboot_collection.go`: `rr.OldGenerationSHA256 !=
     r.OldGenerationSHA256`) and the predecessor chain (`reboot_retirement.go`) all carry
     that one digest. The current-generation side (`CurrentGeneration`, confirmation by
     generation observation) is unaffected: it is the post-reboot generation either way.
   - **Held-owner scope.** The held set is "reservation open on the node and some
     incarnation on `OldGenerationSHA256`" (`validateRebootOwnership`); it must become "on
     any generation of the lineage", or a registration on one side lets the other side's
     incarnations escape the omission rule.
   - **Per-incarnation and per-command binding.** Every incarnation must be on
     `OldGenerationSHA256` and have a route, and every routed command must have
     `c.NodeGeneration == OldGenerationSHA256` (`loadCommand` check). With a lineage, each
     incarnation's generation must be the one its command names, in lineage order (source
     incarnations strictly before the transition incarnation, nothing on the source after
     it), and the transition command's `CheckpointTransition` proof must name exactly that
     source/target pair.
   - **Admitted but undelivered attempts.** Admission writes the target incarnation before
     delivery, so a root can hold no host record of an attempt the CP admitted. The
     contract must bind that absence explicitly (no route, no `.transition-execution.json`,
     and a fence that makes later delivery impossible, as the no-delivery terminal path
     does), not infer it from a missing route, which today is a refusal.
   - **Host inventory.** Suspend intents (`suspend identity`), the collection family
     (`c.NodeGenerationSHA256 != q.OldGeneration.hash()`), resume retirement and ordinary
     resume sources (`source.NodeGenerationSHA256`) all compare with
     `q.OldGeneration.hash()`; transition records name the target. Boot-scoped checks
     (`HostBootID`, prepared `BootID`) and workspace identity compare with the one
     `OldGeneration` too; the contract must state whether every lineage generation shares
     the pre-reboot boot and root (a helper change without a reboot) or bind them per
     generation. Artifact pins are compared with the
     one `FleetProfile`; that holds only while `ValidateCheckpointTransitionDiff` keeps the
     generations differing in the helper and delegated cgroup identity alone.
   - **Cleaned owners.** `rebootCleanedOwner` requires an incarnation on
     `OldGenerationSHA256` and an accepted *ordinary* cleanup; a transition-cleaned owner
     needs its own rule bound to the `checkpoint-transition-deletions` result.
2. **Helper upgrades in general.** The same single-generation rule refuses any machine
   whose incarnations straddle a helper upgrade, transition or not. A registration on the
   new generation refuses every machine started before the upgrade. This is not new, but it
   bounds what (1) has to solve.
3. **No installed acceptance.** As for the rest of the reboot work.
