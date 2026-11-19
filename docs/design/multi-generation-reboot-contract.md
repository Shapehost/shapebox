# Multi-generation reboot contract (design)

Status: **design proposal, not implemented**. No code, migration, wire or on-disk format
changes with this document. It is meant for an independent security review before any
implementation step lands. Base: `codex/network-retention-integration` at `a0002635`.

Scope: the reboot retirement and registration contract
([checkpoint-reboot-retirement.md](../checkpoint-reboot-retirement.md); PRs #166 → #381,
#395, #397, #413, #424, #427, #437, #445) binds exactly one old node generation. A
checkpoint transition spans two node generations. This document proposes how a
registration, its fence, the host inventory and storage collection can bind the
generations of one pre-reboot boot, so that a root holding *settled* transition history,
or a transition the control plane admitted but never delivered, can be registered,
retired and collected. Every other transition state stays refused.

Background reading:
[reboot-inventory-transition-group-2026-11-19.md](../reports/reboot-inventory-transition-group-2026-11-19.md)
and the review of PR #445 ("Remaining gaps").

Citations use `path:line` against `a0002635`.

---

## 1. Problem statement

### 1.1 A transition always spans two generations

- `ResumeTransitionProof.ValidFor` requires `SourceNodeGenerationSHA256 ==
  Manifest.Source.NodeGenerationSHA256` and `TargetNodeGenerationSHA256 !=
  SourceNodeGenerationSHA256` (`internal/checkpoint/ownership_transition.go:59`).
- `CheckpointTransitionEvidence.Valid` binds each side's generation digest to that side's
  *qualification-lane* generation preimage and requires the two to differ
  (`internal/hostruntime/checkpoint_transition.go:72`).
- `buildTransitionCommand` sets the version 7 command's `NodeGeneration` to the target
  (`internal/machines/checkpoint_transition_admission.go:231`). It builds the resume
  identity and proof on that target (`:234-235`).
- `admitCheckpointTransitionTx` inserts a `machine_incarnations` row on the target
  generation, with `previous_operation_id` set to the current operation
  (`internal/machines/checkpoint_transition_admission.go:168`). It moves the machine onto
  that operation and generation (`:171`), and un-releases compute (`:174`). It marks the
  checkpoint `transitioning` (`:178`) and records the attempt, including the target-copy
  disk debt (`:181`, `:184`). All of this happens at admission, before anything is sent to
  the host.

So every transition-admitted machine has incarnations on its node under two generation
digests. #445 pinned this premise on the real admission transaction
(`TestTransitionAdmissionIncarnationIsCrossGeneration`).

### 1.2 The reboot contract is single-generation at every binding point

| # | Binding point | Single-generation rule today |
|---|---|---|
| B1 | Registration envelope | `RecoveryRootRegistration` has one `OldGeneration`/`OldGenerationSHA256` (`internal/hostruntime/reboot_retirement.go:322-336`). `valid()` hashes and ties it to the root (`:339`, `:343`). `generationGraphMatches` ties a v2 graph's `QualifiedGeneration` to it (`internal/hostruntime/reboot_generation_role.go:34-42`). |
| B2 | Qualification of the old generation | One accepted `node_qualifications` row for `OldGenerationSHA256` (`internal/machines/reboot_ownership.go:41-47`). |
| B3 | Held-owner scope | Held = open reservation on the node **and** some incarnation on `OldGenerationSHA256` (`internal/machines/reboot_ownership.go:77-79`). Every held machine must be a graph owner (`:92-96`). |
| B4 | Per-incarnation generation | Every incarnation of every graph owner on the node must be on `OldGenerationSHA256` and must have a route in the graph (`internal/machines/reboot_ownership.go:124-144`). The routed operation count must equal the route count (`:151-153`). |
| B5 | Per-command generation | Each routed command must have `c.NodeGeneration == OldGenerationSHA256` (`internal/machines/reboot_ownership.go:161`). |
| B6 | Closure, progress, supersede, collection scope | `RebootOwnershipClosure.OldGenerationSHA256` (`internal/machines/reboot_ownership.go:23-31`, `:83`). Progress equality (`:217`). The retirement predecessor (`internal/machines/reboot_retirement.go:211`) and `RebootRetirementCommand.Supersedes` (`internal/hostruntime/reboot_retirement.go:482`). The collection's registration match on the CP (`internal/machines/reboot_collection.go:270`) and on the host (`internal/hostruntime/reboot_collection.go:292`). |
| B7 | Cleaned owners | `rebootCleanedOwner` requires an incarnation on `OldGenerationSHA256` (`internal/machines/reboot_cleaned_owner.go:40`). It requires the accepted *ordinary* cleanup's source and resume identity to name it (`:62`). |
| B8 | Host inventory request | `RecoveryInventoryRequest.OldGeneration` (`internal/hostruntime/reboot_inventory.go:38-47`). The retirement executor rebuilds it from the command (`internal/hostruntime/reboot_retirement_authority.go:118`), and so does the collection executor (`internal/hostruntime/reboot_collection_linux.go:402`). |
| B9 | Host record generation checks | Suspend intent `Source.NodeGenerationSHA256 != q.OldGeneration.hash()` (`internal/hostruntime/reboot_inventory_linux.go:575`). The collection family (`internal/hostruntime/reboot_inventory_collections_linux.go:69`). The resume retirement source (`internal/hostruntime/reboot_inventory_resume_retirement_linux.go:142`). The ordinary resume source (`internal/hostruntime/reboot_inventory_ordinary_resume_linux.go:236`). Qualification receipts on the root (`internal/hostruntime/reboot_inventory_qualification_linux.go:30-37`, `:67-70`). |
| B10 | Host boot and root checks | Prepared `BootID` (`internal/hostruntime/reboot_inventory_linux.go:521`). Ordinary prepared `BootID` (`internal/hostruntime/reboot_inventory_ordinary_resume_linux.go:252`). Pool prepared `BootID` (`internal/hostruntime/reboot_inventory_qualification_pool_linux.go:22`). Manifest `HostBootID` (`internal/hostruntime/reboot_retirement.go:391`). Root identity (`internal/hostruntime/reboot_inventory_linux.go:218-223`). Workspace device in plans (`internal/hostruntime/reboot_inventory_collections_linux.go:108`, `:114`; `internal/hostruntime/reboot_inventory_resume_retirement_linux.go:162`; `internal/hostruntime/reboot_inventory_ordinary_resume_linux.go:286`, `:484`). Lane binding (`internal/hostruntime/reboot_inventory_linux.go:256-266`). |
| B11 | Transition history | Refused before any owner record is bound. Families are refused during the walk (`internal/hostruntime/reboot_inventory_linux.go:95-98`). Phases and v3 metadata are refused right after it (`:252`, `internal/hostruntime/reboot_inventory_transition_linux.go:50-66`), with reason `transition_history_cross_generation` (`internal/hostruntime/reboot_inventory.go:15-29`). |
| B12 | Typed disposals | `rebootTypedResumeDisposals` refuses a transition predecessor disposal (`internal/machines/reboot_collection_disposals.go:23`, `:39-41`). |
| B13 | Busy sets | `rebootRetirementBusy` (`internal/machines/reboot_retirement.go:284-293`) and `rebootCollectionBusyExcept` (`internal/machines/reboot_collection.go:162-176`) have no `checkpoint_transition_*` clause. Today that is harmless (#445). |
| B14 | Fence trigger on `machines` | A fenced machine row may change only if `current_operation_id` is in the command's `selected_operation_ids` (`migrations/0047_reboot_retirement.sql:60`). Those are graph routes only (`internal/hostruntime/reboot_retirement.go:456-473`). |

### 1.3 Consequence

Every machine that was ever transition-admitted blocks the registration of its whole root
under any single generation, together with every peer on that root. This holds at every
phase, including control-plane-settled ones and admitted attempts that left no host
record. #445 turned this into a typed refusal and wrote no CP rule. The single-generation
assumption is not one check: it is the set of binding points B1-B14. Each one must be
replaced by a per-record generation drawn from a bound set, or must be argued to stay
single-valued.

---

## 2. Facts from the code that shape the design

**F1. Every generation in a transition differs from the other only in the helper and,
optionally, the delegated cgroup.** `ValidateCheckpointTransitionDiff` compares both the
root pair and the qualification pair. It clears only `HelperSHA256`, `Artifacts.Helper`,
`ResourceEnvelope.NodeExecutableSHA256` and, if the policy allows it, the cgroup identity.
Everything else must be `reflect.DeepEqual` (`internal/hostruntime/checkpoint_transition.go:95-126`).
That includes `BootID`, `MachineIDHash`, `Kernel`, `ProfileSHA256`, `WorkspaceDevice`,
`WorkspaceInode` and `FilesystemType` (fields at `internal/hostruntime/generation.go:15-34`).
So both generations of a transition belong to **one boot, one root, one lane and one
profile**. Every boot- or root-scoped check (B10) stays single-valued, as long as the
contract proves the same equalities for every generation it binds.

**F2. The node generation of a machine is the qualification-lane generation.** Evidence
binds `Source/TargetNodeGenerationSHA256` to `Source/Target.Qualification.hash()`
(`internal/hostruntime/checkpoint_transition.go:72`). A version 2 registration
(`qualification_lane`) already binds its old generation to the lane through
`qualifiedLaneBinding` (`internal/hostruntime/reboot_generation_role.go:19-33`). That
binding checks the lane directory identity, the profile hash and the per-generation
`Artifacts.Helper == HelperSHA256`. The contract therefore extends **only** the version 2
qualification-lane role. Version 1 (fleet base) stays single-generation.

**F3. The fleet profile does not contain the helper.** `Profile` lists Firecracker,
jailer, kernel, rootfs and data disk, but no helper (`internal/hostruntime/types.go:14-38`).
So one `FleetProfile` and one base-profile binding (`internal/hostruntime/reboot_inventory_linux.go:270-276`)
serve every generation of a lineage. This holds only while F1 does.

**F4. After a reboot, no transition can be delivered, terminalized, collected or cleaned
by the transition lifecycle.** The generation hash covers `BootID`
(`internal/hostruntime/generation.go:24`, `:39-43`), so every pre-reboot generation
differs from every post-reboot one. Each transition path requires the node to currently
report the transition's target generation:

- launch preparation and authorization: `transitionQualificationsFresh` requires
  `n.reported_generation = target` and an accepted qualification of it
  (`internal/machines/checkpoint_transition_preparation.go:147`), through
  `transitionLaunchFresh` (`internal/machines/checkpoint_transition_delivery.go:40`);
- terminal, repair and no-delivery recovery: `transitionRecoveryCurrent` requires
  `n.reported_generation = m.node_generation_sha256 = target` and
  `desired_state <> 'reboot_fenced'` (`internal/machines/checkpoint_transition_terminal.go:54`);
- collection: `internal/machines/checkpoint_transition_collect.go:104`;
- cleanup: `internal/machines/checkpoint_transition_cleanup.go:92`.

A heartbeat that changes the reported generation also clears the qualification
(`internal/enrollment/store.go:294`), so the node would need a fresh accepted
qualification of a generation that carries the old boot ID. A new transition cannot
target the post-reboot generation from a pre-reboot checkpoint either, because the
`BootID` difference fails `ValidateCheckpointTransitionDiff` (F1).

**Consequence:** a transition that was not settled before the reboot cannot be settled
afterwards except by the reboot contract. Refusing it is the safe default, but it means
its machine (and today its whole root) stays held.

**F5. Host durable state for an attempt starts only at execution, and execution needs an
execution grant that the CP records first.**

- Host preparation is in memory only: the session is kept in
  `f.transitionResumeSessions` (`internal/hostruntime/checkpoint_transition_launch_linux.go:172-177`).
  The fences it runs are read-only (`transitionLaunchSourceFence`,
  `internal/hostruntime/checkpoint_transition_launch_fence_linux.go:16-56`).
- `ExecuteTransitionResume` needs that live session
  (`internal/hostruntime/checkpoint_transition_launch_linux.go:190`) and a valid authorization.
  Its first durable write is `<op>.transition-execution.json` (`:261`). Then come the fleet
  route `fleet/<op>.json` (`:264`), the v3 claim (`:303`), the resume intent (`:310`) and
  the resumed record (`:369`).
- On the CP, `authorizeTransitionResume` locks the machine through `checkpointNode`
  (`internal/machines/checkpoint_delivery.go:31`). It inserts the
  `checkpoint_transition_execution_grants` row (`internal/machines/checkpoint_transition_delivery.go:169-186`)
  and the `machine_command_receipts` row (`:195-204`) before it signs (`:205`). All of it
  happens in one transaction (`:209`).
- The HTTP handler returns the grant only when that call returns no error
  (`internal/httpapi/checkpoint_transition_launch.go:53-57`).
- The repair and no-delivery paths can write `.transition-execution.json` only from a
  retained authorization that must match an existing, expired grant row
  (`internal/machines/checkpoint_transition_ambiguous.go:173-185`;
  `internal/hostruntime/checkpoint_transition_repair_linux.go:80`).

So zero grant rows for an operation, observed under the machine lock, means no
execution authority for that operation was ever handed out.

**F6. Journal writes are create-write-fsync, not rename.** `writeExclusive` does
`O_CREATE|O_EXCL`, write, `fsync`, then fsyncs the directory
(`internal/hostruntime/journal.go:162-183`). A crash can leave an empty or truncated
record under the final name. **A partial record is a present record, never absence.**

**F7. The CP fence is machine-scoped, so it already covers both generations.**

- `rebootUnfenced` (`internal/machines/reboot_retirement.go:39-53`) is reached by every
  grant path. `checkpointNode` calls it (`internal/machines/checkpoint_delivery.go:34`),
  and `TestEveryMachineGrantChecksRebootFence` enforces it
  (`internal/machines/reboot_fence_coverage_test.go:21-25`).
- 0062 resolves every transition table row to its machine and refuses writes for a fenced
  machine (`migrations/0062_reboot_fence_completeness.sql:13-35`, `:105-133`, `:141-146`).
- 0047 refuses new incarnations, checkpoints and machine updates
  (`migrations/0047_reboot_retirement.sql:48-84`).

None of these mentions a generation. What is generation-specific is what the fence
*binds* (B6, B14), not what it *blocks*.

---

## 3. Goals and non-goals

### Goals

- **G1. Settled collected transitions.** A machine whose transition the CP accepted, whose
  old checkpoint the CP collected (`checkpoint_transition_lifecycle` kind `collection` has
  a result, the checkpoint is `retired`, its hold is released:
  `internal/machines/checkpoint_transition_collect_delivery.go:167-178`), and whose later
  history is ordinary history on the target generation. Its root is registrable,
  retirable and collectable.
- **G2. Transition-cleaned owners.** A machine deleted by an accepted transition cleanup
  (`checkpoint_transition_lifecycle` kind `cleanup` has a result;
  `internal/machines/checkpoint_transition_cleanup_delivery.go:200-216`) is a cleaned
  owner. This is the transition analogue of 0067: storage-only collection, never retired.
- **G3. Admitted, never-issued attempts ("undelivered").** An attempt with **no execution
  grant row** and no host record of any kind can be fenced by the reboot retirement. The
  CP then proves it can never be delivered (§4.5), and collection releases its
  never-materialized target-copy debt.
- **G4. Helper-upgrade peers.** Machines that each live wholly on one generation of the
  same boot, for example started before and after a helper upgrade, no longer block each
  other. This is the smallest behavior change that exercises the whole lineage machinery
  without any transition record, so it is the first behavior step (§7).
- **G5. Exact compatibility.** Version 1 and 2 registrations, graphs, commands, receipts
  and their hashes stay byte-for-byte unchanged and keep refusing every transition
  (`transition_history_cross_generation` and the single-generation CP rule).
- **G6. Precise refusals.** Every transition state outside G1-G3 gets a typed reason
  instead of one blanket reason.

### Non-goals (stay refused, typed)

- **In-flight transitions** (`transition_in_flight`). This covers:
  - checkpoint `transitioning` with any execution grant row;
  - `transition_running` without an accepted collection;
  - `collecting`, `transition_terminal` and `transition_cleaning`;
  - any `checkpoint_transition_lifecycle` row with a NULL result;
  - any terminal-kind row (`dead_exit`, `never_launched`, `ambiguous`), even with a
    result, because it is followed by disposal and cleanup authority.

  By F4 these can never progress after the reboot. They stay held. Releasing them needs
  its own reviewed contract.
- **Issued but unrecorded attempts** (`transition_delivery_uncertain`): an execution
  grant row exists, all grants are expired, and the host holds no record. This is
  deliberately out of scope for G3. See open question Q2.
- **Acknowledged, uncollected `transition_running`.** The successor ran and the CP
  accepted the result, but the reboot came before collection. Retirement-only acceptance
  is plausible (it is the transition analogue of an ordinary `running` resume). It is
  deferred to open question Q7.
- **Non-transition straddles** (`generation_straddle_untyped`): a machine whose
  incarnations change generation other than at a transition incarnation (stop and start
  across a helper upgrade, for example). See open question Q4.
- Lineages that span more than one boot, cross-node recovery, restoring old RAM, and
  version 1 (fleet-base) registrations.

---

## 4. Authority model

### 4.1 What a registration binds: the old-boot generation set

A **version 3** registration keeps role `qualification_lane` and binds:

- `OldGeneration` (the anchor): the last lane generation the node reported before the
  reboot. Same field, same meaning for every boot- and root-scoped check (B10).
- `OldGenerations []HostGeneration`: the complete **old-boot generation set**,
  canonically sorted by digest, with no duplicates, `2 ≤ n ≤ 4` (bound: Q3). The set
  contains the anchor.
- `OldGenerationsSHA256 = rebootHash("generation-set", OldGenerations)`. This domain is
  new. It replaces `OldGenerationSHA256` in every scope comparison (B6).

**Set validity (host DTO, pure).** Every member `g` must satisfy all of the following:

1. `rebootGenerationValid(g)`.
2. `qualifiedLaneBinding(FleetProfile, g, laneDirectory)`. This gives every member the
   same lane directory identity and profile hash (F2), and pins each member's artifacts to
   its own helper.
3. After the clearing that `ValidateCheckpointTransitionDiff` applies with
   `AllowCgroupRecreation=true`, `g` equals the anchor. That gives every member the same
   `BootID`, `MachineIDHash`, `Kernel`, CPU, root identity and filesystem (F1).
4. Members have pairwise distinct `HelperSHA256` (Q8).

A set of size 1 is refused in version 3. A single generation has exactly one spelling,
version 2, so no authority can be expressed in two versions.

**Completeness (CP).** The registration's set must equal the set of generations of the
node's accepted lane qualifications for the old boot:

```sql
SELECT DISTINCT generation_sha256 FROM node_qualifications
 WHERE node_id=$1 AND accepted_at IS NOT NULL
   AND receipt->'host_generation'->>'boot_id' = $2         -- anchor BootID
   AND (receipt->'host_generation'->>'workspace_device')::numeric = $3
   AND (receipt->'host_generation'->>'workspace_inode')::numeric  = $4
```

For each member, the stored `receipt->'host_generation'` must equal the member's full
preimage, as B2 requires today for the one generation. Without completeness, a
registration could omit one generation and let held machines on it escape the
held-owner scope.

**Why a set, not an ordered list.** The ordering that matters is per machine (§4.3), and
the CP derives it from its own incarnation rows. A global order taken from
`accepted_at` would add an input the CP cannot fully trust: qualifications can be
re-accepted, and a helper downgrade can produce a generation again. That order would also
add nothing to safety.

### 4.2 Held-owner scope (replaces B3)

Held = an open reservation on the node **and** some incarnation whose
`node_generation_sha256 = ANY(OldGenerations)`. Every held machine must be a graph owner,
exactly as today. Because the set is complete (§4.1), no held machine of the old boot's
lane can be omitted, whichever generation it ran on.

Machines on other roots of the same node are unaffected. Their lane generations have a
different workspace identity (F2), so they fall outside the completeness filter.

### 4.3 Per-owner generation lineage (replaces B4, B5)

For each graph owner, the CP reads the owner's incarnations on the node in `generation`
order, exactly as `internal/machines/reboot_ownership.go:124` does, and derives the
**owner lineage** `[(operation_id, generation_sha256)...]`. It accepts the lineage only
if all of the following hold:

1. Every generation is a member of the set.
2. Every incarnation's command, loaded through the canonical decoder (`loadCommand`), has
   `c.NodeGeneration == incarnation.node_generation_sha256`. Today this is implied,
   because both must equal `OldGenerationSHA256`. With a set, it has to be stated.
3. The generation changes between consecutive incarnations `i-1 → i` **only** at a
   version 7 transition command whose `CheckpointTransition.Proof` names
   `Source = gen(i-1)` and `Target = gen(i)`. Its `PreviousOperationID` must be
   `op(i-1)`, which admission sets (`internal/machines/checkpoint_transition_admission.go:228`).
   The proof must name the checkpoint that `op(i-1)`'s suspend produced, so
   `Manifest.Source.NodeGenerationSHA256 = gen(i-1)` too. A change anywhere else is
   `generation_straddle_untyped`.
4. Every transition incarnation must be classified (§4.4) as `collected` (G1),
   `cleaned` (G2) or `undelivered` (G3). Any other class refuses with that class's reason.
5. Routes:
   - every incarnation keeps the existing rule (a route in the graph, and the command
     digest equals the route's `CommandSHA256`);
   - **except** the single `undelivered` transition incarnation, which must be the
     owner's last incarnation and the machine's `current_operation_id`
     (`internal/machines/checkpoint_transition_admission.go:171`). It must have **no**
     route, and no graph node may name it (§4.5).

     The count check `len(operations) == len(routes)`
     (`internal/machines/reboot_ownership.go:151-153`) counts that operation as
     "bound, unrouted".

The closure records each owner lineage (`RebootOwnershipClosure` v2, §5.2), so retirement
and collection compare the exact lineage, not a recomputation.

### 4.4 Transition classification (CP, from its own rows only)

Each transition attempt of a graph owner (a row in `checkpoint_transition_attempts` whose
`checkpoint_resume_attempts.machine_id` is the owner's machine) is classified under the
machine lock:

| Class | CP conditions (all must hold) | Accepted? |
|---|---|---|
| `collected` | Attempt `result` accepted and `ValidFor` its command (`readTransitionOperation`, `internal/machines/checkpoint_transition_admission.go:192-206`). Exactly one `collection` lifecycle row, with a result. The old checkpoint is `retired` and its hold is released (`internal/machines/checkpoint_transition_collect_delivery.go:167-178`). Every `predecessor_disposal` row has a result. No terminal-kind row. No lifecycle row with a NULL result. No unexpired execution grant. | G1 |
| `cleaned` | Machine `deleted`/`deleted` and released. Exactly one `cleanup` lifecycle row, with a result. Every checkpoint is `retired` with its hold released. Never reboot-fenced or reboot-collected (the 0067 conditions, `internal/machines/reboot_cleaned_owner.go:39-53`, with the cleanup kind replaced). | G2 |
| `undelivered` | `checkpoint_transition_attempts.result IS NULL`. **No** `checkpoint_transition_execution_grants` row. **No** `machine_command_receipts` row for the operation. **No** lifecycle row. The checkpoint is `transitioning` with `resume_operation_id = op`. The machine's `current_operation_id = op` (`desired_state='running'`, `observed_state='resuming'`). The `operations` row of `op` is `pending`. | G3 |
| anything else | for example a grant row with no result (`transition_delivery_uncertain` or `transition_in_flight`), a terminal kind (`transition_terminal_unsettled`), or a pending lifecycle row | refused |

Classification reads only CP rows. The host graph must then match the class exactly
(§4.6), and a mismatch refuses.

### 4.5 Undelivered attempts: proving the attempt can never be delivered

The registration is observation only. The proof is made **at the retirement fence**, in
the `AdmitRebootRetirement` transaction, which already re-runs `validateRebootOwnership`
under `nodes … FOR UPDATE` and the machine lock (`internal/machines/reboot_retirement.go:170`,
`:189`).

1. **No authority was ever handed out.**
   - The class requires zero grant rows and zero command receipts, read while the machine
     row is locked.
   - Every execution-grant issuance takes that lock first (`checkpointNode`,
     `internal/machines/checkpoint_delivery.go:31`). It inserts its row before signing, in
     the same transaction (F5). A grant is returned only on a nil error
     (`internal/httpapi/checkpoint_transition_launch.go:53-57`).
   - If a commit succeeds but reports an error, the row exists, so the attempt is not
     classified `undelivered`. That is the safe direction.
   - Repair and no-delivery authority need an existing grant row
     (`internal/machines/checkpoint_transition_ambiguous.go:179`).
   - Prepare grants confer no durable host state (F5).
2. **No authority can be handed out after the fence.**
   - The same transaction inserts the `machine_reboot_retirements` row. From then on,
     `rebootUnfenced` refuses every grant path (F7). The 0062 trigger refuses any insert
     into `checkpoint_transition_execution_grants`, which resolves through
     `transition_operation` (`migrations/0062_reboot_fence_completeness.sql:24-30`, `:145`).
   - 0047 refuses new incarnations (`migrations/0047_reboot_retirement.sql:70`).
   - New in this design: a typed row `machine_reboot_undelivered_transitions` (§5.1),
     written in the fence transaction. Its insert trigger re-asserts "no grant row and no
     command receipt for this operation" in the database itself. The proof then does not
     depend on Go-side ordering alone.
3. **Independently, delivery would need the old boot's generation to be current again**
   (F4): `n.reported_generation = target` and an accepted qualification of it. This is
   defense in depth. It is not the primary argument, because the reported generation is
   node-asserted (`internal/enrollment/store.go:290-294`).
4. **The host holds nothing for the attempt.**
   - The graph is the complete inventory: every regular file is a node, or the inventory
     refuses (`internal/hostruntime/reboot_inventory_linux.go:334-339`).
   - The CP therefore requires that no graph node path names the operation (route,
     `persistent-checkpoints/<op>.*`, or any `checkpoint-transition-*/<op>*`), and that
     the source checkpoint's store ownership is still the exact version 2
     `resume_retryable` record the command's `PriorOwnership` names, with no version 3
     claim.
   - The host proves the same thing under its own lock. The inventory request carries an
     `UndeliveredTransitions` claim, `{owner, operation, checkpoint,
     prior_ownership_sha256, manifest_sha256}`. The inventory checks it against the
     decoded ownership, and the retirement executor re-proves it under `LOCK_EX` before
     its intent.
   - A partial or empty record under any of those names is a present record (F6) and
     refuses with `transition_record_partial`. A lost record cannot fake absence either:
     the host writes only after receiving a grant, and a grant implies a row (step 1). So
     a host record lost to power failure always comes with a grant row, which already
     moves the attempt out of the `undelivered` class.
5. **The fence trigger must admit the unrouted current operation.**
   - 0047 lets a fenced machine row change only if `current_operation_id` is in
     `selected_operation_ids` (`migrations/0047_reboot_retirement.sql:60`), and those are
     routes only (B14).
   - The version 3 command therefore adds `UndeliveredOperationIDs` (sorted, each one an
     operation bound by the closure's undelivered class), and a migration replaces the
     0047 function so that it also accepts membership in that list. The existing branch
     stays byte-identical.
   - `selected_operation_ids` keeps its meaning. Graph routes are not widened to
     non-routes.

After CP retirement completion, the attempt stays immutable fenced history:
`transitioning`, with its operation still `pending`. The `machine_reboot_undelivered_transitions`
row is the typed statement that it is closed by reboot. Busy predicates exempt exactly
that operation and that checkpoint, which is the same pattern as
`rebootCollectionBusyExcept`'s bound terminal operation
(`internal/machines/reboot_collection.go:157-162`).

### 4.6 Host inventory of cross-generation records (replaces B8-B11 for version 3)

`RecoveryInventoryRequest` v3 carries `OldGenerations` and the CP's
`UndeliveredTransitions` claims. Every rule below runs only for v3. Versions 1 and 2 keep
`refuseTransitionHistory` unchanged.

**Boot- and root-scoped checks (B10)** keep reading the anchor. They are sound because
set validity (§4.1 rule 3) proves the equality for every member. The workspace device,
boot ID, `MachineIDHash`, root identity and lane directory are the same for all members.

**Record-scoped generation checks (B9)** become "the generation the record names is a
member of the set". Exact binding is the CP's job. Each such record is either a manifest
(the CP already matches manifest digests against its own suspend receipts,
`internal/machines/reboot_ownership.go:181-207`) or a typed record that the CP binds by
digest (below). On the CP side, B9 tightens to "a manifest's
`Source.NodeGenerationSHA256` equals the incarnation generation of its
`Source.StartOperationID`".

Qualification receipts on the root (`internal/hostruntime/reboot_inventory_qualification_linux.go:67-70`)
must each name a set member, with the full preimage equal.

**Transition records, executor order.** `refuseTransitionHistory` stays the first gate.
In v3 it no longer refuses outright: it hands each transition operation's records to a
classifier, which accepts exactly these record sets and refuses everything else with a
typed reason.

- **`collected` (G1).** In executor order (F5 lists the writers):
  - `<op>.transition-execution.json`, decoded and checked with the projection's own rule
    (`internal/hostruntime/checkpoint_projection.go:273-284`): grant scope, digest,
    `NodeGenerationSHA256 = target`;
  - the route `fleet/<op>.json`;
  - the store's version 3 ownership chain from `ClaimTransitionResume`
    (`internal/checkpoint/ownership_transition.go:201`) through collection;
  - `<op>.transition-resume-intent.json` and `<op>.transition-resumed.json`
    (`checkpoint_projection.go:297-308`);
  - zero or more predecessor disposals (`checkpoint_projection.go:248-256`) with their
    family records;
  - the successor's ordinary suspend records on the target generation;
  - the store's version 3 collection intent and receipt (`checkpoint.CollectTransition`,
    `internal/checkpoint/collection_transition.go:29`, `:94`) and
    `checkpoint-transition-collections/<cp>.{intent,completed}.json`.

  For each operation the classifier also checks:
  - `proof.Source` and `proof.Target` are both set members and distinct;
  - `evidence.Source.Qualification` and `evidence.Target.Qualification` equal those
    members' full preimages;
  - `ValidateCheckpointTransitionDiff(policy, evidence) == nil` is re-run on the retained
    command.

  Absent: every terminal, ambiguous, disposal and cleanup record of that operation.
- **`cleaned` (G2).** `checkpoint-transition-deletions/{intent,completed}.json` is
  accepted only as the exact closure of one completed transition cleanup, using the
  cleanup executor's own validator (`transitionCleanupCompleted`,
  `internal/hostruntime/checkpoint_transition_cleanup_manager.go:243`). The step-6 PR must
  derive the exact surviving record set from `CleanupTransitionCheckpoint`
  (`:12-241`). This document does not claim it.
- **`undelivered` (G3).** No record at all (§4.5 step 4).

**Typed graph binding.** A new optional graph node field `Transition
*RecoveryTransitionBinding` (graph v3 only) carries, on the records the CP must bind,
`{OperationID, Kind, SourceGenerationSHA256, TargetGenerationSHA256, TypedSHA256}`.
`TypedSHA256` is the executor-level digest the CP also holds:

| Graph record | `TypedSHA256` | CP row it must equal |
|---|---|---|
| `.transition-execution.json` | `Execution.SHA256()` | `checkpoint_transition_execution_grants.execution_sha256` (one row) |
| `.transition-resumed.json` | result digest | `checkpoint_transition_attempts.result` |
| predecessor-disposal receipt | result digest | `checkpoint_transition_lifecycle.result`, kind `predecessor_disposal` |
| collection receipt | result digest | `checkpoint_transition_lifecycle.result`, kind `collection` |
| `checkpoint-transition-deletions/completed.json` | result digest, plus the raw digest (as in 0067, `internal/machines/reboot_cleaned_owner.go:65-69`) | `checkpoint_transition_lifecycle.result`, kind `cleanup` |

The raw `ContentSHA256` stays as it is today. Signature verification of retained grants
on the host is an optional extra (Q5). The CP digest binding is the authority, in line
with the projection's note that it "is conservative metadata, not signature authority"
(`internal/hostruntime/checkpoint_projection.go:279-280`).

**Source-scan guard.** `TestRebootInventoryTransitionPhasesClassified` moves each bound
phase from "pending" to "bound for class X". It keeps refusing any `.transition-` string
it cannot classify.

### 4.7 Collection across generations

- **Scope (B6).** `AdmitRebootCollection` and the host collection compare
  `OldGenerationsSHA256` instead of `OldGenerationSHA256`
  (`internal/machines/reboot_collection.go:270`, `internal/hostruntime/reboot_collection.go:292`).
  `OldBootID` stays the anchor's (`internal/hostruntime/reboot_collection.go:597`).
- **Holds.** `rebootCollectionHolds` already enumerates every unreleased
  `checkpoint_resume_attempts.additional_disk_mib` of the machine
  (`internal/machines/reboot_collection.go:93`). For v3:
  - `collected`: the old checkpoint's hold was already released by the transition
    collection (`internal/machines/checkpoint_transition_collect_delivery.go:167`). The
    successor checkpoints and copies are ordinary holds. The transition attempt's copy is
    excluded only when a typed transition receipt releases it. The step-5 PR must pin, by
    test, exactly which receipt that is, or prove that none exists and that collection
    must release it.
  - `cleaned`: nothing is held. As in 0067, the command binds no reservation.
  - `undelivered`: the attempt's `additional_disk_mib` and the source checkpoint's hold
    are held. The attempt's copy was never materialized. Collection releases it with a
    `machine_reboot_collection_copy_releases` row of basis `undelivered`, bound to the
    `machine_reboot_undelivered_transitions` row. The host collection receipt re-proves
    absence under the lock (§4.5 step 4), and there is no deletion receipt, because
    nothing exists.
- **Typed disposals (B12).** For v3 only, `rebootTypedResumeDisposals` accepts a
  `predecessor_disposal` lifecycle result as the typed receipt of the retired attempt it
  names, bound by digest to the host's `.transition-predecessor-disposed.json`.
  Versions 1 and 2 keep refusing (`internal/machines/reboot_collection_disposals.go:39-41`).
- **Busy (B13).** Added to `rebootRetirementBusy`, `rebootCollectionBusyExcept` and
  `validateRebootOwnership`'s machine-level query
  (`internal/machines/reboot_ownership.go:171`), **in the same PR that first accepts a
  transition-admitted machine**, never earlier (the dead-code defect class from #437):
  - any `checkpoint_transition_lifecycle` row with a NULL result;
  - any `checkpoint_transition_attempts` row with a NULL result, except an operation bound
    as `undelivered` by this registration's closure;
  - any `checkpoint_transition_execution_grants` row with `expires_at > now()`.

  The checkpoint-state clause (`state NOT IN ('running','suspended','retired')`,
  `internal/machines/reboot_retirement.go:286`) already covers every transition state. It
  gets the same single exemption for the `undelivered` checkpoint, and so does the
  pending-operation clause.

---

## 5. Data model, migrations and versioning

### 5.1 Migration (one, in the step that first needs it)

- **`machine_reboot_undelivered_transitions`** (append-only).
  - Columns: `resume_operation_id` PK → `checkpoint_transition_attempts`,
    `retirement_operation_id` → `machine_reboot_retirements`, `registration_id`,
    `machine_id`, `checkpoint_id`, `command_sha256`, `binding` jsonb, `created_at`.
  - The insert trigger requires: the retirement row exists and is not superseded; its
    `command->'undelivered_operation_ids'` contains the operation; zero rows in
    `checkpoint_transition_execution_grants` and `machine_command_receipts` for the
    operation; the attempt result is NULL; the checkpoint is `transitioning` with that
    `resume_operation_id`.
  - No update or delete. When a retirement is superseded, its successor reuses the
    binding (the PK is the attempt). The trigger accepts a successor only through the
    `Supersedes` chain.
- **0047 machine fence function** (`CREATE OR REPLACE`): adds
  `OR r.command->'undelivered_operation_ids' ? OLD.current_operation_id` beside the
  existing `selected_operation_ids` test. The rest of the function is unchanged.
- **0062 classification.** The new table gets a lineage kind (`resume_attempt` through
  `resume_operation_id`) and is listed in `reboot_fence_history_lineage`. Writes on
  fenced machines are refused except the trigger-checked insert, which runs after the
  fence row exists. That needs a narrow `reboot_fence_history_exception` case, insert
  only. `reboot_fence_completeness_integration_test.go` must classify it.
- **0063 copy release.** Add a `basis` value `undelivered` (CHECK) to
  `machine_reboot_collection_copy_releases`. Its insert requires the matching undelivered
  row.
- **No change** to `node_recovery_registrations`. The registration, graph and closure are
  JSON columns, and v3 bytes are self-describing.

### 5.2 Wire and on-disk versions

| Artifact | Today | Version 3 / next | Rule |
|---|---|---|---|
| `RecoveryRootRegistration` | v1 fleet base, v2 lane (`internal/hostruntime/reboot_retirement.go:339`) | **v3**: lane plus `OldGenerations`, `OldGenerationsSHA256` | v3 requires ≥ 2 members, and every set-validity rule holds |
| `RecoveryGraph` | v1, v2 with `QualifiedGeneration` (`internal/hostruntime/reboot_generation_role.go:13-18`) | **v3**: `QualifiedGenerations` replaces `QualifiedGeneration`; nodes may carry `Transition`; `UndeliveredTransitions` | `generationGraphMatches` compares the set digest |
| `RecoveryInventoryRequest` | `Version` 0/1/2 (`internal/hostruntime/reboot_generation_role.go:43-48`) | **v3**: `OldGenerations`, `UndeliveredTransitions` | the executors rebuild it from the command (B8) |
| `RebootRetirementCommand` / `Result` | `Version == Registration.Version` (`internal/hostruntime/reboot_retirement.go:429`, `:519`) | v3 follows automatically; adds `UndeliveredOperationIDs` | `Supersedes` compares `OldGenerationsSHA256` |
| `RebootFence` | v1, domain `agents-cloud-reboot-fence-v1` (`internal/machines/reboot_retirement.go:23-38`) | **v2**, domain `…-v2`: adds `OldGenerationsSHA256`, the owner lineage, and undelivered bindings | v1 fences keep the v1 hash |
| `RebootOwnershipClosure` | v1 (`internal/machines/reboot_ownership.go:23-31`) | **v2**: `OldGenerationsSHA256`, `Lineages`, `Transitions`, `CleanedTransitions` | progress equality compares v2 fields; v1 is unchanged |
| `RebootCollectionCommand` | v1 retirement, v2 cleaned ordinary | **v3**: v3 registrations only, with retirement, cleaned-ordinary and cleaned-transition variants | v1/v2 bytes unchanged |
| Retirement and collection journals | names fixed | names unchanged; intent bytes carry the command version | replay is version-exact |

**Compatibility.**

- v1 and v2 code paths are untouched. Their refusals stay, including the CP
  single-generation rule and the host's `transition_history_cross_generation`.
- An older helper or CP sees v3 and refuses it, because `valid()` switches on the version
  (`internal/hostruntime/reboot_retirement.go:339`) and the inventory checks
  `validGenerationRole`. Mixed deployments fail closed.
- A root registrable today under v2 must not become registrable under v3, because a
  one-member v3 set is refused. A root that needs v3 is never registrable under v2.
  Every authority therefore has exactly one spelling.
- Existing completed v1/v2 retirements and collections are historical. A v3 registration
  cannot supersede or continue them, because `OldGenerationsSHA256` differs from
  `OldGenerationSHA256` by domain, so `Supersedes` and progress refuse.

---

## 6. Threat analysis

| Threat | Example | Defense | Pinned by |
|---|---|---|---|
| Forged cross-generation record | The host adds a `.transition-resumed.json` for an attempt the CP never completed, or with a different runtime | CP digest binding of every typed record to its own row (§4.6 table). The class comes from CP rows only (§4.4) | PG: a substituted `TypedSHA256` refuses at the real `RegisterRebootRoot` |
| Replayed record | A record copied from another owner, checkpoint or root | Executor validators bind operation, manifest, checkpoint, owner profile and node. CP rows are machine-scoped. The graph pins identity and link count | Linux root: corpus near misses per class |
| Partial record (F6) | `.transition-execution.json` truncated by a crash, presented as "undelivered" | Partial = present: typed `transition_record_partial`. `undelivered` also needs zero grant rows, and a grant always precedes the write | Linux root: truncated and empty records; PG: a grant row refuses `undelivered` |
| Set omission or injection | The registration omits the target generation to hide target incarnations, or adds a generation from another boot or lane | CP completeness against `node_qualifications`. Set validity (same boot, lane and profile). Held scope over the set | PG: omitted member, foreign-boot member, foreign-lane member |
| Generation confusion: root vs lane | Evidence carries both `Root` and `Qualification` generations (`internal/hostruntime/checkpoint_transition.go:45-51`) | The set holds lane generations only. Root generations are compared only through `ValidateCheckpointTransitionDiff` on the retained evidence | unit: a root generation offered as a set member fails `qualifiedLaneBinding` |
| Generation confusion: anchor choice | Anchor = source, hoping target-only checks are skipped | Every record-scoped check uses set membership plus CP binding. The anchor is used only for checks proven equal across the set | Linux root: registration with each member as anchor gives the same accepted graph or the same refusal |
| Downgrade to v2 | Register a transition root as v2 | v2 keeps the single-generation CP rule and the host's typed refusal | existing #445 tests stay green unchanged |
| Version 3 with one member | A second spelling of a v2 authority | Refused by set validity | unit |
| Undelivered claim for a delivered attempt | Hide a grant by racing issuance against the fence | The fence transaction reads grants under the machine lock. Issuance takes the same lock and inserts before signing. The trigger re-asserts it. The 0062 trigger blocks later grant inserts | PG: concurrent `authorizeTransitionResume` against `AdmitRebootRetirement`, both orders; the trigger refuses an insert with a grant row present |
| A future signing path without a row | New code signs `CheckpointTransitionResumeScope` without inserting a grant row | New AST guard, in the style of `reboot_fence_coverage_test.go`: every call that signs that scope must be dominated by the grants insert in the same function | Go unit (AST) |
| Live transition race, same node | A peer is transition-admitted between registration and fence | Retirement re-runs `validateRebootOwnership` and closure progress (`internal/machines/reboot_retirement.go:189-195`). A new incarnation changes the closure, so the fence refuses. After the fence, 0047 blocks new incarnations | PG: admission between `RegisterRebootRoot` and `AdmitRebootRetirement` |
| Live transition race, other node or post-reboot | A transition of a machine on this root targets the post-reboot generation | Impossible: `BootID` is in the diff (F1, F4). Admission is same-node (`internal/machines/checkpoint_transition_admission.go:85`) | unit: `ValidateCheckpointTransitionDiff` refuses a `BootID` change (existing coverage, re-pinned) |
| Fence bypass by an unrouted current operation | The 0047 trigger rejects the fence update for an `undelivered` machine, or a widened trigger accepts any unrouted operation | The trigger accepts only `undelivered_operation_ids`. The command's `ValidFor` requires each to be closure-bound | PG: an undelivered operation outside the list refuses; a list entry that is not undelivered refuses |
| Stale old-boot grant | A pre-reboot target-generation grant replayed to the post-reboot helper | Grants bind the old-boot generation. The helper session is in memory and dies with the boot (F5). Fenced CP paths refuse | existing launch and repair tests; Linux root: replay after a simulated boot change |
| Second reboot mid-retirement | The current boot changes again | Unchanged `Supersedes` semantics, comparing the set digest. The undelivered binding is carried by the PK | PG: supersede with the same set; refuse a different set |
| Bounds | A huge set, or many transitions per owner | Set ≤ 4. Per-owner transitions are bounded by `MaxRetiredResumeAttempts` and the machine generation ≤ 1024 (`internal/checkpoint/ownership_transition.go:56`, `:62`). Graph bounds are unchanged | unit |

---

## 7. Staged implementation plan

Each step is one PR. Each is safe on its own because the other side, or a later version
gate, still refuses. Each is revert-sensitive: reverting its production change makes a
named test fail.

1. **Real two-generation fixture (test-only).** #445 found that
   `transitionPreparationFixture` uses synthetic digests that cannot form a registration.
   This step adds:
   - a PG fixture with a node qualified on two lane generations that differ only in the
     helper, each satisfying `qualifiedLaneBinding`, that drives the real
     `admitCheckpointTransitionTx`;
   - a Linux-root fixture that produces real executor records for the `collected` class.

   Assertions are the current refusals only (v2 single-generation rule;
   `transition_history_cross_generation`). Validity check: both generations pass
   `rebootGenerationValid`, `qualifiedLaneBinding` and `ValidateCheckpointTransitionDiff`.
2. **DTOs and gates (no acceptance).** Adds:
   - the set type, set validity and `OldGenerationsSHA256`;
   - the v3 fields on registration, graph, request, command, fence and closure;
   - `RecoveryTransitionBinding`.

   Every consumer refuses v3. Tests: golden v1/v2 bytes and hashes unchanged; v3 refused
   at every entry point (`valid`, `ValidFor`, inventory, `RegisterRebootRoot`,
   executors); set-validity unit table.
3. **Helper-upgrade peers (G4), host then CP.**
   - 3a, host: the v3 inventory, where every owner wholly on one member, with no
     transition records, passes membership checks. Refusals are typed; transitions stay
     refused in v3 too.
   - 3b, CP: completeness, held scope over the set, per-owner lineage with no generation
     change allowed, and closure v2.
   - Revert test: `TestRebootRegistrationAcceptsHelperUpgradePeers` fails on revert. A
     mutation that drops completeness lets an omitted held machine through and must fail
     `…RefusesOmittedGeneration`.
4. **Retirement and collection for v3 (still no transitions).** Fence v2, `Supersedes`,
   collection scope digest, executors rebuilding the v3 request. Real call sites:
   `AdmitRebootRetirement`, `CompleteRebootRetirement`, `AdmitRebootCollection`,
   `CompleteRebootCollection`, `CollectRegisteredRoot`.
5. **Collected transitions (G1).**
   - Includes: CP classification; graph `Transition` bindings; host classifier for the
     `collected` record set; v3 `predecessor_disposal` binder; transition busy clauses,
     added here and only here.
   - Hold mapping for the transition copy, pinned by test.
   - Updates the source-scan guard and corpus.
6. **Transition-cleaned owners (G2).** CP cleaned-transition rule, host `deletions`
   family closure, and the v3 cleaned-transition collection variant.
7. **Undelivered attempts (G3).** The migration (§5.1), `UndeliveredOperationIDs`, the
   fence-transaction proof, the host absence proof in inventory, retirement and
   collection, the `undelivered` copy release, and the grant-signing AST guard.

Steps 1-2 change no behavior. Steps 3-7 each widen acceptance by exactly one class.

## 8. Test plan

**PostgreSQL, real call sites only.** Tests call `RegisterRebootRoot`, `ConfirmRebootRoot`,
`AdmitRebootRetirement`, `CompleteRebootRetirement`, `AdmitRebootCollection`,
`AuthorizeRebootCollection` and `CompleteRebootCollection` through the Step 1 fixture,
with the real admission, delivery, collect and cleanup transactions producing the rows.
No emulated rows, except where a test needs a state the code cannot reach, and that test
must say why. Per class:

- accept, then retire, then collect, with exact usage deltas;
- the peer on the same root collected in either order;
- every refusal in §6, with no row written;
- concurrency tests (grant issuance against the fence, admission against the fence,
  supersede) using two connections and both lock orders.

**Linux root** (`TestReboot*`, `TestRebootInventory*`, `TestRebootCollection*`,
`TestRetainedRecoveryFleet*`, `TestRecoveryInventory*`, `TestOwnerLock*`):

- real executor records per class;
- corpus near misses per class (wrong generation member, swapped source and target,
  missing middle phase, an extra terminal record, partial records, symlinks, wrong ids);
- the shadow differential from #445, extended so that every v3 refusal re-runs as v2 and
  must still be refused;
- crash boundaries for the undelivered absence re-proof inside the retirement and
  collection executors.

**Environment.** `/root` on an exec tmpfs and `GOCACHE` on disk, as in #424, #437 and
#445.

**Mutation checks, minimum per step:**

- drop completeness;
- held scope back to the anchor only;
- allow a generation change without a transition command;
- skip the `c.NodeGeneration == incarnation` rule;
- accept a grant row as `undelivered`;
- treat a partial record as absent;
- widen the 0047 trigger to any unrouted operation;
- drop a typed-digest comparison;
- add busy clauses without acceptance (the guard must flag this as unreachable);
- v3 with one member.

Each mutation must fail a named test.

**Unit tests.** Set validity, version gates, golden hashes, and the AST guards (fence
coverage, grant-signing dominance, transition phase classification).

## 9. Open questions for the security reviewer

- **Q1. Undelivered proof strength.** Is "zero grant rows and zero command receipts under
  the machine lock, plus the fence row and a DB trigger in the same transaction" a
  sufficient proof that an attempt was never and can never be delivered? Or must the
  host also attest (beyond absence) that no session existed? Its sessions are in memory
  only (F5).
- **Q2. Issued, expired, unrecorded attempts.** The host's absence, F5's ordering and the
  boot change argue that a grant issued before the reboot and never recorded was never
  used. That rests on the host being honest about absence. Should this class stay held
  (proposed), or be accepted with an operator acknowledgement?
- **Q3. Set bound and completeness source.** Is ≤ 4 generations per boot right? Should
  completeness count qualifications that were accepted but later retired or expired
  (`valid_until`)? Proposed: yes. Any generation the CP ever accepted for that boot can
  carry incarnations.
- **Q4. Non-transition straddles.** Should a stop and start across a helper upgrade be
  accepted by the same contract? Proposed: no. It is a separate class without a typed
  proof, and it stays `generation_straddle_untyped`.
- **Q5. Grant signatures in the inventory.** Should the read-only inventory verify
  retained execution-grant signatures with the configured issuer key, or is the CP digest
  binding sufficient (proposed)?
- **Q6. Cgroup recreation.** Set validity clears cgroup identity unconditionally. Should
  a member be admitted with a different cgroup only if some accepted transition policy
  allowed recreation?
- **Q7. Acknowledged `transition_running`.** Should retirement-only acceptance be added
  for a successor that ran, with the result accepted, but not collected? It would need a
  rule for the source checkpoint's still-unreleased hold.
- **Q8. Helper rollback.** Pairwise-distinct helpers refuse a boot with an A→B→A helper
  history. Is that acceptable (proposed), or must the set allow repeated helpers when the
  cgroup differs?
- **Q9. Anchor semantics.** Keeping `OldGeneration` as an anchor minimizes churn in B10.
  Is the per-check equality argument (§4.6) reviewable enough, or should every consumer
  take the set explicitly?
- **Q10. Collection without a deletion receipt.** Is releasing the never-materialized
  target-copy debt of an undelivered attempt, on a host absence re-proof alone,
  acceptable accounting?
