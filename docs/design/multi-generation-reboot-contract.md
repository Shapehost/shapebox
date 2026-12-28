# Multi-generation reboot contract (design)

Status: **Proposed — requires human security review before implementation steps 3+.**
**Steps 1 and 2 of §7 are done in source; nothing accepts version 3.** #459 added the
fixture and guards, and #464 added the version 3 DTOs and refusal gates. Both merged on
19 November. #837 (C8 of the [M5 exit-gate audit](../reports/m5-exit-gate-audit-2026-11-30.md))
re-checked them at `65500b6f` and typed the gate at the one inventory entry point added
since, the teardown planner
([report](../reports/multi-generation-reboot-steps-1-2-recheck-2026-11-30.md)). Steps 3 to 7
widen acceptance and must not land until a human security reviewer has signed off on the
open questions in §9.
Base: `codex/network-retention-integration` at `a0002635`.

Review history: an independent adversarial design review (PR #450) re-verified every
citation against `a0002635` and corrected the stale ones. It also tightened §4.3 (the
transition's predecessor is a retired resume attempt), §4.5 (which locks and statements
the proof depends on, and the second grant-signing path), §4.1 and §4.2 (unqualified
generations) and §5.1 (the supersede binding, and a copy-release `basis` column that does
not exist yet). §9 was rewritten as decisions with a proposed default each.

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

Citations use `path:line` against `a0002635`. On 2026-12-06 its `path:line` citations were re-mapped to `cfa584ab` (`scripts/ci/doc_citations.py`: lines that only moved through git history, the rest by hand); a citation written `path:N` at `<commit>` keeps that commit.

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
  (`internal/machines/checkpoint_transition_admission.go:245`). It builds the resume
  identity and proof on that target (`:248-249`).
- `admitCheckpointTransitionTx` inserts a `machine_incarnations` row on the target
  generation, with `previous_operation_id` set to the machine's current operation
  (`internal/machines/checkpoint_transition_admission.go:182`). It moves the machine onto
  that operation and generation (`:185`), and un-releases compute (`:188`). It marks the
  checkpoint `transitioning` (`:192`) and records the attempt, including the target-copy
  disk debt (`:195`, `:198`). All of this happens at admission, before anything is sent to
  the host.
- That "current operation" is never a suspend. A transition is admitted only from a
  `resume_retryable` checkpoint (`internal/machines/checkpoint_transition_admission.go:98`),
  and its preparation requires the checkpoint's `ResumeCommand` to be the machine's current
  operation (`internal/machines/checkpoint_transition_preparation.go:194`). So the
  predecessor is always the checkpoint's last **retired ordinary resume attempt**. An
  ordinary resume inherits the previous command's `NodeGeneration` (`c := old`,
  `internal/machines/checkpoint_resume.go:230`), so that attempt is on the source
  generation.

So every transition-admitted machine has incarnations on its node under two generation
digests. #445 pinned this premise on the real admission transaction
(`TestTransitionAdmissionIncarnationIsCrossGeneration`).

### 1.2 The reboot contract is single-generation at every binding point

| # | Binding point | Single-generation rule today |
|---|---|---|
| B1 | Registration envelope | `RecoveryRootRegistration` has one `OldGeneration`/`OldGenerationSHA256` (`internal/hostruntime/reboot_retirement.go:417-437`). `valid()` (`:440-443`) requires `wellFormed`, which hashes it and ties it to the root (`:459`, `:462-467`). `generationGraphMatches` ties a v2 graph's `QualifiedGeneration` to it (`internal/hostruntime/reboot_generation_role.go:44-56`). |
| B2 | Qualification of the old generation | One accepted `node_qualifications` row for `OldGenerationSHA256` (`internal/machines/reboot_ownership.go:60-67`). |
| B3 | Held-owner scope | Held = open reservation on the node **and** some incarnation on `OldGenerationSHA256` (`internal/machines/reboot_ownership.go:105-107`). Every held machine must be a graph owner (`:120-124`). |
| B4 | Per-incarnation generation | Every incarnation of every graph owner on the node must be on `OldGenerationSHA256` and must have a route in the graph (`internal/machines/reboot_ownership.go:188-208`). The routed operation count must equal the route count (`:215-217`). |
| B5 | Per-command generation | Each routed command must have `c.NodeGeneration == OldGenerationSHA256` (`internal/machines/reboot_ownership.go:229`). |
| B6 | Closure, progress, supersede, collection scope | `RebootOwnershipClosure.OldGenerationSHA256` (`internal/machines/reboot_ownership.go:23-49`, `:111`). Progress equality (`:308`). The retirement predecessor (`internal/machines/reboot_retirement.go:247`) and `RebootRetirementCommand.Supersedes` (`internal/hostruntime/reboot_retirement.go:638`). The collection's registration match on the CP (`internal/machines/reboot_collection.go:287`) and on the host (`internal/hostruntime/reboot_collection.go:405`). |
| B7 | Cleaned owners | `rebootCleanedOwner` requires an incarnation on `OldGenerationSHA256` (`internal/machines/reboot_cleaned_owner.go:41`). It requires the accepted *ordinary* cleanup's source and resume identity to name it (`:63`). |
| B8 | Host inventory request | `RecoveryInventoryRequest.OldGeneration` (`internal/hostruntime/reboot_inventory.go:254-268`). The retirement executor rebuilds it from the command (`internal/hostruntime/reboot_retirement_authority.go:118`), and so does the collection executor (`internal/hostruntime/reboot_collection_linux.go:440`). |
| B9 | Host record generation checks | Suspend intent `Source.NodeGenerationSHA256 != q.OldGeneration.hash()` (`internal/hostruntime/reboot_inventory_linux.go:763`). The collection family (`internal/hostruntime/reboot_inventory_collections_linux.go:72`). The resume retirement source (`internal/hostruntime/reboot_inventory_resume_retirement_linux.go:150`). The ordinary resume source (`internal/hostruntime/reboot_inventory_ordinary_resume_linux.go:236`). Qualification receipts on the root (`internal/hostruntime/reboot_inventory_qualification_linux.go:30-37`, `:77-80`). |
| B10 | Host boot and root checks | Prepared `BootID` (`internal/hostruntime/reboot_inventory_linux.go:687`). Ordinary prepared `BootID` (`internal/hostruntime/reboot_inventory_ordinary_resume_linux.go:252`). Pool prepared `BootID` (`internal/hostruntime/reboot_inventory_qualification_pool_linux.go:22`). Manifest `HostBootID` (`internal/hostruntime/reboot_retirement.go:521`). Root identity (`internal/hostruntime/reboot_inventory_linux.go:284-289`). Workspace device in plans (`internal/hostruntime/reboot_inventory_collections_linux.go:111`, `:117`; `internal/hostruntime/reboot_inventory_resume_retirement_linux.go:170`; `internal/hostruntime/reboot_inventory_ordinary_resume_linux.go:286`, `:484`). Lane binding (`internal/hostruntime/reboot_inventory_linux.go:327-337`). |
| B11 | Transition history | Refused before any owner record is bound. Families are refused during the walk (`internal/hostruntime/reboot_inventory_linux.go:558-561`). Phases and v3 metadata are refused right after it (`internal/hostruntime/reboot_inventory_linux.go:317-319`, `internal/hostruntime/reboot_inventory_transition_linux.go:50-66`), with reason `transition_history_cross_generation` (`internal/hostruntime/reboot_inventory.go:15-29`). |
| B12 | Typed disposals | `rebootTypedResumeDisposals` refuses a transition predecessor disposal (`internal/machines/reboot_collection_disposals.go:23`, `:39-41`). |
| B13 | Busy sets | `rebootRetirementBusy` (`internal/machines/reboot_retirement.go:327-336`) and `rebootCollectionBusyExcept` (`internal/machines/reboot_collection.go:163-179`) have no `checkpoint_transition_*` clause. Today that is harmless (#445). |
| B14 | Fence trigger on `machines` | A fenced machine row may change only if `current_operation_id` is in the command's `selected_operation_ids` (`migrations/0047_reboot_retirement.sql:60`). Those are graph routes only (`internal/hostruntime/reboot_retirement.go:590-607`). |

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

*Review of F1: is there a path where they differ further?* None was found.

- The CP runs the diff on the stored evidence in `transitionPolicyFresh`
  (`internal/machines/checkpoint_transition_preparation.go:129`). That runs when the preparation is
  recorded (`:265`) and when it is accepted (`:320`), again in the admission transaction (through
  `transitionPreparationFresh`, `internal/machines/checkpoint_transition_admission.go:95`),
  and again at every launch grant (`transitionLaunchFresh`,
  `internal/machines/checkpoint_transition_delivery.go:32`).
- The host runs it again: on the evidence (`internal/hostruntime/checkpoint_transition_evidence.go:26`)
  and on the command (`internal/hostruntime/checkpoint_transition_execution.go:31`).
- The two lane preimages are not taken on trust. `transitionQualificationsFresh` requires an
  accepted `node_qualifications` row whose `receipt->'host_generation'` equals each preimage
  exactly. For the target, that row must also be the node's current Ready qualification
  (`internal/machines/checkpoint_transition_preparation.go:148-174`).
- The command's `NodeGeneration` and the resume identity are taken only from
  `prep.Evidence.TargetNodeGenerationSHA256` (`internal/machines/checkpoint_transition_admission.go:245`, `:248`).
- The evidence's source generation must equal the checkpoint manifest's source generation (`internal/machines/checkpoint_transition_preparation.go:198`).

Within one side, `transitionEnvironmentValid` additionally forces root and lane onto the same
device, with a distinct inode and profile, and onto the same boot, kernel, helper and cgroup
(`internal/hostruntime/checkpoint_transition.go:77-88`).

The remaining residual is generations that change **without** a transition: restart
(`internal/machines/restart.go:108`, `:159`) and cold recovery
(`internal/machines/checkpoint_cold.go:149`, `:225`) move a machine onto the node's current
generation. Those straddles are out of scope (Q4).

**F2. The node generation of a machine is the qualification-lane generation.** Evidence
binds `Source/TargetNodeGenerationSHA256` to `Source/Target.Qualification.hash()`
(`internal/hostruntime/checkpoint_transition.go:72`). A version 2 registration
(`qualification_lane`) already binds its old generation to the lane through
`qualifiedLaneBinding` (`internal/hostruntime/reboot_generation_role.go:40-54`). That
binding checks the lane directory identity, the profile hash and the per-generation
`Artifacts.Helper == HelperSHA256`. The contract therefore extends **only** the version 2
qualification-lane role. Version 1 (fleet base) stays single-generation.

**F3. The fleet profile does not contain the helper.** `Profile` lists Firecracker,
jailer, kernel, rootfs and data disk, but no helper (`internal/hostruntime/types.go:14-45`).
So one `FleetProfile` and one base-profile binding (`internal/hostruntime/reboot_inventory_linux.go:341-347`)
serve every generation of a lineage. This holds only while F1 does.

**F4. After a reboot, no transition can be delivered, terminalized, collected or cleaned
by the transition lifecycle.** The generation hash covers `BootID`
(`internal/hostruntime/generation.go:24`, `:39-43`), so every pre-reboot generation
differs from every post-reboot one. Each transition path requires the node to currently
report the transition's target generation:

- launch preparation and authorization: `transitionQualificationsFresh` requires
  `n.reported_generation = target` and an accepted qualification of it
  (`internal/machines/checkpoint_transition_preparation.go:163`), through
  `transitionLaunchFresh` (`internal/machines/checkpoint_transition_delivery.go:40`);
- terminal, repair and no-delivery recovery: `transitionRecoveryCurrent` requires
  `n.reported_generation = m.node_generation_sha256 = target` and
  `desired_state <> 'reboot_fenced'` (`internal/machines/checkpoint_transition_terminal.go:58`);
- collection: `internal/machines/checkpoint_transition_collect.go:163`;
- cleanup: `internal/machines/checkpoint_transition_cleanup.go:96`.

A heartbeat that changes the reported generation also clears the qualification
(`internal/enrollment/store.go:383`), so the node would need a fresh accepted
qualification of a generation that carries the old boot ID. A new transition cannot
target the post-reboot generation from a pre-reboot checkpoint either, because the
`BootID` difference fails `ValidateCheckpointTransitionDiff` (F1).

**Consequence:** a transition that was not settled before the reboot cannot be settled
afterwards except by the reboot contract. Refusing it is the safe default, but it means
its machine (and today its whole root) stays held.

**F5. Host durable state for an attempt starts only at execution, and execution needs an
execution grant that the CP records first.**

- Host preparation is in memory only: the session is kept in
  `f.transitionResumeSessions` (`internal/hostruntime/checkpoint_transition_launch_linux.go:207-212`).
  The fences it runs are read-only (`transitionLaunchSourceFence`,
  `internal/hostruntime/checkpoint_transition_launch_fence_linux.go:15-77`).
- `ExecuteTransitionResume` needs that live session
  (`internal/hostruntime/checkpoint_transition_launch_linux.go:229`) and a valid authorization.
  Its first durable write is `<op>.transition-execution.json` (`:305`). Then come the fleet
  route `fleet/<op>.json` (`:308`), the v3 claim (`:395`), the resume intent (`:403`) and
  the resumed record (`:468`).
- On the CP, `authorizeTransitionResume` locks the machine through `checkpointNode`
  (`internal/machines/checkpoint_delivery.go:44`). It inserts the
  `checkpoint_transition_execution_grants` row (`internal/machines/checkpoint_transition_delivery.go:180-197`)
  and the `machine_command_receipts` row (`:206-215`) before it signs (`:216`). All of it
  happens in one transaction (`:220`).
- The HTTP handler returns the grant only when that call returns no error
  (`internal/httpapi/checkpoint_transition_launch.go:53-57`).
- The repair and no-delivery paths can write `.transition-execution.json` only from a
  retained authorization that must match an existing, expired grant row
  (`internal/machines/checkpoint_transition_ambiguous.go:177-189`;
  `internal/hostruntime/checkpoint_transition_repair_linux.go:81`).

*Review of F5: every place a transition-resume grant is signed.* `SignCheckpoint` with
`CheckpointTransitionResumeScope` has exactly two production call sites:

1. `authorizeTransitionResume` (`internal/machines/checkpoint_transition_delivery.go:216`):
   inserts the row, or reuses the exact existing row for a replay (`:180-197`), then signs.
   A replay can never extend an expiry (`:201-204`), and there is a cap of 16 rows per
   operation (`:186`).
2. `LookupCheckpointTransitionAuthorization` (`internal/machines/checkpoint_transition_selection.go:86`):
   re-signs **only** an existing row, with that row's original `authorized_at`/`expires_at`
   (`:74-86`). With no row it returns `found=false` and signs nothing (`:75-76`). So it
   never creates authority, but it is a second signer that a guard has to allow for (§6).

Both reach the row through `checkpointNode`. That takes `project_quotas … FOR UPDATE`,
then the **node row** `nodes … FOR UPDATE` (through `authenticate` →
`enrollment.LockIdentity`, `internal/enrollment/rotation.go:41`), then `machines … FOR UPDATE`
(`internal/machines/checkpoint_delivery.go:44`), and only then `rebootUnfenced`
(`internal/machines/checkpoint_delivery.go:47`), so a fenced machine gets neither. Every
lifecycle signer reaches `checkpointNode` through its `transition*Node` prologue. The node
row, not the machine row, is the lock that serializes grant issuance against the fence
(§4.5 step 1; pinned by #459).

Lifecycle scopes (terminal, ambiguous, disposals) also write rows into
`checkpoint_transition_execution_grants`, through `signTransitionLifecycle`
(`internal/machines/checkpoint_transition_terminal_delivery.go:87-124`). Those rows are keyed
by the **lifecycle** operation id, not the resume operation id. 0062 resolves both kinds to
the machine (`migrations/0062_reboot_fence_completeness.sql:24-30`). Any "grant rows of
this attempt" predicate in this design therefore means: rows keyed by the resume operation
**or** by any of its `checkpoint_transition_lifecycle` operations.

*Sign before commit.* The store computes the signature inside the
transaction and checks the commit before returning the grant
(`internal/machines/checkpoint_transition_delivery.go:216-223`).
On commit error the store returns an empty grant. The handler writes a
grant only on success (`internal/httpapi/checkpoint_transition_launch.go:53-57`).
If the database committed but its acknowledgement was lost, the row
remains even though the caller did not receive the grant. That attempt
cannot count as `undelivered`. The source guard in §6 checks the ordering
and the empty result on commit error.

*Prepare.* A prepare grant (`internal/machines/checkpoint_transition_delivery.go:126`) first
stores `preparation_request` on `checkpoint_transition_attempts` (`:116-125`). On the host, prepare pins the payload
read-only (`O_RDONLY`, `internal/hostruntime/checkpoint_transition_payload_linux.go:56`)
and keeps the session in memory. An attempt can therefore be prepared, and its command
read through `SelectCheckpointTransition` (`internal/machines/checkpoint_transition_selection.go:16-44`,
which signs nothing), while it is still "undelivered" in the sense of this design: it was
**never execution-authorized**.

*Receipts are not DB-fenced.* `machine_command_receipts` has no 0047 or 0062 trigger, so
only the application checks fence it. After the fence, the database-level guarantee that
no new authority can appear rests on the 0062 trigger on
`checkpoint_transition_execution_grants` (`migrations/0062_reboot_fence_completeness.sql:145`),
plus the new trigger in §5.1.

So zero grant rows for the attempt (in the sense above), observed in a statement after the
node row lock (§4.5 step 1), means no execution authority for that operation was ever
handed out.

**F6. Executor journal writes are create-write-fsync, not rename.** `writeExclusive` does
`O_CREATE|O_EXCL`, write, `fsync`, then fsyncs the directory
(`internal/hostruntime/journal.go:225-261`). The executor's first record is written this way
(`internal/hostruntime/checkpoint_transition_launch_linux.go:305`). A crash can leave an
empty or truncated record under the final name. **A partial record is a present record,
never absence.**

Not every writer of a `.transition-execution.json` works this way. The no-delivery repair
path writes it through `retirementWriteExact` (`internal/hostruntime/checkpoint_transition_repair_linux.go:81`).
That function stages `checkpoint-resume-retirements/.publish-<name>.tmp` and publishes it
with `Renameat2(RENAME_NOREPLACE)` (`internal/hostruntime/checkpoint_resume_retirement_linux.go:575-578`,
`:754`, `:721`). A crash there can leave the staging file and no final record. Every
absence proof in this design therefore has to cover **any path containing the operation
id**, staging files included (§4.5 step 4). Covering only the final record names is not
enough.

A dirent lost to power failure before the directory fsync is real absence. It is safe here
only because the host writes nothing before it holds a grant, and a grant implies a CP row
(F5).

**F7. The CP fence is machine-scoped, so it already covers both generations.**

- `rebootUnfenced` (`internal/machines/reboot_retirement.go:51-65`) is reached by every
  grant path. `checkpointNode` calls it (`internal/machines/checkpoint_delivery.go:47`),
  and `TestEveryMachineGrantChecksRebootFence` enforces it
  (`internal/machines/reboot_fence_coverage_test.go:21-25`).
- 0062 resolves every transition table row to its machine and refuses writes for a fenced
  machine (`migrations/0062_reboot_fence_completeness.sql:14-39`, the per-table lineage at `:53-58`,
  then `:105-133` and `:141-146`).
- 0047 refuses new incarnations, checkpoints and machine updates
  (`migrations/0047_reboot_retirement.sql:48-84`).

None of these mentions a generation. What is generation-specific is what the fence
*binds* (B6, B14), not what it *blocks*.

---

## 3. Goals and non-goals

### Goals

- **G1. Settled collected transitions.** A machine whose transition the CP accepted, whose
  old checkpoint the CP collected (`checkpoint_transition_lifecycle` kind `collection` has
  a result, the transition attempt's target-copy debt is released by a
  `checkpoint_resume_copy_releases` row, the checkpoint is `retired`, and its hold is
  released: `internal/machines/checkpoint_transition_collect_delivery.go:167-181`), and whose later
  history is ordinary history on the target generation. Its root is registrable,
  retirable and collectable.
- **G2. Transition-cleaned owners.** A machine deleted by an accepted transition cleanup
  (`checkpoint_transition_lifecycle` kind `cleanup` has a result;
  `internal/machines/checkpoint_transition_cleanup_delivery.go:205-221`) is a cleaned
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
  incarnations change generation other than at a transition incarnation. That means
  restart (`internal/machines/restart.go:159`) or cold recovery
  (`internal/machines/checkpoint_cold.go:225`) onto a newer helper generation. See open
  question Q4.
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
   `BootID`, `MachineIDHash`, `Kernel`, CPU, root identity and filesystem (F1). The Q6
   default tightens this: cgroup identity may differ only between members linked by an
   accepted transition whose policy allowed recreation. A pure host-side DTO cannot see
   policies, so that part is a CP rule (§4.3).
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

Notes on the query:

- **It does not filter on `retired_at` or `valid_until`.** Those columns are deliberately
  absent. A qualification that was retired (`migrations/0008_qualification_retirement.sql:1`)
  or has expired can still carry incarnations, so it must be in the set. That is the
  proposed default for Q3.
- **The set of accepted pairs only grows.** Each challenge is its own row
  (`migrations/0006_node_qualification.sql:5-22`), and the only writes to an existing row
  are its acceptance and its retirement. Since migrations `0069` and `0071` (the release
  after `REV_S3`), old rows are pruned, but an accepted row that is the newest of its
  `(generation_sha256, host_generation)` pair leaves only into the append-only
  `node_qualification_anchors` ledger, in the same transaction, and the database refuses
  any other removal ([anchor retention](../qualification-anchor-retention.md) §2.5). So the
  query above must read live rows **and** the ledger (`UNION` with the same boot and
  workspace filters on `host_generation`); `rebootOldBootGenerations`
  (`internal/machines/qualification_anchors.go`) is that reader. The source-scan guard
  `TestHistoricalQualificationReadersReadTheLedger` fails on a new historical reader of
  `node_qualifications` that skips the ledger.
- **The node cannot add a member by itself.** A node can claim a generation it never
  qualified only by getting a qualification accepted: the challenge, the receipt check and
  `accepted_at` are all CP-side. The node also cannot omit a member, because set equality
  is checked against CP rows.
- **There is a residual risk.** A node that is already compromised could, after the
  reboot, get a qualification accepted whose receipt carries the old `BootID`. That would
  add a member. The set would then grow, held scope would grow with it, and the
  registration would fail closed on any machine whose records do not match. This is the
  same trust that v2 already places in `boot_id` inside the receipt. It is not new.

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

**Unqualified generations refuse (new; closes the omission class on the CP side).**
Completeness is computed from qualifications, while held scope is computed from
incarnations. The two only line up if every incarnation generation has an accepted
qualification. Today that holds by construction, not by check:

- create, restore and publication restore take `n.reported_generation` only through a
  Ready `node_inventory` join (`internal/machines/admission.go:201`,
  `internal/machines/snapshot_restore.go:104`, `internal/machines/publication_restore.go:172`);
- restart needs an accepted qualification on both sides (`internal/machines/restart_generation.go:28`, `:34`);
- cold recovery reads `reported_generation` directly (`internal/machines/checkpoint_cold.go:149`),
  but its eligibility check requires the node to be Ready on it (`checkpointLaunchEligible`,
  `internal/machines/checkpoint_resume.go:34`);
- [damage recovery](../../internal/machines/checkpoint_damage_apply.go)
  checks the reported generation against the accepted qualification and
  the stored private successor on the same Ready node.
- an ordinary resume inherits the old generation (so does the probe-only attempt after a
  same-boot generation change, `internal/machines/checkpoint_resume_generation.go`, which
  adds no generation);
- a transition's target needs the node's current accepted qualification (F1).

The v3 rule therefore makes this a checked invariant. Take every machine with an open
reservation on the node. If any of its incarnations on the node names a generation with no
accepted `node_qualifications` row on that node, the registration refuses
(`generation_unqualified`). A source-scan guard over `INSERT INTO machine_incarnations`
(8 sites today) keeps every new site behind an accepted-qualification predicate.

Without this rule, an incarnation on an unqualified old-boot generation would be outside
both the set and the held scope. Host membership checks (§4.6) would still refuse its
records, so the failure would be closed. But the CP would not be the one refusing, and that
is the wrong layer.

### 4.3 Per-owner generation lineage (replaces B4, B5)

For each graph owner, the CP reads the owner's incarnations on the node in `generation`
order, exactly as `internal/machines/reboot_ownership.go:188` does, and derives the
**owner lineage** `[(operation_id, generation_sha256)...]`. It accepts the lineage only
if all of the following hold:

1. Every generation is a member of the set.
2. Every incarnation's command, loaded through the canonical decoder (`loadCommand`), has
   `c.NodeGeneration == incarnation.node_generation_sha256`. Today this is implied,
   because both must equal `OldGenerationSHA256`. With a set, it has to be stated.
3. The generation changes between consecutive incarnations `i-1 → i` **only** at a
   version 7 transition command whose `CheckpointTransition.Proof` names
   `Source = gen(i-1)` and `Target = gen(i)`.
   - Its `PreviousOperationID` must be `op(i-1)`, which admission sets
     (`internal/machines/checkpoint_transition_admission.go:242`).
   - `op(i-1)` is **not** a suspend. It is the checkpoint's last retired *ordinary resume
     attempt* (§1.1; `internal/machines/checkpoint_transition_preparation.go:194`).
   - The rule binds the chain explicitly. The incarnation named by the transition
     manifest's `Source.StartOperationID` is `op(j)` for some `j < i-1`. Every incarnation
     from `op(j)` to `op(i-1)` must be on `gen(i-1)`, and every one after `op(j)` must be a
     resume attempt of that checkpoint, retired in the command's
     `PriorOwnership.RetiredAttempts`. The resume identity's `PreviousRetirementSHA256` must
     equal the last of those retirements (`internal/machines/checkpoint_transition_admission.go:248`).
   - `Manifest.Source.NodeGenerationSHA256 = gen(i-1)` then follows. It is checked anyway.
   - A transition is never re-admitted from its own target: a transition attempt never
     returns its checkpoint to `resume_retryable`, because only ordinary resume retirement
     does that (`internal/machines/checkpoint_resume_retirement.go:266`).

   A generation change anywhere else is `generation_straddle_untyped`. That includes
   restart and cold recovery (F1, Q4).
4. Every transition incarnation must be classified (§4.4) as `collected` (G1),
   `cleaned` (G2) or `undelivered` (G3). Any other class refuses with that class's reason.
5. Routes:
   - every incarnation keeps the existing rule (a route in the graph, and the command
     digest equals the route's `CommandSHA256`);
   - **except** the single `undelivered` transition incarnation, which must be the
     owner's last incarnation and the machine's `current_operation_id`
     (`internal/machines/checkpoint_transition_admission.go:185`). It must have **no**
     route, and no graph node may name it (§4.5).

     The count check `len(operations) == len(routes)`
     (`internal/machines/reboot_ownership.go:215-217`) counts that operation as
     "bound, unrouted".

6. Cgroup (proposed Q6 default):
   - If two set members differ in cgroup identity, at least one owner lineage must
     cross between them at a transition whose stored policy has
     `AllowCgroupRecreation=true`.
   - Members that no transition links must have equal cgroup identity.

The closure records each owner lineage (`RebootOwnershipClosure` v2, §5.2), so retirement
and collection compare the exact lineage, not a recomputation.

### 4.4 Transition classification (CP, from its own rows only)

Each transition attempt of a graph owner (a row in `checkpoint_transition_attempts` whose
`checkpoint_resume_attempts.machine_id` is the owner's machine) is classified under the
machine lock.

"Grant rows of the attempt" here always means rows keyed by the resume operation **or** by
any of its lifecycle operations (F5). Each class query is its own statement, run after both
the `nodes … FOR UPDATE` that serializes against grant issuance and the held query's
`FOR UPDATE OF m,r` that locks the machine (§4.5 step 1). It is never a subquery of either
locking statement.

| Class | CP conditions (all must hold) | Accepted? |
|---|---|---|
| `collected` | Attempt `result` accepted and `ValidFor` its command (`readTransitionOperation`, `internal/machines/checkpoint_transition_admission.go:206-220`). Exactly one `collection` lifecycle row, with a result. Exactly one `checkpoint_resume_copy_releases` row for the attempt, whose `release_operation_id` is that collection operation (`internal/machines/checkpoint_transition_collect_delivery.go:167`). The old checkpoint is `retired` and its hold is released (`:170-181`). Every `predecessor_disposal` row has a result. A retired predecessor attempt that has no typed disposal stays an ordinary collection hold (`internal/machines/reboot_collection.go:94`), and §4.7 accepts a `predecessor_disposal` result as its typed disposal. No terminal-kind row. No lifecycle row with a NULL result. No unexpired grant of the attempt. | G1 |
| `cleaned` | Machine `deleted`/`deleted` and released. Exactly one `cleanup` lifecycle row, with a result. Every checkpoint is `retired` with its hold released. Never reboot-fenced or reboot-collected (the 0067 conditions, `internal/machines/reboot_cleaned_owner.go:40-54`, with the cleanup kind replaced). | G2 |
| `undelivered` (= never execution-authorized) | `checkpoint_transition_attempts.result IS NULL`. **No** `checkpoint_transition_execution_grants` row of the attempt. **No** `machine_command_receipts` row for the operation. **No** `checkpoint_transition_lifecycle` row with `resume_operation_id = op`. The checkpoint is `transitioning` with `resume_operation_id = op`. The machine's `current_operation_id = op` (`desired_state='running'`, `observed_state='resuming'`). The `operations` row of `op` is `pending`. `preparation_request` may be set, because a prepare grant leaves no durable host state (F5). Q1 decides whether to require it to be NULL. | G3 |
| anything else | for example a grant row with no result (`transition_delivery_uncertain` or `transition_in_flight`), a terminal kind (`transition_terminal_unsettled`), or a pending lifecycle row | refused |

Classification reads only CP rows. The host graph must then match the class exactly
(§4.6), and a mismatch refuses.

### 4.5 Undelivered attempts: proving the attempt can never be delivered

The registration is observation only. The proof is made **at the retirement fence**, in
the `AdmitRebootRetirement` transaction. That transaction takes `nodes … FOR UPDATE`
(`internal/machines/reboot_retirement.go:206`) and re-runs `validateRebootOwnership`
(`:225`). `AdmitRebootRetirement` never locks the machine row itself. The machine lock is
the `FOR UPDATE OF m,r` inside the held-owner query
(`internal/machines/reboot_ownership.go:107`). An undelivered machine is always in that
query, because admission un-released its compute and the reservation stays open
(`internal/machines/checkpoint_transition_admission.go:188`). The v3 held query over the
set must keep `FOR UPDATE OF m,r`.

1. **No authority was ever handed out.**
   - The class requires zero grant rows and zero command receipts, read in a statement
     after the node row lock and the machine row lock.
   - **The serializing lock is the node row, not the machine row** (corrected by #459,
     which pins it in `TestRebootFenceSerializesWithCheckpointGrantPrologue`). Both sides
     take `nodes … FOR UPDATE` before anything that decides the outcome:
     - grant issuance: `checkpointNode` takes `project_quotas … FOR UPDATE`, then
       `authenticate` → `enrollment.LockIdentity` takes `nodes … FOR UPDATE`
       (`internal/enrollment/rotation.go:41`), then `machines … FOR UPDATE`
       (`internal/machines/checkpoint_delivery.go:44`), then `rebootUnfenced`. Both signers
       of the resume scope and every lifecycle signer (through its `transition*Node`
       prologue) run it first (F5);
     - the fence: `AdmitRebootRetirement` takes `nodes … FOR UPDATE`
       (`internal/machines/reboot_retirement.go:206`) before `validateRebootOwnership`, whose
       held query then takes the machine lock (`FOR UPDATE OF m,r`).

     The machine lock is therefore always taken second, with the node lock already held,
     and is never contended between these two transactions. Each signer signs only with a
     row in the same transaction. A grant is returned only on a nil error from the commit
     (`internal/httpapi/checkpoint_transition_launch.go:53-57`).
   - **Lock and snapshot requirement (READ COMMITTED).** The trap applies to the statement
     that *first* waits on the other transaction, which today is the `nodes … FOR UPDATE`
     statement on either side. When its lock is granted after the other side commits,
     PostgreSQL re-checks only the locked row, and subqueries of that statement keep its
     old snapshot. Every later statement takes a fresh snapshot. Two cases:
     - The fence's node lock is granted after a concurrent grant transaction commits. The
       "zero grant rows" check, as a later statement, sees the committed row.
     - The grant transaction's node lock is granted after the fence commits.
       `rebootUnfenced`, a later statement, sees the fence row and refuses.

     Either order is therefore safe, and §8 pins both. Requirements for steps 4 and 7:
     - the "zero grant rows" check (and every §4.4 class query) is a separate statement
       after the fence's `nodes … FOR UPDATE`. It must **never** be a subquery of the
       node-locking statement. Folding it into the held query's `FOR UPDATE OF m,r` is
       harmless today only because the node lock was taken first; do not rely on that;
     - every grant path must keep taking the node lock (through `checkpointNode`) before
       `rebootUnfenced` and before signing. A grant path that stopped doing so would make
       the machine row the first contended lock, and then the machine-lock statement
       would carry the trap. The step 2 guard (`TestTransitionGrantSigningRequiresLedgerRow`)
       pins that each ledger signer and lifecycle caller runs that prologue before it
       signs;
     - the step 7 race test must pin "both sides take `nodes … FOR UPDATE` first", and the
       §8 mutation "move the check into the `FOR UPDATE` statement as a subquery" must
       target the fence's `nodes … FOR UPDATE` statement. Targeting the machine lock
       would leave the mutation alive.
   - If a commit succeeds but reports an error, the row exists, so the attempt is not
     classified `undelivered`. That is the safe direction.
   - Repair and no-delivery authority need an existing grant row
     (`internal/machines/checkpoint_transition_ambiguous.go:183`).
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
   node-asserted (`internal/enrollment/store.go:379-383`).
4. **The host holds nothing for the attempt.**
   - The graph is the complete inventory: every regular file is a node, or the inventory
     refuses (`internal/hostruntime/reboot_inventory_linux.go:421-426`).
   - The CP therefore requires that **no graph node path contains the operation id
     anywhere**. That covers the route, `persistent-checkpoints/<op>.*`, every
     `checkpoint-transition-*` family, and staging files such as
     `checkpoint-resume-retirements/.publish-<op>.transition-execution.json.tmp` (F6). The
     CP also requires that the source checkpoint's store ownership is still the exact
     version 2 `resume_retryable` record the command's `PriorOwnership` names, with no
     version 3 claim.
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
(`internal/machines/reboot_collection.go:158-163`).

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
`internal/machines/reboot_ownership.go:268-294`) or a typed record that the CP binds by
digest (below). On the CP side, B9 tightens to "a manifest's
`Source.NodeGenerationSHA256` equals the incarnation generation of its
`Source.StartOperationID`".

Qualification receipts on the root (`internal/hostruntime/reboot_inventory_qualification_linux.go:77-80`)
must each name a set member, with the full preimage equal.

**Transition records, executor order.** `refuseTransitionHistory` stays the first gate.
In v3 it no longer refuses outright: it hands each transition operation's records to a
classifier, which accepts exactly these record sets and refuses everything else with a
typed reason.

- **`collected` (G1).** In executor order (F5 lists the writers):
  - `<op>.transition-execution.json`, decoded and checked with the projection's own rule
    (`internal/hostruntime/checkpoint_projection.go:457-468`): grant scope, digest,
    `NodeGenerationSHA256 = target`;
  - the route `fleet/<op>.json`;
  - the store's version 3 ownership chain from `ClaimTransitionResume`
    (`internal/checkpoint/ownership_transition.go:201`) through collection;
  - `<op>.transition-resume-intent.json` and `<op>.transition-resumed.json`
    (`checkpoint_projection.go:481-492`);
  - zero or more predecessor disposals (`checkpoint_projection.go:432-440`) with their
    family records;
  - the successor's ordinary suspend records on the target generation;
  - the store's version 3 collection intent and receipt (`checkpoint.CollectTransition`,
    `internal/checkpoint/collection_transition.go:125`; intent validity `:43`, receipt
    validity `:29`) and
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
  `internal/hostruntime/checkpoint_transition_cleanup_manager.go:257`). The step-6 PR must
  derive the exact surviving record set from `CleanupTransitionCheckpoint`
  (`:12-255`). This document does not claim it.
- **`undelivered` (G3).** No record at all (§4.5 step 4).

**Typed graph binding.** A new optional graph node field `Transition
*RecoveryTransitionBinding` (graph v3 only) carries, on the records the CP must bind,
`{OperationID, Kind, SourceGenerationSHA256, TargetGenerationSHA256, TypedSHA256}`.
`TypedSHA256` is the executor-level digest the CP also holds:

| Graph record | `TypedSHA256` | CP row it must equal |
|---|---|---|
| `.transition-execution.json` | `Execution.SHA256()` | exactly the row `(operation_id, execution_sha256)` of `checkpoint_transition_execution_grants`. The primary key is the pair (`migrations/0051_checkpoint_transition_execution.sql:39-47`), and an operation may have up to 16 rows (`internal/machines/checkpoint_transition_delivery.go:186`), so this matches one row, not "the operation's only row" |
| `.transition-resumed.json` | result digest | `checkpoint_transition_attempts.result` |
| predecessor-disposal receipt | result digest | `checkpoint_transition_lifecycle.result`, kind `predecessor_disposal` |
| collection receipt | result digest | `checkpoint_transition_lifecycle.result`, kind `collection` |
| `checkpoint-transition-deletions/completed.json` | result digest, plus the raw digest (as in 0067, `internal/machines/reboot_cleaned_owner.go:66-70`) | `checkpoint_transition_lifecycle.result`, kind `cleanup` |

The raw `ContentSHA256` stays as it is today. Signature verification of retained grants
on the host is an optional extra (Q5). The CP digest binding is the authority, in line
with the projection's note that it "is conservative metadata, not signature authority"
(`internal/hostruntime/checkpoint_projection.go:463-464`).

**Source-scan guard.** `TestRebootInventoryTransitionPhasesClassified` moves each bound
phase from "pending" to "bound for class X". It keeps refusing any `.transition-` string
it cannot classify.

### 4.7 Collection across generations

- **Scope (B6).** `AdmitRebootCollection` and the host collection compare
  `OldGenerationsSHA256` instead of `OldGenerationSHA256`
  (`internal/machines/reboot_collection.go:287`, `internal/hostruntime/reboot_collection.go:405`).
  `OldBootID` stays the anchor's (`internal/hostruntime/reboot_collection.go:718`).
- **Holds.** `rebootCollectionHolds` already enumerates every unreleased
  `checkpoint_resume_attempts.additional_disk_mib` of the machine
  (`internal/machines/reboot_collection.go:94`). For v3:
  - `collected`: the old checkpoint's hold was already released by the transition
    collection (`internal/machines/checkpoint_transition_collect_delivery.go:170`). The
    successor checkpoints and copies are ordinary holds.

    The transition attempt's own target-copy debt is released by the same collection
    completion. It writes `checkpoint_resume_copy_releases` with
    `resume_operation_id = <transition op>` and
    `release_operation_id = <collection lifecycle op>`
    (`internal/machines/checkpoint_transition_collect_delivery.go:167`).
    `rebootCollectionHolds` already excludes any attempt that has such a row
    (`internal/machines/reboot_collection.go:94`). So no new hold rule is needed. The
    `collected` class requires that row (§4.4), and step 5 pins by test that reboot
    collection neither double-releases nor re-holds that copy.
  - `cleaned`: nothing is held. As in 0067, the command binds no reservation.
  - `undelivered`: the attempt's `additional_disk_mib` and the source checkpoint's hold
    are held. The attempt's copy was never materialized. Collection releases it with a
    `machine_reboot_collection_copy_releases` row whose new `basis` column (§5.1) is
    `undelivered`, bound to the `machine_reboot_undelivered_transitions` row. The host collection receipt re-proves
    absence under the lock (§4.5 step 4), and there is no deletion receipt, because
    nothing exists.
- **Typed disposals (B12).** For v3 only, `rebootTypedResumeDisposals` accepts a
  `predecessor_disposal` lifecycle result as the typed receipt of the retired attempt it
  names, bound by digest to the host's `.transition-predecessor-disposed.json`.
  Versions 1 and 2 keep refusing (`internal/machines/reboot_collection_disposals.go:39-41`).
- **Busy (B13).** Added to `rebootRetirementBusy`, `rebootCollectionBusyExcept` and
  `validateRebootOwnership`'s machine-level query
  (`internal/machines/reboot_ownership.go:255`), **in the same PR that first accepts a
  transition-admitted machine**, never earlier (the dead-code defect class from #437):
  - any `checkpoint_transition_lifecycle` row with a NULL result;
  - any `checkpoint_transition_attempts` row with a NULL result, except an operation bound
    as `undelivered` by this registration's closure;
  - any `checkpoint_transition_execution_grants` row with `expires_at > now()` that
    resolves to the machine, keyed by a resume operation **or** a lifecycle operation
    (the 0062 `transition_operation` resolution, `migrations/0062_reboot_fence_completeness.sql:24-30`).

  The checkpoint-state clause (`state NOT IN ('running','suspended','retired')`,
  `internal/machines/reboot_retirement.go:329`) already covers every transition state. It
  gets the same single exemption for the `undelivered` checkpoint, and so does the
  pending-operation clause.

---

## 5. Data model, migrations and versioning

### 5.1 Migration (one, in the step that first needs it)

- **`machine_reboot_undelivered_transitions`** (append-only).
  - Columns: `resume_operation_id` → `checkpoint_transition_attempts`,
    `retirement_operation_id` → `machine_reboot_retirements`, `registration_id`,
    `machine_id`, `checkpoint_id`, `command_sha256`, `binding` jsonb, `created_at`.
    `PRIMARY KEY(resume_operation_id, retirement_operation_id)`.
  - The insert trigger requires all of the following:
    - the retirement row exists and is not superseded;
    - its `command->'undelivered_operation_ids'` contains the operation;
    - there are zero `checkpoint_transition_execution_grants` rows keyed by the operation
      or by any of its lifecycle operations;
    - there are zero `checkpoint_transition_lifecycle` rows for it;
    - there are zero `machine_command_receipts` rows for it;
    - the attempt result is NULL;
    - the checkpoint is `transitioning` with that `resume_operation_id`;
    - if the attempt already has rows, the newest one names a retirement that the new
      retirement supersedes (`superseded_at IS NOT NULL` and the new command's
      `predecessor.operation_id`).

    Under READ COMMITTED, each statement inside the plpgsql trigger takes a fresh snapshot,
    so the trigger sees grant rows committed before it runs.
  - No update or delete. A superseding retirement appends its own row. (An earlier draft
    used the attempt alone as the PK and "reused" the row. That cannot work for an
    append-only table whose trigger requires a non-superseded retirement.)
- **0047 machine fence function** (`CREATE OR REPLACE`): adds
  `OR r.command->'undelivered_operation_ids' ? OLD.current_operation_id` beside the
  existing `selected_operation_ids` test. The rest of the function is unchanged.
- **0062 classification.** The new table gets a lineage kind (`resume_attempt` through
  `resume_operation_id`) and is listed in `reboot_fence_history_lineage`. Writes on
  fenced machines are refused except the trigger-checked insert, which runs after the
  fence row exists. That needs a narrow `reboot_fence_history_exception` case, insert
  only. `reboot_fence_completeness_integration_test.go` must classify it.
- **0063 copy release.** `machine_reboot_collection_copy_releases`
  (`migrations/0063_reboot_storage_collection.sql:50-57`) has **no** `basis` column today.
  - Add `basis text NOT NULL DEFAULT 'materialized' CHECK(basis IN ('materialized','undelivered'))`.
    Existing rows and existing code paths keep `materialized`.
  - An insert with `undelivered` requires the matching `machine_reboot_undelivered_transitions`
    row of the collection's retirement.
  - The 0063 history trigger (`:73`) already forbids updating or deleting a row, so the
    basis cannot be rewritten later.
- **No change** to `node_recovery_registrations`. The registration, graph and closure are
  JSON columns, and v3 bytes are self-describing.

### 5.2 Wire and on-disk versions

| Artifact | Today | Version 3 / next | Rule |
|---|---|---|---|
| `RecoveryRootRegistration` | v1 fleet base, v2 lane (`internal/hostruntime/reboot_retirement.go:449`) | **v3**: lane plus `OldGenerations`, `OldGenerationsSHA256` | v3 requires ≥ 2 members, and every set-validity rule holds |
| `RecoveryGraph` | v1, v2 with `QualifiedGeneration` (type `internal/hostruntime/reboot_retirement.go:213`; role check `internal/hostruntime/reboot_generation_role.go:15-28`) | **v3**: `QualifiedGenerations` replaces `QualifiedGeneration`; nodes may carry `Transition`; `UndeliveredTransitions` | `generationGraphMatches` compares the set digest |
| `RecoveryInventoryRequest` | `Version` 0/1/2 (`internal/hostruntime/reboot_generation_role.go:57-65`) | **v3**: `OldGenerations`, `UndeliveredTransitions` | the executors rebuild it from the command (B8) |
| `RebootRetirementCommand` / `Result` | `Version == Registration.Version` (`internal/hostruntime/reboot_retirement.go:563`, `:674`) | v3 follows automatically; adds `UndeliveredOperationIDs` | `Supersedes` compares `OldGenerationsSHA256` |
| `RebootFence` | v1, domain `agents-cloud-reboot-fence-v1` (`internal/machines/reboot_retirement.go:24-50`) | **v2**, domain `…-v2`: adds `OldGenerationsSHA256`, the owner lineage, and undelivered bindings | v1 fences keep the v1 hash |
| `RebootOwnershipClosure` | v1 (`internal/machines/reboot_ownership.go:23-49`) | **v2**: `OldGenerationsSHA256`, `Lineages`, `Transitions`, `CleanedTransitions` | progress equality compares v2 fields; v1 is unchanged |
| `RebootCollectionCommand` | v1 retirement, v2 cleaned ordinary | **v3**: v3 registrations only, with retirement, cleaned-ordinary and cleaned-transition variants | v1/v2 bytes unchanged |
| Retirement and collection journals | names fixed | names unchanged; intent bytes carry the command version | replay is version-exact |

**Compatibility.**

- v1 and v2 code paths are untouched. Their refusals stay, including the CP
  single-generation rule and the host's `transition_history_cross_generation`.
- An older helper or CP sees v3 and refuses it, because `valid()` refuses version 3 and
  `versionShapeValid` switches on the version (`internal/hostruntime/reboot_retirement.go:447-455`) and the inventory checks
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
| Set omission or injection | The registration omits the target generation to hide target incarnations, or adds a generation from another boot or lane | CP completeness against `node_qualifications`, including retired and expired rows. Set validity (same boot, lane and profile). Held scope over the set | PG: omitted member, foreign-boot member, foreign-lane member, retired-qualification member |
| Unqualified incarnation generation | An incarnation on an old-boot generation that has no accepted qualification, so it is outside both the set and the held scope | `generation_unqualified` refusal (§4.2). Source-scan guard over every `INSERT INTO machine_incarnations` | PG: an emulated row is required, because no real path reaches this state (the test must say so); unit: AST guard |
| Generation confusion: root vs lane | Evidence carries both `Root` and `Qualification` generations (`internal/hostruntime/checkpoint_transition.go:45-51`) | The set holds lane generations only. Root generations are compared only through `ValidateCheckpointTransitionDiff` on the retained evidence | unit: a root generation offered as a set member fails `qualifiedLaneBinding` |
| Generation confusion: anchor choice | Anchor = source, hoping target-only checks are skipped | Every record-scoped check uses set membership plus CP binding. The anchor is used only for checks proven equal across the set | Linux root: registration with each member as anchor gives the same accepted graph or the same refusal |
| Downgrade to v2 | Register a transition root as v2 | v2 keeps the single-generation CP rule and the host's typed refusal | existing #445 tests stay green unchanged |
| Version 3 with one member | A second spelling of a v2 authority | Refused by set validity | unit |
| Undelivered claim for a delivered attempt | Hide a grant by racing issuance against the fence | Both sides take `nodes … FOR UPDATE` first (`checkpointNode` through `authenticate`; `AdmitRebootRetirement` at `internal/machines/reboot_retirement.go:206`), then the machine row (`checkpointNode`; the held query `FOR UPDATE OF m,r`). The grant check is a separate statement after the node lock (§4.5 step 1). Issuance signs only with a row in its own transaction. The new trigger re-asserts this. The 0062 trigger blocks later grant inserts | PG: concurrent `authorizeTransitionResume` against `AdmitRebootRetirement` on two connections, both lock orders; a mutation that folds the grant check into the fence's `nodes … FOR UPDATE` statement must fail; the trigger refuses an insert with a grant row present |
| Re-signing after the fence | `LookupCheckpointTransitionAuthorization` re-signs an existing (expired) row for a fenced machine | `checkpointNode` → `rebootUnfenced` refuses (`internal/machines/checkpoint_transition_selection.go:62`). The re-signed interval is the original one (`:86`) | PG: lookup on a fenced machine refuses |
| A future signing path without a row | New code signs `CheckpointTransitionResumeScope` without a grant row | New AST guard, in the style of `reboot_fence_coverage_test.go`. Every production `SignCheckpoint(CheckpointTransitionResumeScope, …)` must be preceded, in the same function and transaction, by an `INSERT INTO checkpoint_transition_execution_grants` or by an exact `SELECT … WHERE operation_id=$1 AND execution_sha256=$2` of that row. The signer checks its error and calls `tx.Commit()` immediately. On commit failure it must return the error and an empty grant. Today that allows exactly `authorizeTransitionResume` and `LookupCheckpointTransitionAuthorization`, and it excludes the test-support package `internal/transitiontest` (`internal/transitiontest/fixture.go:149`) | Go unit (AST); the mutation "sign before the select/insert" must fail |
| Live transition race, same node | A peer is transition-admitted between registration and fence | Retirement re-runs `validateRebootOwnership` and closure progress (`internal/machines/reboot_retirement.go:225-231`). A new incarnation changes the closure, so the fence refuses. After the fence, 0047 blocks new incarnations | PG: admission between `RegisterRebootRoot` and `AdmitRebootRetirement` |
| Live transition race, other node or post-reboot | A transition of a machine on this root targets the post-reboot generation | Impossible: `BootID` is in the diff (F1, F4). Admission is same-node (`internal/machines/checkpoint_transition_admission.go:92`) | unit: `ValidateCheckpointTransitionDiff` refuses a `BootID` change (existing coverage, re-pinned) |
| Fence bypass by an unrouted current operation | The 0047 trigger rejects the fence update for an `undelivered` machine, or a widened trigger accepts any unrouted operation | The trigger accepts only `undelivered_operation_ids`. The command's `ValidFor` requires each to be closure-bound | PG: an undelivered operation outside the list refuses; a list entry that is not undelivered refuses |
| Stale old-boot grant | A pre-reboot target-generation grant replayed to the post-reboot helper | Grants bind the old-boot generation. The helper session is in memory and dies with the boot (F5). Fenced CP paths refuse | existing launch and repair tests; Linux root: replay after a simulated boot change |
| Second reboot mid-retirement | The current boot changes again | Unchanged `Supersedes` semantics, comparing the set digest. The undelivered binding is carried by the PK | PG: supersede with the same set; refuse a different set |
| Bounds | A huge set, or many transitions per owner | Set ≤ 4. Per-owner transitions are bounded by `MaxRetiredResumeAttempts` and the machine generation ≤ 1024 (`internal/checkpoint/ownership_transition.go:56`, `:62`). Graph bounds are unchanged | unit |

---

## 7. Staged implementation plan

Each step is one PR. Each is safe on its own, because the other side or a later version
gate still refuses. Each is revert-sensitive: reverting its production change makes the
named test fail. **Steps 3 to 7 require the human security review (§9) first.**

1. **Real two-generation fixture (test-only; no production change).** #445 found that
   `transitionPreparationFixture`
   (`internal/machines/checkpoint_transition_preparation_integration_test.go:46`) uses
   synthetic digests that cannot form a registration. This step adds:
   - a PG fixture with a node qualified on two lane generations that differ only in the
     helper, each satisfying `qualifiedLaneBinding`. It drives the real
     `admitCheckpointTransitionTx`, `authorizeTransitionResume`, `completeTransitionResume`
     and the collect and cleanup delivery transactions. The qualification rows come from
     the real `AcceptQualification` (`internal/enrollment/qualification.go:190`). If that
     path cannot produce a smoke receipt under test, the fixture may insert rows directly,
     and it must say why;
   - a Linux-root fixture that produces real executor records for the `collected` class.

   Assertions: only the current refusals (the v2 single-generation rule, and
   `transition_history_cross_generation`), plus a validity check that both generations pass
   `rebootGenerationValid`, `qualifiedLaneBinding` and `ValidateCheckpointTransitionDiff`.
   There is nothing to revert-test, because nothing in production changes.
2. **DTOs, gates and guards on existing code (no acceptance).** Adds:
   - the set type, set validity and `OldGenerationsSHA256`;
   - the v3 fields on registration, graph, request, command, fence and closure;
   - `RecoveryTransitionBinding`;
   - the grant-signing AST guard (§6). It constrains code that exists today, so it is not
     dead code, and it should hold before any step relies on F5;
   - the source-scan guard that every `INSERT INTO machine_incarnations` sits behind an
     accepted-qualification predicate (§4.2).

   Every consumer refuses v3. Tests:
   - golden v1/v2 bytes and hashes are unchanged (adding `omitempty` fields must not change
     a v1/v2 hash);
   - v3 is refused at every entry point (`valid`, `ValidFor`, inventory,
     `RegisterRebootRoot`, `AdmitRebootRetirement`, `AdmitRebootCollection`, the executors);
   - a set-validity unit table;
   - both guards fail on a seeded violation.

   There is no behavior change. The revert test is the gate table itself: dropping a v3
   gate makes `TestRebootV3RefusedEverywhere` fail.

   > **TODO (open; must precede step 3).** #459 landed only part of this step: the
   > grant-signing guard (`TestTransitionGrantSigningRequiresLedgerRow`), the
   > incarnation-insert guard (`TestEveryMachineIncarnationIsOnAQualifiedGeneration`, test-only;
   > the `generation_unqualified` refusal itself stays in step 3b), and the fence/grant race
   > test. **None of the version 3 data types or refusal gates exist yet**: the set type,
   > set validity and `OldGenerationsSHA256`; the v3 fields on registration, graph,
   > request, command, fence and closure; `RecoveryTransitionBinding`; the golden v1/v2
   > byte and hash test; the set-validity table; and `TestRebootV3RefusedEverywhere`. They
   > land in their own PR, refusing v3 at every entry point. No step 3 work starts before
   > that PR merges.
   >
   > **Done (TODO closed).** #464 added the v3 types, set validity, gates and tests. It merged
   > on 19 November
   > ([report](../reports/multi-generation-reboot-v3-gates-2026-11-19.md)) and adds no
   > migration. Every gate is one removable line or call, and the report names the test
   > that each gate's removal fails.
   >
   > **Re-checked at `65500b6f` (#837, C8).** Every entry point that takes a registration,
   > graph, request or command is listed with its gate and test in the
   > [re-check report](../reports/multi-generation-reboot-steps-1-2-recheck-2026-11-30.md).
   > One entry point was added after #464: the teardown planner (CKP-02 T2,
   > `shapebox node teardown-plan --inventory-request`). It was gated by the reader, but it reported the
   > refusal as `inventory_refused`. It now keeps `reboot_registration_v3_unsupported`
   > (`TestPlanRefusesVersion3InventoryRequestTyped`). A new entry point must be added to
   > that list and to a gate test.

   **Refusal causes that steps 3 to 5 must retire in a stated order.** #459 measured that
   a version 2 registration of a transition-crossing machine (its lineage fixture, on
   either lane generation) is refused by **three independent control-plane rules**. Each
   one alone refuses, so removing any single one leaves every refusal test passing. They
   fire in this order:
   1. B4, per-incarnation generation: `generation != registration.OldGenerationSHA256`
      (`internal/machines/reboot_ownership.go:198`);
   2. B5, per-command generation: `c.NodeGeneration != registration.OldGenerationSHA256`
      (`internal/machines/reboot_ownership.go:229`), which fires once B4 is removed;
   3. the checkpoint-manifest closure: `manifests[id] != receipt.Manifest.SHA256()`
      (`internal/machines/reboot_ownership.go:280`), which fires once B4 and B5 are removed.
      A v2 graph can carry only checkpoints on its own qualified generation (B1,
      `generationGraphMatches`), so the other generation's checkpoint is always missing.

   The host refuses independently as well (B11, `transition_history_cross_generation`).
   Requirements:
   - **Step 3b changes all three together, in one PR.** It replaces B4 and B5 with §4.3
     rules 1 and 2 (every incarnation and command on a set member, with
     `c.NodeGeneration == incarnation`). It widens the manifest closure to bind each
     checkpoint to its own member through the v3 graph. A generation change is still
     refused. Changing only one or two of them is untestable, because the remaining rule
     masks the change.
   - **After step 3b, a transition-crossing owner must be refused by exactly one named
     rule:** §4.3 rule 3 (`generation_straddle_untyped`, or the transition-class refusal of
     §4.4), not by a leftover B4, B5 or closure mismatch. Step 3b adds a test on the #459
     lineage fixture (`newMultiGenerationLineagePG`) that asserts that typed reason under
     v3. It also adds a mutation for each of the three rules: disabling that rule alone
     must not change the refusal reason.
   - **Step 5 then lifts only §4.3 rule 3, for the `collected` class**, together with the
     host classifier that replaces B11 for that class. Version 2 keeps all three rules
     unchanged. It stays single-generation.
3. **Helper-upgrade peers (G4): registration and confirmation only.** This is observation
   only: no fence and no storage change. It is the first widening.
   - 3a, host: the v3 inventory. Every owner lies wholly on one member, with no transition
     records, and passes the membership checks. Refusals are typed, and transitions stay
     refused in v3 as well.
   - 3b, CP: completeness, the `generation_unqualified` refusal, held scope over the set,
     per-owner lineage with no generation change allowed, and closure v2.
     `AdmitRebootRetirement` still refuses v3 (the step 2 gate).
   - Revert tests: reverting the change makes `TestRebootRegistrationAcceptsHelperUpgradePeers`
     fail. A mutation that drops completeness must fail
     `TestRebootRegistrationRefusesOmittedGeneration`.
4. **Helper-upgrade peers (G4): retirement and collection.** This is the first step that
   fences machines and releases storage, and it is still for G4 only. It adds fence v2,
   `Supersedes` over the set digest, the collection scope digest, and the executors
   rebuilding the v3 request.
   - Real call sites: `AdmitRebootRetirement`, `CompleteRebootRetirement`,
     `AdmitRebootCollection`, `AuthorizeRebootCollection`, `CompleteRebootCollection`,
     and on the host `CollectRegisteredRoot`.
   - Revert test: `TestRebootCollectionHelperUpgradePeers`, with exact usage deltas. A
     mutation that compares `OldGenerationSHA256` in `Supersedes` must fail
     `TestRebootRetirementSupersedeRequiresSameGenerationSet`.
5. **Collected transitions (G1): registration, retirement and collection.**
   - Includes: CP classification; graph `Transition` bindings; the host classifier for the
     `collected` record set; the v3 `predecessor_disposal` binder; the transition busy
     clauses, added here and only here; and the test that the transition copy release is
     neither double-released nor re-held (§4.7).
   - Updates the source-scan guard and the corpus.
   - Revert test: `TestRebootCollectionCollectedTransition`. A mutation that drops one
     typed-digest comparison must fail `TestRebootRegistrationRefusesSubstitutedTransitionDigest`.
6. **Transition-cleaned owners (G2).** The CP cleaned-transition rule, the host
   `deletions` family closure, and the v3 cleaned-transition collection variant. Revert
   test: `TestRebootCollectionTransitionCleanedOwner`.
7. **Undelivered attempts (G3).** The migration (§5.1), `UndeliveredOperationIDs`, the
   fence-transaction proof, the host absence proof in inventory, retirement and
   collection, and the `undelivered` copy release.
   - Revert test: `TestRebootRetirementFencesUndeliveredTransition`.
   - Mutations: accepting a grant row must fail `…RefusesIssuedGrant`; widening 0047 to
     any unrouted operation must fail `…RefusesUnlistedUnroutedOperation`; folding the grant
     check into the fence's `nodes … FOR UPDATE` statement (the first contended lock,
     §4.5 step 1) must fail the two-connection race test.

Summary:

- Steps 1 and 2 change no behavior.
- Step 3 widens observation only, for G4.
- Step 4 widens fencing and collection, for G4.
- Steps 5, 6 and 7 each widen registration, retirement and collection by exactly one
  transition class (G1, G2, G3), in that order. Each later step assumes the earlier ones,
  so they are not reorderable.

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
- concurrency tests on two connections, each in both lock orders:
  - `AuthorizeCheckpointTransitionResume` (the exported wrapper of
    `authorizeTransitionResume`) against `AdmitRebootRetirement`. Each order is forced
    with an advisory-lock or `pg_sleep` hook between the node lock and the grant read (the node row is the first contended
    lock on both sides, §4.5 step 1; #459's `TestRebootFenceSerializesWithCheckpointGrantPrologue`
    forces both orders without hooks by holding the machine row from a third connection).
    Pass condition: either the grant is issued and the retirement refuses `undelivered`,
    or the retirement fences and the grant is refused. Never both;
  - transition admission against the fence;
  - supersede against a concurrent retirement completion;
- `LookupCheckpointTransitionAuthorization` and every lifecycle signer on a fenced
  machine refuse.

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
- v3 with one member;
- drop the `generation_unqualified` refusal;
- filter completeness on `retired_at IS NULL`;
- move the "zero grant rows" check into the fence's `nodes … FOR UPDATE` statement as a
  subquery (not the machine lock, where the mutation is harmless; §4.5 step 1);
- count only resume-keyed grant rows (ignore lifecycle-keyed rows);
- check absence only by final record name (ignore staging files).

Each mutation must fail a named test.

**Unit tests.** Set validity, version gates, golden hashes, and the AST guards (fence
coverage, grant-signing dominance, transition phase classification).

## 9. Open questions for the security reviewer

Each question gives the decision needed, the options, the proposed default, and which step
is blocked until it is answered. "Blocks N" means step N must not merge without an answer.
Steps 1 and 2 are blocked by none of them.

| # | Decision | Options | Proposed | Blocks |
|---|---|---|---|---|
| Q1 | **What proves "never execution-authorized"?** | (a) CP only: zero grant rows of the attempt (resume- or lifecycle-keyed), zero receipts, zero lifecycle rows, read in a statement after the machine `FOR UPDATE`, re-asserted by the §5.1 trigger in the fence transaction, plus host absence of any path containing the op id. (b) As (a), and also require `preparation_request IS NULL`, so no prepare grant was ever issued either. (c) As (a), plus a host attestation that no prepare session existed. | **(a).** Prepare is read-only on the host, and its session is in memory and dies with the boot (F5). (b) would refuse the common "prepared, then the host crashed" case for no gain. (c) is not provable after a reboot. | 7 |
| Q2 | **Issued, expired, unrecorded attempts** (`transition_delivery_uncertain`: at least one grant row, all expired, no host record) | (a) Stay held. (b) Accept with an explicit operator acknowledgement row. (c) Accept on host absence alone. | **(a).** Host absence is only node-asserted, and a lost dirent before the directory fsync is real absence after an execution grant (F6). (b) needs its own reviewed contract. | none (stays refused) |
| Q3 | **Completeness source and set bound** | Source: (a) every accepted qualification of the node with the anchor's boot ID and lane identity, including retired and expired rows; (b) only unretired rows. Bound: n ≤ 4, or larger. Lane identity: (device, inode), so a lane directory recreated within one boot counts as a different root. | **(a), n ≤ 4, (device, inode).** Any accepted generation can carry incarnations. More than 4 helper generations in one boot refuses, and the root stays held. | 3 |
| Q4 | **Non-transition straddles** (restart, `internal/machines/restart.go:108-175`; cold recovery, `internal/machines/checkpoint_cold.go:149-259`; both move a machine onto the current generation) | (a) Refuse, `generation_straddle_untyped`. (b) Accept a straddle at restart or cold recovery when both generations are set members and the command is typed. | **(a).** No typed cross-generation proof exists for these. (b) is a separate contract. | 3 |
| Q5 | **Retained grant signatures in the read-only inventory** | (a) The CP digest binding of `.transition-execution.json` to its exact grant row is the authority. (b) The inventory also verifies the signature with the issuer key. | **(a).** The projection already says this is metadata, not signature authority (`internal/hostruntime/checkpoint_projection.go:463-464`). (b) adds a key dependency to a read-only path. | 5 |
| Q6 | **Cgroup identity across members** | (a) Set validity clears cgroup identity for every member. (b) Members may differ in cgroup only if some accepted transition between them had `AllowCgroupRecreation=true`. Otherwise cgroup must be equal. | **(b)** for transition-linked members. For G4 peers with no transition link, require equal cgroup. That is stricter than the current draft's (a), and it closes a "cgroup changed without a policy" path. | 3 |
| Q7 | **Acknowledged but uncollected `transition_running`** | (a) Stay held. (b) Retirement-only acceptance, with a rule for the source checkpoint's unreleased hold. | **(a)** until a separate design defines the hold rule. | none |
| Q8 | **Repeated helpers in one boot** | Rollback to an *identical* generation yields the same digest, so it is one member and already fine. The question is only A → B → A′, where A′ has helper A but a different cgroup or another field. (a) Refuse: members need pairwise distinct helpers. (b) Allow repeated helpers when the members differ in cgroup. | **(a).** It keeps "helper → member" a function, so evidence maps to exactly one member. | 3 |
| Q9 | **Anchor semantics** | (a) Keep `OldGeneration` as the anchor for boot- and root-scoped checks, sound by set-validity rule 3. (b) Every consumer takes the set explicitly. | **(a)**, with the §6 "anchor choice" test that every member as anchor gives the same result. | 3 |
| Q10 | **Releasing never-materialized copy debt** for an undelivered attempt | (a) A `machine_reboot_collection_copy_releases` row with `basis='undelivered'`, bound to the undelivered row, with the host absence re-proved under the collection lock, and no deletion receipt. (b) Also require an operator acknowledgement. | **(a).** The debt is accounting only: no grant means nothing was ever written (F5). | 7 |
| Q11 | **Who may admit the fence for an undelivered attempt** | (a) The same project-writer membership and `acknowledged` flag that `AdmitRebootRetirement` requires today (`internal/machines/reboot_retirement.go:182`, `:190`). (b) A separate, explicit acknowledgement that the attempt is closed unrun. | **(b).** The transition was admitted by a project writer who expects it to run. Closing it unrun should be a visible, typed decision. | 7 |
