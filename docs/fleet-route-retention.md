# Fleet route retention (design)

**Status:** release N (readers, root history budget and the durable steps
with no caller) is implemented; see [§10](#10-implementation-status). Release
N+1 (the prune) is not. The design text below is unchanged except §10. The
prune lands after tenant network pool retention (#592,
[tenant-network-pool-retention.md](tenant-network-pool-retention.md)). It
follows the structure of that design and of qualification history retention
(#557, #577, [qualification-history-retention.md](qualification-history-retention.md)).

Citations were written at `f611573e` (`codex/network-retention-integration`). Unpinned citations name current lines (re-mapped with `scripts/ci/doc_citations.py`); a citation written `path:N` at `<commit>` keeps that commit.
Paths without a directory are in `internal/hostruntime/`.

## Summary

- Every launch writes a route `fleet/<op>.json`, and nothing removes it
  except reboot collection of a whole owner. A launch here is a start,
  restart, warm resume alias, transition resume, cold recovery, snapshot
  restore or publication import. `PersistentFleet.entries` refuses the
  whole fleet once `fleet/` holds more than 2,048 entries, counting owner
  directories too (`fleet_journal.go:132`). After #592, that cap is the next
  launch ceiling for normal operation: about 17 days at 120 launches a day
  with 10 owners.
- **Deleting a route in place is unsafe.** A route is three things at once:
  1. the **reuse witness**: eight writers treat "no route" as "new
     operation" and write one (§1, class A);
  2. the **anchor of the reboot inventory**: every owner-private record of
     operation `X` binds `routes[X]`;
  3. a **control-plane obligation**: CP reboot ownership needs a graph
     route for every incarnation the CP knows (`internal/machines/reboot_ownership.go:188-215`).
  Deleting `fleet/X.json` would let a replayed command re-admit `X`, and
  would make every reboot registration of that root refuse.
- **Proposal: retire, then unlink.** Copy a dead non-owner route, byte for
  byte, into its owner's private workspace as
  `fleet/<owner>/retired-routes/<op>.json`. Then unlink `fleet/<op>.json`.
  - Normal operation reads only live routes, as today.
  - Every absence-sensitive reader also checks the retired copy.
  - The reboot inventory presents the retired copy as the operation's one
    route node, so the CP still sees every incarnation routed.
  - Reboot collection removes retired copies with the owner directory.
  - Owner routes (`Owner == OperationID`) are never retired.
- **Four things make pruning unsafe until they are fixed** (§8):
  - the retained-peer guard counts an owner's routes
    (`retained_peer_linux.go:29-33`);
  - resource accounting finds a deleted owner through the route named by
    its delete receipt (`fleet.go:363-371`);
  - graph validation and collection assume every route node sits at
    `fleet/<op>.json` (`internal/hostruntime/reboot_retirement.go:302` at `f611573e`,
    `internal/hostruntime/reboot_collection.go:226` at `f611573e`, `reboot_collection_linux.go:577-581` at `f611573e`);
  - **the 2,048-entry cap is today the only backstop for the reboot
    inventory's 16,384-entry bound.** Route retention relocates files and
    removes none. Without a new backstop, a node would keep admitting
    launches past the point where a reboot registration can still
    inventory it (§7).
- **Order with #592:** implement #592 first. Route retirement of a
  restricted operation requires its pool allocation to be tombstoned or
  absent. The two prunes share one per-owner pass and one set of evidence
  (§5).

## 1. Readers and writers of a route

A route `fleet/X.json` is a `fleetEntry` (`fleet.go:29-41`). Its owner is
`O = route.Owner`, and its owner workspace is `fleet/O/`. An **owner route**
has `X == O`. It carries the owner's runtime UID, and every other route of
`O` must repeat that UID (`fleet_journal.go:168-178`). Below, a **retired** route
means one that a prune has removed from `fleet/`.

Readers were found by grepping `f.entries()`, `entries[`,
`writeExclusive(f.dir`, `"fleet"`, `fleet/`, `routes[` and `.Route` across
`internal/` and `scripts/lab/`.

### 1.1 Writers (class W)

W1, W2 and W7 create the route with `f.writeRouteAt` (`fleet_journal.go:196-198`) below the fleet directory descriptor the operation pinned (SEC-90 slice 5f); W3–W6 use `f.writeRoute` (`fleet_journal.go:184-191`), which pins its own. Both call `writeExclusiveAt` below the fleet directory descriptor (at `f611573e`,
`writeExclusive`: `internal/hostruntime/journal.go:190` at `f611573e`). That call creates the final name before writing. W8 links a complete record with
`f.writeImportRoute` (`publication_import.go:175`; `publicationAdmissionWriteAt` below the fleet directory opened beneath the pinned network workspace, SEC-90 slice 5e) and accepts an equal existing one. Before writing a new route, every writer checks the operation ID against live routes, retired routes and unresolved damage claims.

| # | Writer | Absence check | Owner of the new route |
| --- | --- | --- | --- |
| W1 | `StartProfile` (`fleet.go:611`) | `entries[id]` (`:554`) | itself, new UID (`:564-574`) |
| W2 | `RestartProfile` (`fleet.go:716`) | `entries[s.OperationID]` (`:664`) | the previous route's owner |
| W3 | Warm resume alias, `resume` (`fleet_checkpoint.go:252`) | `entries[want.OperationID]` (`:210`) | the source's owner |
| W4 | Cold recovery (`checkpoint_cold_manager.go:311`) | `entries[id]` (`:214`) | itself, new UID (`:279-287`) |
| W5 | Transition resume, `ExecuteTransitionResume` (`checkpoint_transition_launch_linux.go:311`) | `entries[want.OperationID]` refuses if present (`:275`) | the source's owner |
| W6 | Transition repair route, `publishTransitionTerminalClaim` (`checkpoint_transition_repair_linux.go:112`) | `entries[target.OperationID]` (`:104`) | the source's owner |
| W7 | Snapshot restore (`persistent_snapshot_restore.go:339`) | `entries[s.OperationID]` (`:209`) | itself, new UID (`:317-331`) |
| W8 | Publication import (`publication_import.go:175`, `f.writeImportRoute`) | `entries[s.Restore.OperationID]` (`:148`); also refuses `ErrBusy` once `fleet/` holds 1,024 live routes (`:150`) | itself, new UID (`:160-174`) |

W1, W4, W7 and W8 create owner routes, which are never retired. W2, W3, W5
and W6 create non-owner routes, the only possible victims.

All eight writers check unresolved damage claims under the fleet lock
before publishing a new route. A claim reserves its operation ID and
UID/GID pair without adding a live route. Ordinary starts cannot adopt
that reservation. The [claim reader](../internal/hostruntime/fleet_damage_reservations.go)
checks each source journal and matching fence even when a missing
manifest prevents full checkpoint accounting. A malformed claim or
a collision with a live route prevents allocation.

If a workspace lacks a route, the fleet reader checks reservations
under the pinned fleet directory. A held workspace can be empty or
contain the private `checkpoint-damage-recovery` directory and optional
`persistent-disks`. It never enters the route map. Ordinary lookups
with no unmatched directories skip this scan. New managers refuse
workspaces containing the recovery directory. When a lookup needs a new
manager for an empty or missing workspace alongside another owner,
check reservations using the same route snapshot. Writers still check
reservations even when all directories have routes.

### 1.2 Product readers

| # | Reader | What it needs | Safe if a non-owner `X` is retired? |
| --- | --- | --- | --- |
| R1 | `f.entries()` (`fleet_journal.go:111-180`), under `f.mu` and the process-wide fleet lock (`fleet.go:161`) | Every live route, at most 2,048 entries, with one directory barrier (`fleet_journal.go:155-159`), each owner route present (`fleet_journal.go:160-173`), one UID per owner (`fleet_journal.go:174-177`). | Yes. A retired route is simply absent. Midpoints (§3.2) leave either the live file or nothing in `fleet/`. |
| R2 | **Class A, absence means a new operation**: W1–W8 above | Absence of `X`. | **No.** A replayed command for a retired `X` would write `fleet/X.json` again. W2, W3, W5 and W6 then reach owner records that replay or refuse (`persistent.go:166-178`, restart lineage, checkpoint receipts). W1, W4, W7 and W8 would make `X` a **new owner** with a new UID and workspace `fleet/X/`. Defense in depth: **every class A site checks the retired copy** (§3.3). |
| R3 | **Class B, absence proves "never delivered"**: transition never-terminal with `NoDelivery` (`checkpoint_transition_never_linux.go:202-213`); prepare-transition (`checkpoint_transition_launch_linux.go:108-112`) | Absence of the transition op's route, together with absence of `<op>.transition-execution.json`. | Not reached by victims: transition operations are kept (K5). The class B sites still get the retired-copy check, so a missed case fails closed. |
| R4 | **Class C, lookup by ID; absence fails closed**: `lookup` for `Inspect`/`Stop`/`Delete` (`fleet.go:708-776`); checkpoint sources (`fleet_checkpoint.go:112`, `checkpoint_abort_manager.go:289`, `checkpoint_transition_launch_linux.go:102`, `internal/hostruntime/checkpoint_transition_evidence.go:108`, `checkpoint_transition_repair_linux.go:92`, `checkpoint_transition_never.go:31-33`); probes (`checkpoint_recovery_probe_manager.go:25`, `checkpoint_transition_probe_manager.go:26`, `internal/hostruntime/checkpoint_suspend_abort.go:205`); transition terminal (`checkpoint_transition_terminal_session.go:55`); snapshot source (`persistent_snapshot_store.go:286-287`); cold targets (`checkpoint_cold_contained_manager.go:125`, `checkpoint_cold_launch_manager.go:154`, `checkpoint_cold_disposal_manager.go:157`, `checkpoint_cold_manager.go:346`); publication (`publication_import.go:56`, `publication_import_abort.go:243`); contained startup (`cgroup_contained_startup_linux.go:48`, `:66`, fleet lock taken at `:35`) | The route of the operation the command names. | A retired `X` returns `ErrNotFound`, `ErrProfileConflict` or `ErrRecoveryRequired`, never a wrong success. That is acceptable only if no live CP command can still name `X`. The keep rules (§4) are built for that. Cold, publication, restore and retained targets are owner routes, never retired. |
| R5 | `checkpointPrelaunchManagerWith` alias check (shared by `checkpointPrelaunchManager` and the damage probe's `checkpointDamageProbeManager`) (`checkpoint_abort_manager.go:297-305`) | If the alias route exists, it must equal the expected one. If absent, the check is skipped. | Treat it as class A: compare against the retired copy when the live route is absent. |
| R6 | **Class D, counting an owner's routes**: `retainedPeer` (`retained_peer_linux.go:29-33`) refuses an owner that has any route other than its owner route | Every route of `O`. | **No. It widens.** An owner whose restart routes are all retired would pass a guard that refuses it today. **It must also refuse when `fleet/O/retired-routes/` is non-empty** (§8 item 1). |
| R7 | Pending-alias loops: `checkpointPrelaunchManagerWith` (`checkpoint_abort_manager.go:325-329`), `CleanupCheckpoint` (`checkpoint_cleanup_manager.go:465-472`) | Live routes for which `checkpointRoutePending` holds (`fleet_checkpoint.go:281`). | Yes. A victim is never pending, because it has terminal evidence (D2). |
| R8 | UID allocation (`fleet_damage_reservations.go`, `routeIdentityAt`) | The highest UID across live routes and unresolved damage claims. | Yes, because owner routes are never retired and every route of `O` carries `O`'s UID (`fleet_journal.go:171`). **Mutation: retiring an owner route must be killed.** It would lower the high-water mark and reuse a UID. |
| R9 | **Accounting**, `resourceUsage` (`fleet.go:230-414`) and `admission` (`:455-469`) | Per route: the cold receipts by owner (`:264-293`), the checkpoint graph by owner (`:294-362`), the **delete receipt `persistent-deletions/<v.OperationID>.receipt.json`** (`:363-371`), or `Inspect(v.OperationID)` (`:375-388`). | Partly. A retired stopped route adds nothing today. **The route that a delete receipt is keyed by must not be retired.** Without it the owner is no longer marked deleted, and its disk is reserved again (§8 item 2). |
| R10 | `NewPersistentFleet`, `releaseIdle`, `qualification_lane.go:214`, export admission (`persistent_snapshot_export.go:317`), `qualification_provenance_retention.go:357`, `retained_recovery_fleet.go:116`, `checkFleetBinding`, `VerifyFleetWorkspace` | Live routes for accounting, owner workspaces, startup compatibility at installation, or an empty fleet at bind time. | Yes. |

The offline ordinary teardown reader `readUnpairedRoute` builds one
index from both active and retired records. It rejects different copies
of the same route and any restore binding. It is itself a retired-route
reader (class `self`). It never treats a missing entry as permission to
reuse an operation ID.

### 1.3 Reboot inventory, graph, CP and collection

| # | Reader | What it needs | Safe if retired? |
| --- | --- | --- | --- |
| R11 | Inventory walk (`reboot_inventory_linux.go:453-478`) | `fleet/<id>` or `fleet/<id>.json` at depth 1. Under `fleet/O/`, only supported families (`:468`, `:494-514`). | **No.** `retired-routes` is an unsupported family, so the walk refuses. It must be added. |
| R12 | Route consumption (`reboot_inventory_linux.go:290-317`) | Each `fleet/<id>.json` decoded as `RecoveryFleetRoute`, with owner claimed (`:302`) and owner route present (`:314-317`). | The owner route is never retired. Non-owner routes must be read from the union of live and retired forms. |
| R13 | Owner records bound to `routes[X]`: persistent journal (`reboot_inventory_linux.go:562`), prepared ownership (`:596`), route closure loop (`:898-944`), restart lineage (`:997-1001`), suspend source (`:1028-1031`), guest exec (`reboot_inventory_exec_linux.go:40`, `:161`), ordinary resume (`reboot_inventory_ordinary_resume_linux.go:243-244`, alias checks `:274`, `:328`, `:476`, `:527`), resume retirement (`reboot_inventory_resume_retirement_linux.go:157-158`, `:192`), ordinary cleanup (`reboot_inventory_ordinary_cleanup_linux.go:134`, `:173`), tenant network (`reboot_inventory_network_linux.go:161`), qualification pool (`reboot_inventory_qualification_pool_linux.go:54`) | `routes[X]` for every operation an owner record names. Edges point to `fleet/X.json` (`internal/hostruntime/reboot_inventory_linux.go:905`, `:911`, `:937`, `:939`, `:995`, `:1037`; exec `internal/hostruntime/reboot_inventory_exec_linux.go:48`, `:166`). | **No**, unless `routes` is the union and every edge targets the route node's real path. Some `alias` checks test for *presence* (for example `reboot_inventory_ordinary_resume_linux.go:274`), so they must use the union too. Otherwise a retired alias reads as "never routed". |
| R14 | Graph validation, `RecoveryGraph.wellFormed` (`internal/hostruntime/reboot_retirement.go:127`, `:131`, `:316-335`) | A `fleet` node has a `Route` **and** the path `fleet/<op>.json` (`:302` at `f611573e`). The owner route's hash must equal `owner.RouteSHA256` (`:329-333`). Any other node must sit under `fleet/<owner>/` (`:335`). | **No.** It must accept a route node at `fleet/<owner>/retired-routes/<op>.json` with `op != owner`. The CP runs the same code (`internal/machines/reboot_retirement.go:74`, `ValidFor`), so **the CP must be upgraded first** (§6). |
| R15 | **CP reboot ownership** (`internal/machines/reboot_ownership.go:77-87`, `:188-215`, `:222-234`) | Every node with a `Route` counts, keyed by `OperationID`, and a duplicate refuses (`:83-85`). Every `machine_incarnations` row on the node needs a route of the right owner (`:202-206`). The counts must match (`:215`). Each command digest must equal the route's, and a non-owner command must name the route's owner as its disk owner (`:227-234`). | **Only with relocation.** Plain deletion fails `:202`, because the incarnation stays in the CP forever. With relocation the retired copy is the `Route` node. **Exactly one `Route` node per operation**, or `:83` refuses (§3.3). No CP code change, only the shared validator (R14). |
| R16 | Reboot collection: subgraph (`internal/hostruntime/reboot_collection.go:225-229` at `f611573e`), resources (`reboot_collection_linux.go:572-581` at `f611573e`), tops (`internal/hostruntime/reboot_collection_linux.go:682-691` at `f611573e`) | Route nodes must sit at `fleet/<op>.json`. Each selected operation is walked and renamed as `fleet/<id>.json`. | **No.** A retired route node must be accepted under `fleet/<owner>/` and moved with the owner directory. Tops and resource walks must list only live routes. `SelectedOperationIDs` keeps its meaning (all graph routes, B14), so the node derives the path from the graph node, not from the ID. |
| R17 | Multi-generation v3 (proposed; gated off at `internal/hostruntime/reboot_retirement.go:240`, `:421`; [design](design/multi-generation-reboot-contract.md) §4.5, §4.6) | `collected` lists "the route `fleet/<op>.json`" (`docs/design/multi-generation-reboot-contract.md:697`). `undelivered` requires that no node path names the op (`docs/design/multi-generation-reboot-contract.md:632-634`). | Transition operations are kept (K5), so nothing changes now. This is **an obligation on the v3 step-6 PR**: accept either route path, once transition routes become victims. |

### 1.4 Verifiers, tools and observers

| # | Reader | What it needs | Safe if retired? |
| --- | --- | --- | --- |
| R18 | Service-install drain verifier (`internal/serviceinstall/forwarding_runtime_linux.go:542-641`), **unlocked** by design | Each `fleet/*.json` route has terminal evidence: checkpoint history (`:565-585`), cold receipts (`:586-616`), or `persistent/<op>.stopped.json` with `CleanupVerified` and the route's command hash (`:617-636`). | Yes. A retired copy does not match `Base(Dir) == "fleet"`, and its name has none of the journal suffixes, so the walk ignores it. The rule should still change so that the verifier checks the copy exactly like a live route, adding `route.Owner == O` and `X != O`. A racing read can only fail (a vanished file), never pass a state that did not exist, as in #557. |
| R19 | r4 abandon (`internal/m3teardown/m5_abandon.go:1129-1141`, `:1214`, `:1298`, `:1360`) and M5-H9 purge (`internal/m5purge/derive_linux.go:427`) | r4 moves `fleet/<owner>`, `fleet/<owner>.json` and `fleet/<resumeOp>.json` as a whole. Purge selects by owner subtree. | Yes. The abandoned resume op is non-terminal (`resuming` or `resume_retryable`), so it is never a victim (K2, K5). If it ever were, the rename of the missing route fails and r4 refuses. That fails closed. |
| R20 | M5 observers: `observe-runtime.sh:409-433` lists `fleet` names; `observe-qualification.sh:485-497` and `observe-ownership.sh:162-187` enumerate owner directories (`fleet_too_many_entries` past 2,048) | Names only. They never decode a route. | Yes. Add one line to `observe-runtime.sh` that counts `fleet/<o>/retired-routes/` per owner, so the lab sees retirement happen. |
| R21 | Lab fixtures that read a route: `publication_import_abort_fixture.py:87`, `cold_disposal_fixture.py:63` | Owner routes (publication and cold operations are owners). | Yes. |
| R22 | #592 tenant prune (proposed) | D2: `fleet/X.json` valid in `f.entries()` with restricted mode. The R2 `Setup` guard resolves `O` through `fleet/X.json`. Tombstone edge to `fleet/<id>.json`. | Yes, given K8 (§4): a route is retired only after its allocation is tombstoned or absent. The tombstone edge must target the route node's actual path. |

## 2. Evidence that a route is dead

A non-owner route `X` of owner `O` is a **victim** only when all of D1 to D7
hold. Each is checked under the locks in §2.1.

| | Evidence | Why it is enough | Readers it covers |
| --- | --- | --- | --- |
| D1 | **Live, non-owner route.** `fleet/X.json` is valid in `f.entries()`, and `X != O`. Either no `fleet/O/retired-routes/X.json` exists, or it exists with bytes equal to the live file. In the second case this is a T1 midpoint, which the prune resumes at step 2, and the keep rules do not apply. | Owner routes carry the UID high-water mark (R8) and the inventory's `owner.RouteSHA256` (R14). | R1, R8, R12, R14 |
| D2 | **Terminal record in `fleet/O`**, the same set as #592's D3: (a) `persistent/X.stopped.json` with `State == stopped`, `ValidObservation`, `Evidence.CleanupVerified` and the route's `CommandSHA256` (the drain verifier's own test, R18); (b) `persistent-checkpoints/X.checkpoint-stopped.json` plus `X.resume-exited.json` (`checkpoint_stop.go:126-137`); (c) a suspend receipt `S` that passes `SuspendResult.ValidateFor`, with `Command.Source.StartOperationID == X` and a recorded `SourceExit`. | The runtime exited and its cleanup was verified. No command reserves capacity for it (R7, R9). | R4, R7, R9, R18 |
| D3 | **Superseded.** A later operation of `O` has a launch record: a restart successor `persistent-lineage/X.successor.json` with all five phases (`reboot_inventory_linux.go:965-1003`), or a resume or transition resume of `S`'s checkpoint with a resumed receipt. | The CP's `current_operation_id` has moved past `X`. CP commands name the current operation, or (for a resume) its suspended source, which K3 and K4 keep. | R4 |
| D4 | **No in-flight authority.** This is #592's D4 unchanged: every session map in `PersistentFleet` is empty (`fleet.go:41-57`). `f.checkpointActivities[O] == nil`, `snapshotOwnerPending(O)` is false (`persistent_snapshot_store.go:357`), `guestExecPending()` is false (`internal/hostruntime/guest_exec.go:431`), `checkpointLifecycleFence(fleet/O)` passes (`checkpoint_lifecycle_fence.go:9`), and `persistent-restarts/` is empty. | No command is preparing anything for `O` while the prune runs. | R3, R4, R5 |
| D5 | **No receipt keyed by `X`.** No `persistent-deletions/X.receipt.json` exists (R9). No snapshot record names `X` as its source (`persistent_snapshot_store.go:273`; a pending one is also excluded by D4's `snapshotOwnerPending`). | Accounting and snapshot lookups go through the route by ID. | R4, R9 |
| D6 | **Pool clear (restricted only).** If the route's mode is `restricted_ipv4_egress`, the pool holds no record of `X`: it was never allocated, or #592 brought it to T4. The pool read happens under the pool lock. | #592's D2, its R2 guard and the inventory's tenant check need a route for every tenant pool ID (R22). | R13, R22 |
| D7 | **Recovery fence absent.** `recoveryAdmissionFence(f.p)` passes (`reboot_retirement_authority.go:136`). | A registered root's graph binds `fleet/X.json` by path and identity (R14–R16). | R14–R17 |

**Not victims in the first implementation** (kept, and counted by kind):

- Owner routes. That includes every cold, restore and publication
  operation.
- Any operation named by a family the first implementation does not
  classify. These are the transition families (`inventoryTransitionFamily`,
  which the inventory refuses today anyway, `reboot_inventory_linux.go:469`),
  resume retirement, resume disposal and quarantine, ordinary recovery,
  disposal, quarantine and cleanup, aborts, cold families and guest-exec
  jobs. The common lifecycle (start, restart, suspend, warm resume, stop)
  covers almost all of the churn. The rest are failure tails, which a
  later PR can add with their own pins.
- A route whose operation has records but no D2 evidence: unfinished,
  damaged or a recovery candidate.

### 2.1 Locks and race-free reads

The prune runs under `f.mu`, inside the renewal's retention pass, after
#557's history prune and in the same per-owner loop as #592's tenant prune
(`qualification_lane.go:228-241`). Lock order matches `Start` → `Setup`
(`m.mu` → workspace → pool):

1. `f.mu`, held by the renewal. The process also holds the exclusive fleet
   directory lock for its lifetime (`fleet.go:161`, `persistentLock`).
   Contained startup and retained recovery take that same lock
   (`cgroup_contained_startup_linux.go:35`), and the reboot inventory takes
   `LOCK_SH|LOCK_NB` on every directory it walks
   (`reboot_inventory_linux.go:119-122`). So **no product reader of
   `fleet/` can run concurrently with the prune**. The only unlocked readers
   are the drain verifier (R18) and lab observers (R20), which can only
   fail on a race.
2. Per owner, `m.mu.TryLock()`. If it is held, skip the owner as
   `owner_busy` and never wait.
3. The owner workspace lock. If a live session holds it (`m.lock`), it is
   already this process's. Otherwise take `persistentProfileLock(p)`
   (`LOCK_NB`), which applies the recovery fence. Busy means skip the
   owner. This makes the reads for D2–D5 race-free against the recovery
   helper and other processes.
4. The pool lock is needed only for D6. It is taken once per pass, with
   #592's bounded 5 s wait, and shared with #592's steps for the same
   owner. A restricted victim whose pool state was not read in this pass
   is skipped.

Reads are durable, as in #557: each record is data-fsynced, then one
barrier per directory (`f.entries()` already ends with one on `fleet/`,
`fleet_journal.go:155-159`). `retired-routes/` is read the same way. Any record that
is unreadable, non-canonical or unexpected fails the owner, with every
file left in place.

This needs no new entry in `nonOwnerLockSites`
(`internal/hostruntime/reboot_fence_coverage_test.go:20`). The owner lock comes only through
`persistentProfileLock`, and the pool lock only through `poolLock` (via
#557's bounded wrapper). The fleet lock is the one already held.
`TestOwnerLocksApplyRebootRecoveryFence` must pass unchanged.

At most 64 victims per renewal, oldest terminal record first. That bounds
how long `f.mu` is held. At one renewal per 14.5 minutes, that is about
6,300 a day.

## 3. Removal order and midpoint-tolerant readers

### 3.1 Steps

As in #557, each step is applied to every victim, then the step's
directories are fsynced before the next step begins. All writes and unlinks
go through the durable seam (`durableNamespace`, `durableSyncDir`, the
`durableHook` writers). The AST guard in
`durable_persistent_delete_seam_linux_test.go` must cover the new function.

1. **Retired copy.** In `fleet/O/retired-routes/`, created 0700 and owned
   by root if absent (then fsync `fleet/O`):
   - open an `O_TMPFILE`, write the **exact bytes** of `fleet/X.json`
     already read by `f.entries()`, and fsync it;
   - `linkat` it to `X.json`;
   - then fsync each owner's `retired-routes/`.

   This is #592's step 1 pattern, after `writeRebootJournalWithHook`
   (`reboot_retirement_executor_linux.go:414`). No partial copy is ever
   visible under its name, unlike `writeExclusive`. If `X.json` already
   exists (a replay), its bytes must be equal, or the owner is refused.
2. **Unlink live routes.** Unlink `fleet/X.json` for every victim. Then
   fsync `fleet/` once.

There is no third step. The retired copy stays until reboot collection
removes the owner (R16). #557 needed four steps because it removed records
from two places. Here one record is added, then one is removed. The copy
plays the role of #557's lone receipt: the last record of the route,
written first.

Cancellation follows #577: the last `ctx.Err()` check comes before the first
`linkat`. After that, both steps and their barriers run to the end, or stop
at the first I/O error.

### 3.2 States a crash or power cut can leave

Per victim, given the barriers:

| State | `fleet/X.json` | `fleet/O/retired-routes/X.json` |
| --- | --- | --- |
| T0 | present | absent |
| T1 | present | present, equal bytes (step 1 done; its barrier may have run) |
| T2 | absent | present |

States that must never appear, and that every reader must refuse:

- a retired copy whose bytes differ from the live route;
- a retired copy of an owner route;
- a retired copy whose `Owner` is not the directory's owner, or whose name
  is not its `OperationID`;
- a retired copy of a restricted route while the pool still holds that
  allocation (D6);
- a live route that reappears after T2 with different bytes.

### 3.3 Reader rules

- **R1 `f.entries()`.** No change. It never reads `retired-routes`. The
  fleet cap stays as a backstop.
- **R2, R3, R5: one witness helper.** Add `f.retiredRoute(owner, id)`,
  which returns the decoded copy or absence, and refuses damage.
  - The non-owner writers W2, W3, W5 and W6 check it under the known owner
    before they write. If a copy exists, they return the manager's replay
    when the owner's records hold one (for example `persistent.go:166`),
    or `ErrProfileConflict`. **They never re-create `fleet/X.json`.**
  - The owner-creating writers W1, W4, W7 and W8 check every owner's
    `retired-routes/<id>.json`. That is one `lstat` per owner route in
    `entries`, at most 1,024 (`fleet.go:569`). This runs only on the
    first-admission path.
  - R3 and R5 use the same helper.
- **R6 retained peer.** It also refuses when `fleet/O/retired-routes/`
  exists and is non-empty.
- **R9 accounting.** No change, given D5.
- **R11–R13 inventory.**
  - Add `retired-routes` to `inventorySupportedFamily`.
  - Each copy is a canonical `RecoveryFleetRoute` named `<op>.json`, owned
    by root, mode 0600, with `Owner == O` and `OperationID != O`. It passes
    the same field checks as a live route (`reboot_inventory_linux.go:302`).
  - `routes` becomes the union. **Exactly one `Route` node per operation:**
    - in T1, the live file is the `fleet` node with `Route`. The copy is a
      new kind, `route-copy`, without `Route`, with equal `ContentSHA256`
      and a `command_parent` edge to the live file;
    - in T2, the copy is the `fleet` node with `Route`.
  - Every edge that names `"fleet/"+id+".json"` uses a helper
    `routePath(id)` instead.
  - A restricted copy with any pool record for its ID refuses.
- **R14 graph validation.** A `fleet` node's path is either
  `fleet/<op>.json`, or `fleet/<owner>/retired-routes/<op>.json` with
  `op != owner`. Add `route-copy` to the kinds at `internal/hostruntime/reboot_retirement.go:131`, with the rule
  that its live twin exists and has the same hash. Keep `RouteSHA256`
  binding the owner route only.
- **R15 CP.** No CP code change, but the CP must run the R14 validator
  first (§6).
- **R16 collection.** Accept a `fleet` node under `fleet/<owner>/`.
  Rename tops and walk resources only for live `fleet/<id>.json` nodes. A
  retired route moves with its owner directory.
- **R17 v3.** Recorded as an obligation for the multi-generation step-6
  PR.
- **R18 drain verifier.** Check `fleet/*/retired-routes/*.json` with the
  live-route rule, plus the owner binding. T0–T2 all pass when every
  operation is terminal. Add
  `TestDrainVerifierAcceptsEveryFleetRouteRetirementMidpoint`.
- **R20 observers.** Add a count of retired routes per owner to
  `observe-runtime.sh`.

### 3.4 Matrix rows to add

Add a `fleet-route-retire` row to the hostruntime power-loss, I/O-error and
process-death matrices (`durable_transfer_fault_linux_test.go`,
`durable_transfer_death_linux_test.go`, `durable_transfer_sequences_linux_test.go`),
with an `hjFixture.state` acceptance condition. In every reachable state:

- `NewPersistentFleet` and `f.entries()` succeed;
- `resourceUsage` returns the same active, retained and disk totals as T0;
- each class A writer, replaying the retired operation's command, writes
  no route and returns the replay or a conflict;
- `retainedPeer` refuses an owner that has a retired route;
- the reboot inventory (fixture snapshot) accepts, with **one** `Route`
  node per operation and the same set of operations;
- `validateRebootOwnership` accepts the graph (a PG fixture, as in the
  reboot-ownership integration tests);
- `VerifyForwardingRuntimeDrained` passes;
- the next prune converges to T2 with no extra writes.

Treat a replay that refuses as a violation, not as "failed closed" (the #557
review fix).

The fixture needs:

- two owners: one with a restart chain of 4, one with suspend, resume and
  stop twice;
- one restricted owner, whose allocations go through #592's T0–T4 in the
  same root;
- one deleted owner whose delete receipt is keyed by a non-owner
  operation;
- one live session.

I/O injections: a failed `O_TMPFILE` write, fsync or `linkat`; an EIO on each
unlink; an EIO on each directory fsync. Each must stop with every later
file in place.

### 3.5 Mutations the tests must kill

- Drop each of D1 to D7.
- Retire an owner route (UID reuse, R8).
- Retire the route a delete receipt is keyed by (R9).
- Unlink before the copy's barrier.
- Skip each fsync.
- Write the copy from re-marshalled JSON instead of the raw bytes.
- A class A writer ignores the retired copy, or re-creates `fleet/X.json`.
- `retainedPeer` ignores the retired copies.
- The inventory emits two `Route` nodes in T1, or none in T2.
- Graph validation accepts a retired path for an owner route.
- Collection renames a retired route as a top.
- Retire a restricted route while its pool records remain.
- Prune under a held `m.mu`.
- Ignore the recovery fence.

### 3.6 Required source-scan guards

- **Every `entries[...]` index expression in `internal/hostruntime`** must be
  listed with its class: W, A, B, C, D, accounting or UID (§1). A class A, B
  or D site must call `retiredRoute` on its absent branch. An unlisted new
  site fails the test. This makes the reuse-witness rule durable.
- **Every literal `"fleet/"+…+".json"`** in the inventory, graph and
  collection code must go through `routePath`, except the owner-route
  sites, which are listed.
- **Every `f.writeRoute(…)` and `f.writeImportRoute(…)` call** (the route
  writers below the fleet directory descriptor, SEC-90) must be listed as
  W1–W8; a route written by path (`writeExclusive(f.dir, …)`) fails the guard.
- The prune passes the owner-lock guard in `reboot_fence_coverage_test.go`
  without a new `nonOwnerLockSites` entry (§2.1).

## 4. Keep rules

A victim also needs all of these:

- **K1. Owner routes stay.** `X == O` is never a victim (D1).
- **K2. Terminal.** D2 holds. Unlaunched, pending, running and recovery
  routes stay.
- **K3. Newest per owner.** It is not among the 2 newest launched
  operations of `O`, ordered by the `StartedAt` of their launch record.
  The current operation and its predecessor stay. That covers `Restart`'s
  `PreviousOperationID`, `Stop` and `Inspect` of the current operation,
  and the next suspend's source.
- **K4. Pins.** It is not one of these:
  - the source of any suspend whose checkpoint is not cleanup-completed
    or collected (`checkpointCleanupCompleted`, `transitionCleanupCompleted`,
    `ordinaryCleanupCompleted`, `fleet.go:307-312`). Repeated
    `resume_retryable` attempts keep naming that source;
  - the key of a delete receipt (D5);
  - the subject of any guest-exec record that is not terminal;
  - the subject of any record in the "Not victims" families (§2).
- **K5. Family scope.** It is not an operation of the transition, cold,
  publication, restore, retirement, disposal, quarantine or cleanup
  families.
- **K6. Age.** Its D2 terminal record is more than 24 hours old
  (`StoppedAt`, or the suspend receipt's `CompletedAt`). That is a margin
  for late CP retries and for diagnosis.
- **K7. Newest per node.** It is not among the 16 newest terminal
  non-owner routes on the node.
- **K8. Pool first.** For restricted routes, D6 holds.
- **K9. Fences untouched.** No prune while the recovery fence holds the root
  (D7), or while `checkpointLifecycleFence` holds the owner (D4).
- **K10. Caps stay.** `fleet/` past 2,048 entries is still refused. The
  prune, which cannot read it, removes nothing.

**Steady state.** `fleet/` holds:

- N owner directories and N owner routes;
- up to 2 newest routes per owner, plus pins;
- one day of churn (K6), plus 16 (K7).

At 120 launches a day with 10 owners that is about 20 + 20 + 120 + 16 ≈
180 entries. At 480 a day with 20 owners it is about 40 + 40 + 480 + 16 ≈
580. The 24-hour floor would fill `fleet/` only above about 1,900 launches a
day. In practice the owner count binds instead (§7).

**Reporting.** Reuse `qualification_retention_report.go` with a fourth prune
value, `fleet_route`, next to `provenance`, `history` and #592's
`tenant_network`. It gets the same counters and event, with fixed `class`
words: `owner_busy`, `pool_lock`, `in_flight_session`, `pool_pending`,
`recovery_required` and `io`. Never IDs, paths or error text. Also report
occupancy: live `fleet/` entries, owners, and the root's projected
inventory entry count (§7).

## 5. Interplay with tenant pool pruning (#592)

**Implement #592 first.**

- Today the pool binds first: about 920 restricted launches, against
  about 2,038 for routes.
- #592 is self-contained: it changes one shared directory plus a new
  owner family.
- Route retirement depends on it. A restricted route can be retired only
  after its allocation reaches #592's T4 (K8). That keeps every pool
  reader that resolves an owner through `fleet/X.json` correct: #592's D2,
  its R2 `Setup` guard, and the inventory at
  `reboot_inventory_network_linux.go:161`. Those readers only ever see
  tenant IDs whose routes are live.
- Shipping route retirement first would strand restricted routes. #592's
  D2 treats a pool ID without a live route as damage and keeps it forever.

**They can share one pass, and should.** Both run under `f.mu` after #557,
and need the same owner locks (§2.1 steps 2–3) and the same D2/D4/D7
evidence. The combined pass, per owner:

1. Take `m.mu` and the owner lock, or skip the owner.
2. Read the owner's terminal evidence once.
3. Under the pool lock (bounded wait), run #592's three steps for this
   owner's pool victims. Then read the pool state for D6.
4. Release the pool lock, then run this design's two steps for route
   victims whose pool state is T4 or absent.

A route whose allocation reached T4 in this same pass may be retired in
this pass. Its pool read happened after #592's last barrier, under the
pool lock.

The reports stay separate (`tenant_network`, `fleet_route`), so a stalled
pool prune is visible as `pool_pending` on the route side.

Two edits to #592's design follow from this:

- the tombstone's inventory edge must target `routePath(id)`, not the
  literal `fleet/<id>.json`. That belongs to #592's implementation PR;
- its summary and §6 said that "the fleet directory binds next". The
  correction in §7 below has been applied to
  [tenant-network-pool-retention.md](tenant-network-pool-retention.md) in
  this PR's review.

## 6. Upgrade and downgrade

**Upgrade.** Roll out in two releases.

- **Release N** ships every reader change in §3.3: the witness checks,
  the retained-peer guard, the inventory family, graph validation,
  collection and the drain verifier. **It retires nothing.**
- **The CP must run release N's graph validator before any node retires a
  route.** The CP validates registrations with the shared
  `RecoveryGraph` code (`internal/machines/reboot_retirement.go:74`). An
  older CP would refuse a graph with a route node at a retired path.
- **Release N+1** enables the prune. Nothing changes until its first
  pass.

**Downgrade after any retirement is one-way for reboot registration and
for two guards.** An older helper reacts like this:

- Normal operation works. `f.entries()` sees fewer routes, and accounting
  is unchanged, given D5.
- Its class A writers do not check retired copies. That reopens the replay
  hazard in R2 for retired IDs. In practice it is reachable only through a
  CP replay of a superseded command more than 24 hours old.
- Its `retainedPeer` widens (R6).
- Its **reboot inventory refuses** `retired-routes` as an unsupported
  family. Reboot registration on that root then needs this release again.
- Its drain verifier passes. It ignores the copies, and the operations'
  terminal records are still in place.

Rolling back from N+1 to N is safe: N reads every state.

The implementation PR adds this to `docs/operator/upgrade.md` under
"Rollback limits". There is no migration and no wire change. The CP never
reads route files directly.

## 7. Ceilings after this one

**Correction to #592 §6.** #592 says the fleet route cap binds after the
pool. For **reboot registration** it does not. The reboot inventory refuses
a root with more than `MaxRebootGraphNodes = 16,384` walked entries, and it
also has a 16,384-edge bound (`internal/hostruntime/reboot_retirement.go:23-24`,
`reboot_inventory_linux.go:78-81`). Every file is a node.

A restricted ordinary launch that the CP later stops leaves at least:

- 1 route;
- 4 `persistent/` records (`.intent`, `.started`, `.stop-intent`,
  `.stopped`; `persistent.go:224`, `:253`, `:383`, `:401`);
- 2–3 `persistent-ownership/` records (`.prepared`, `.launched`, and
  `.containment` for contained starts only, `persistent_linux.go:365`);
- 2–3 `persistent-shutdown/` records (`<op>.intent`, then `<op>.request`
  and/or `<op>.fallback`; `persistent_shutdown.go:110`, `:180`,
  `persistent_shutdown_linux.go:90`, `:183`). The helper's stop handler
  always takes `StopAuthorized` (`internal/localhelper/runtime_stop.go:60`);
- 3 pool records (`.intent`, `.active`, `.released`;
  `network_pool_linux.go:999`, `:1110`, `:1388`), or 1 #592 tombstone.

An `isolated_no_nic` launch has no pool records. A restart adds 5 lineage
records. A suspend or resume adds checkpoint records. That makes about
9–14 files per launch (9–11 isolated, 10–14 restricted). Today the
inventory therefore stops accepting the root after roughly
**1,200–1,800 lifetime launches**, fewer with restarts and checkpoints.
That is before today's route cap, and route retention does not move it, because it relocates files and removes none. The
service-install drain verifier has the same shape: 16,384 walked entries
(`internal/serviceinstall/forwarding_runtime_linux.go:385`). It descends
`persistent/` and `persistent-ownership/`.

These are estimates. The implementation PR must measure files per launch
on the long-run fixture.

**Found in review: two of these families are not inventoried at all
today.** `inventorySupportedFamily` (`reboot_inventory_linux.go:506-526`)
lists neither `persistent-shutdown` nor `persistent-deletions`, so the walk
refuses any root holding them as `unsupported_family` (`:478`). Every
owner that the CP has stopped while running (`StopAuthorized`) or deleted
has one of them. Today that refusal, not the entry bound, is what stops
reboot registration of such a root. It is a separate gap from route
retention and needs its own fix and pins. Once those families are
inventoried, their files count against the 16,384 bound as estimated
above.

*Follow-up (2026-11-23):* `persistent-shutdown` is now inventoried as the
exact closure of a completed authorized stop. `persistent-deletions` stays
refused, now with the typed reason `deleted_owner_history`, until the control
plane has a deleted-owner registration class
([reboot-inventory-shutdown-deletions-2026-11-23.md](reports/reboot-inventory-shutdown-deletions-2026-11-23.md);
[CKP-98](security/findings-register.md#ckp-98), [CKP-99](security/findings-register.md#ckp-99)).
*Follow-up (2026-11-30):* `persistent-deletions` is inventoried too, as the
exact closure of one completed delete
([#821](https://github.com/Shapehost/shapebox/pull/821),
[reboot-deleted-owner-registration.md](reboot-deleted-owner-registration.md);
CKP-99 fixed in source). Both families are now in `inventorySupportedFamily`.

**Consequence, and the reason this is flagged as unsafe (§8 item 4).**
Today the 2,048-entry cap stops admission close to the inventory bound. If
routes are retired and nothing replaces that cap, a node keeps launching
until a host reboot leaves a root that cannot be inventoried. Every
retained machine on it would then be stranded. Route retention must
therefore ship with **a root history budget at admission**: refuse new
launches with a typed capacity refusal when the root's projected inventory
count (entries and edges) would pass about 90% of 16,384. Report that
occupancy (§4). Raising the bound instead needs its own review, because
graph size feeds the CP registration and collection limits
(`MaxRebootCollectionResources = MaxRebootGraphNodes`,
`internal/hostruntime/reboot_collection.go:22`).

**Ceilings that remain for normal operation**, none changed here:

| Ceiling | Where | Counts | Runway |
| --- | --- | --- | --- |
| Root inventory ≤ 16,384 entries and edges (reboot registration), drain walk ≤ 16,384 | `internal/hostruntime/reboot_retirement.go:23-24`; `internal/serviceinstall/forwarding_runtime_linux.go:385` | Every history file under the base | about 1,200–1,800 lifetime launches; **binds first** for reboot registration (once the families below are inventoried) |
| Owner history < 1,024 operations | `persistent.go:184`; `persistent/` ≤ 4,096 files (`persistent.go:461-475`); `persistent-ownership/` write refused at 2,048 entries (`persistent_ownership.go:244`, read ≤ 3,072 at `:167`); lineage ≤ 5,120 files and 1,024 records (`persistent_restart.go:86`, `:122`) | Launches of one machine | about 85 days at 12 launches a day for one machine |
| Owners: runtime UID < base + 1,024 | `fleet.go:569`, `persistent_snapshot_restore.go:318`, `checkpoint_cold_manager.go:285`, `publication_import.go:166` | Machines created on the node. UIDs are never reused while the owner route stays. | about 1,000 machine creations between reboot collections |
| `fleet/` ≤ 2,048 entries | `fleet_journal.go:132` | After this design: 2 per owner (directory and owner route), plus kept routes | about 900 owners. **Deleted machines keep their directory, owner route and delete-key route until reboot collection**, about 680 deleted machines |
| Publication import: < 1,024 live routes | `publication_import.go:150` | Every live route, owner or not | Today about 1,000 launches of any kind, before the 2,048 cap. After this design it counts live routes only, so it moves with the `fleet/` row |

**Other unbounded per-owner directories found** (no product path removes
from them, and each has only a read cap):

- `persistent-ownership/` (`.prepared` is never removed, see #592 R13);
- `persistent/`;
- `persistent-lineage/`;
- `persistent-checkpoints/` (≤ 8,192 names, `checkpoint_projection.go:253`);
- `persistent-deletions/`;
- `guest-exec/` and `guest-exec-jobs/`, unless exec retention
  ([exec-request-retention.md](exec-request-retention.md)) covers them;
- #592's `persistent-network-released/` and this design's
  `retired-routes/`.

These all hit the owner-history and inventory ceilings above. **The next
design is owner history retention**: collecting a terminal operation's
whole owner-private record set, including its retired route and tombstone,
out of a live owner. That is what moves the inventory bound. It needs the
CP's incarnation rule (R15) to accept a collected incarnation, as v3's
`collected` class does for transitions (§4.4, §4.6 of the multi-generation
design). Root-level directories outside `fleet/` are already covered:
`persistent-network/` by #592, `qualification/` by #557.

## 8. What makes pruning unsafe today

1. **The retained-peer guard counts routes** (`retained_peer_linux.go:29-33`).
   Once an owner's restart routes are retired, `LookupRetainedStopped` and
   `DeleteRetainedStopped` accept an owner they refuse today. Fix: R6.
2. **A delete receipt is found through a route** (`fleet.go:363-371`).
   Retiring the route a delete was issued against makes the deleted
   owner's disk count as retained again, so admission refuses with
   `ErrBusy`. Fix: D5 and K4.
3. **Path-shaped route assumptions.** Graph validation
   (`internal/hostruntime/reboot_retirement.go:302` at `f611573e`), collection (`internal/hostruntime/reboot_collection.go:226` at `f611573e`,
   `reboot_collection_linux.go:577-581` at `f611573e`, `:687-689` at `f611573e`) and every inventory
   edge literal assume a route sits at `fleet/<op>.json`. The CP refuses
   both a missing route (`internal/machines/reboot_ownership.go:202`) and a
   duplicated route node (`:83`). Fix: R11–R16, the single-route-node
   rule, and the CP-first rollout.
4. **The 2,048 cap is the inventory's only backstop** (§7). Fix: a root
   history budget at admission, in the same PR.
5. **Plain deletion** of any route, owner or not, is unsafe without a
   reuse witness (R2) and without relocation (R15). Owner routes must
   never be retired, because of UID reuse (R8).

No reader was found that makes relocation itself unsafe once 1–4 are
fixed. The transition, cold, publication and recovery families stay
unclassified (K5). Bringing them in later needs a per-family pin table,
like #592 §3.6's per-caller recovery table.

## 9. Implementation outline (for the separate PRs)

**Release N (readers only):**

1. `retiredRoute` and `routePath` helpers. Witness checks at W1–W8, R3 and
   R5. The retained-peer fix (R6).
2. The inventory family, the single-route-node rule, edge rewriting, the
   `route-copy` kind, graph validation and collection (R11–R16). Linux
   root fixtures for T0–T2, plus a PG fixture through
   `validateRebootOwnership`.
3. Drain verifier rule (R18) and observer line (R20).
4. Root history budget at admission, and occupancy reporting (§7).
5. Source-scan guards (§3.6).

**Release N+1 (prune):**

6. The `fleet_route` step in the shared per-owner pass with #592: victim
   selection (D1–D7, K1–K10), locks (§2.1), steps (§3.1) and reporting.
7. Matrix rows and mutations (§3.4–§3.5). A long-run test: 3,000 launches
   across 10 owners alongside 1,250 renewals, with restarts and
   suspend/resume. `fleet/` must stay under 300 entries. The root history
   budget must refuse before the inventory bound, and the refusal must be
   reported, not hidden.
8. Operator docs: rollback limit, and the occupancy fields.

## 10. Implementation status

**Release N** (for the release after REV_S3; not in REV_S3):

- Witness reader `retiredRoute` and its two checks
  (`fleet_route_retired.go`), at W1-W8, R3 and R5. A retired copy anywhere
  refuses an owner-creating writer, and refuses W3-W6 and R3. W2 replays the
  owner's own records when the retired copy is the exact restart, and fails
  closed otherwise. R6 refuses an owner with any retired route.
- Inventory: the `retired-routes` family, one Route node per operation (T1
  `route-copy` with an edge to its live twin, T2 copy as the Route node),
  `routePath` for every route edge, canonical bytes, and refusal of a
  retired restricted route that still has pool records
  (`reboot_inventory_retired_routes_linux.go`). Graph validation accepts the
  retired path for non-owner routes only, refuses a second Route node for one
  operation, and binds each `route-copy` to its twin. Collection renames only
  live routes; a retired route moves with its owner directory.
- Drain verifier (R18): a retired copy passes only the live-route rule plus
  the owner binding.
- Root history budget: a new launch is refused with `ErrRootHistoryBudget`
  (wraps `ErrBusy`) once the root holds 14,745 entries (90% of 16,384).
  `FleetRouteOccupancy` reports live routes, owners, retired routes, fleet
  entries, root entries, the budget and refusals. Edges are projected by the
  entry count. `TestRebootInventoryRetiredRouteStates` checks edges <= entries
  on its fixtures. The walk lists at most budget + 1 names per directory. A
  missing root fails closed, but a subdirectory that an owner's disposal
  removes during the walk counts as empty, so a concurrent cleanup never
  fails another owner's launch. The budget does not project the 8 MiB
  canonical graph bound (CKP-19); release N+1's long-run test must measure
  it, since a T2 node's path is 48 bytes longer than a live route's.
- The steps of §3.1 (`retireFleetRoutes`, `fleet_route_retire_linux.go`)
  ship with no product caller (`TestFleetRouteRetirementHasNoProductCaller`
  refuses any reference to a step, call or function value, outside the step
  that runs it). A victim whose live route is absent must already hold its
  exact copy (a T2 replay); otherwise the call refuses before step 1, so a
  route removed by another path is never resurrected as a retired copy.
  They have `fleet-route-retire` rows in the power-loss, I/O-error and
  process-death matrices, so release N's readers are pinned against every
  state the release N+1 writer can leave.
- Source-scan guards (§3.6) in `fleet_route_witness_scan_test.go`.

**Deferred:**

- The R20 observer line: `scripts/lab/m5_lab02/observe-runtime.sh` is a pinned
  M5 payload (G5). Release N retires nothing, so the count would always be
  zero. It lands with release N+1 and a pins update.
- The #592 interplay. The tombstone edge must use `routePath`, and the
  restricted-owner matrix fixture needs #592's T0-T4.
- Wiring `FleetRouteOccupancy` into the helper's journal report, together
  with release N+1's `fleet_route` retention report.
- Everything in release N+1 (§9 items 6-8).

