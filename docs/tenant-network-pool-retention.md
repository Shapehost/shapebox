# Tenant network pool retention (design)

**Status:** design only. No code, wire or on-disk change comes with this
document. The implementation is a separate reviewed PR for the release after
REV_S3. It follows qualification history retention (#557, #577,
[qualification-history-retention.md](qualification-history-retention.md)),
which left tenant allocations alone ("Not changed", `docs/qualification-history-retention.md:274-279`).

Citations are `path:line` at `f6163f95` (`codex/network-retention-integration`). On 2026-12-06 its `path:line` citations were re-mapped to `cfa584ab` (`scripts/ci/doc_citations.py`: lines that only moved through git history, the rest by hand); a citation written `path:N` at `<commit>` keeps that commit.

**Implementation status (phase 1, for the release after REV_S3).** The prune,
its tombstones and every reader rule (R1, R2, R11, R13–R15, R17, R20, R22)
are implemented in `tenant_network_retention*.go`, with D3 form (a) only and
for active-shaped (non-restore) allocations only.
Deviations and open items, decided in the implementation PR:

- D3 forms (b) and (c) are not implemented. They live in
  `persistent-checkpoints/`, and D4's `checkpointLifecycleFence` refuses an
  owner while that directory holds any record, so no owner with checkpoint
  history can pass D4. Those owners are kept (`owner_fenced`) until this
  design says which lifecycle condition replaces the fence for them.
- Restore allocations (stage-shaped sets) are kept (`restore`). R1's rule for
  stage-shaped midpoints would make the pool reader, and so the
  service-install drain verifier, accept partial restore histories that it
  refuses on purpose today (`TestForwardingDrainNetworkPhaseHistory`:
  `missing-stage`, `missing-activation-intent`, `orphan-stage`). The reboot
  inventory refuses staged claims in any form, so their tombstones would not
  help registration either. `poolRetiring` accepts active-shaped midpoints
  only, and every set the old reader accepted is read exactly as before.
- Lock order: the pool lock (bounded wait) is taken before each owner's
  `m.mu.TryLock` and `LOCK_NB` workspace lock. Neither owner acquisition can
  wait, so this adds no wait-for edge, and only owners with released tenant
  allocations are locked.
- §3.6's R12 scan found one caller that cannot be pinned: `recoverStopped`
  after its intent and before its receipt runs cleanup without checking for a
  stopped record. Operations with such an open recovery are kept
  (`recovery_open`).
- Decision C of [reboot-deleted-owner-registration.md](reboot-deleted-owner-registration.md)
  (no keep rules 2 and 3 for deleted owners) needs that design's delete-pair
  reader and is left to its implementation.

## Summary

- Every restricted tenant launch leaves an allocation in the shared pool
  `<base>/persistent-network`, and nothing removes it. The pool refuses more
  than 1,024 allocation IDs. Once #557 holds qualification at about 100, the
  tenant budget is about **920 restricted launches per node lifetime**. A
  launch here means a start, restart, resume attempt or transition resume.
  Under idle-wake churn that is days to weeks (see [Ceiling estimate](#6-ceiling-estimate)).
- **Deleting released tenant records in place is unsafe today.** Two readers
  bind a tenant allocation through its runtime's prepared ownership record,
  and the product never removes prepared ownership records. If the pool
  record is gone, the reboot inventory refuses the whole root
  (`reboot_inventory_network_linux.go:119-121` at `f6163f95`). Persistent recovery refuses
  the operation (`persistent_recovery_linux.go:358-371` at `f6163f95`).
- **Proposal: relocate, then remove.** A dead allocation's released record
  is first copied, byte for byte, into its owner's private workspace as a
  typed tombstone, `fleet/<owner>/persistent-network-released/<id>.json`.
  Then its pool records are removed, released record last. Readers that need
  the claim accept the tombstone in its place. Tombstones are owner-private,
  so reboot collection can remove them with the owner. Today it refuses any
  owner with pool records (`hostruntime/reboot_collection.go:257-259`).
- **This is not the last ceiling.** Fleet routes (`fleet/<op>.json`) are also
  never removed. `PersistentFleet.entries` refuses more than 2,048 entries
  in `fleet/` (`fleet.go:167`), and runtime UIDs are never reused
  (`fleet.go:566`). With pool pruning, the fleet directory binds next for
  normal launches, at about 2,048 lifetime operations of any network mode.
  That is roughly 2.2× today's runway, not unbounded. For reboot
  registration and the service-install drain walk, the 16,384-entry bound
  binds earlier (correction from #595, see
  [fleet-route-retention.md](fleet-route-retention.md) §7). Route
  retention needs its own design, because the route is the reuse witness
  and the inventory's anchor.

## 1. Readers of a tenant allocation

A tenant allocation `X` has namespace `ac-persistent-X`, route
`fleet/X.json` and owner `O = route.Owner`. Its pool records are
`X.intent.json`, then for restores `X.staged.json` and
`X.activation-intent.json`, then `X.active.json` and `X.released.json`
(`network_pool_linux.go:323-461`). Every product reader of the pool or of a
tenant record, found by grepping `readPool(`, `readPoolRecords(`,
`"persistent-network"`, `persistent-network/`, `NetworkClaimSHA256` and
`scripts/lab`:

| # | Reader | What it reads of a released tenant `X` | Safe if `X` is pruned? |
| --- | --- | --- | --- |
| R1 | `readPool` / `readPoolRecords` (`network_pool_linux.go:271`, `:323`) | Every record. Counts IDs against 1,024 (`:390`), files against 5,120 (`:351-357`). Slot and link uniqueness only for unreleased (`:444`). | Absent: yes. **Midpoint** (released present, earlier records gone): refused today. Only `poolRetiringQualification` (`:230` at `f6163f95`) accepts that, and only for `ac-qualification-`. **Needs change.** |
| R2 | `setup` reuse and capacity guard (`network_pool_linux.go:956`, `:970`) | Refuses an ID already in the pool, and refuses at 1,024 IDs. | Capacity: that is the point. Reuse: after a prune, `Setup(X)` is no longer refused by the pool. The primary guards are the owner's persistent history (`persistent.go:151`, replays the old status) and the exclusive route write (`fleet.go:601`, `:692`, `fleet_checkpoint.go:248`). **Add a tombstone check as defense in depth.** |
| R3 | `preflightInventory` (`network_pool_linux.go:711`) | Skips released entries. | Yes. |
| R4 | `Close` (`network_pool_linux.go:1380-1390`) | Its own unreleased entry. | Yes: never a victim. |
| R5 | Checkpoint network, `stagedOwnershipNetworkClaim` (`checkpoint_network_linux.go:122-138`, pool lock taken) | Its own live staged entry. | Yes: unreleased. |
| R6 | Ownership, `ownershipNetworkClaim` (`persistent_ownership_linux.go:305-320`) | Its own live `.active.json` by name. | Yes: unreleased. |
| R7 | Restore: `verifyRestoreKernel`, `verifyStageLocked`, `ActivateForRestore` (`network_pool_restore_linux.go:100`, `:177`, `:208`), under the pool lock | The live restore's own staged entry, plus the whole pool for foreign-resource rejection. The source slot comes from the manifest (`persistent_linux.go:288`), not the pool. | Yes, given R1's midpoint rule. |
| R8 | Never-launched transitions, `transitionNeverNetworkAbsent` (`checkpoint_transition_never_linux.go:645-666`, pool lock) | `X` absent **or** released, then a kernel `VerifyGone`. | Yes: absent is accepted. |
| R9 | Resume retirement, `retirementNetworkAbsent` (`checkpoint_resume_retirement_linux.go:801-822`, pool lock) | Same rule as R8. | Yes. |
| R10 | Transition source absence, `transitionSourceResourcesAbsent` (`checkpoint_transition_launch_fence_linux.go:79-106`) | Kernel only (`VerifyGone`, `network_pool_linux.go:1190`). | Yes. |
| R11 | **Persistent recovery** `inspectNetwork` (`persistent_recovery_linux.go:404-527`), lock held by every caller (see #557's table) | Needs `X` present and active or staged (`:429`). Reads `X.active.json` or `X.staged.json` **by name** and hashes it against `prepared.NetworkClaimSHA256` (`:411-414`, `:459-461`). It accepts an already released entry, so recovery replays (`:517`, `:788`). | **No.** A pruned `X` makes recovery of `X` refuse. Safe only if no recovery command can still name `X` (see D3 and D4), plus a tombstone fallback. |
| R12 | Callers of R11: ordinary resume recovery (`ordinary_resume_recovery_linux.go:308`, `:410`, `:577`), checkpoint exit recovery (`checkpoint_exit_recovery.go:190-192`), the recovery probe (`checkpoint_recovery_probe_linux.go:26`), cold contained (`checkpoint_cold_contained_backend_linux.go:88`, `:125`), and transition ambiguous and its drain (`checkpoint_transition_ambiguous_linux.go:42`, `checkpoint_transition_ambiguous_drain_linux.go:31`) | Each names one prepared ownership from its command or containment record. | Safe only while the terminal evidence in D3 excludes every operation those commands can name. **The implementation must pin this per caller** (see §3.6). |
| R13 | **Reboot inventory** `inspectRetainedNetwork` (since CKP-06 N2 the body is `inspectRetainedNetworkJournal`, which also binds a completed warm resume's stage-shaped set to its `checkpoint-network` journal; `reboot_inventory_network_linux.go:15-240`), on a snapshot under the recovery fence | Every pool file. A tenant ID needs a route (`:161-163`). An owned ID needs `prepared[id]` with `NetworkClaimSHA256` equal to the active file's content hash (`:168-171`). **Every restricted prepared ownership needs a pool record** (`:224-227`). Staged and activation-intent phases refuse (`:25-26` at `f6163f95`). | **No.** Prepared ownership records are never removed: no product path unlinks `persistent-ownership/*.prepared.json`, and `persistent_delete_linux.go` removes only the runtime tree. So pruning any allocation that has a prepared record makes `prepared network claim absent` refuse the root. **Needs a tombstone path.** |
| R14 | Reboot graph and retirement (`hostruntime/reboot_retirement.go:252-256`, `:300`, `:141`) | Tenant pool files are `network` nodes of the registered graph. | Yes, under the recovery fence, which the prune refuses (`reboot_retirement_authority.go:136-154`). The tombstone family must become a supported, owner-private node kind. |
| R15 | Reboot collection (`hostruntime/reboot_collection.go:257-259`; [checkpoint-reboot-retirement.md](checkpoint-reboot-retirement.md) "Remaining gaps") | Refuses any selected owner with a `persistent-network` node. | Improved: owners whose allocations are all tombstoned no longer hold shared-directory nodes. |
| R16 | Multi-generation reboot v3 (proposed; gated off at `hostruntime/reboot_retirement.go:240`, `:421`; [design](design/multi-generation-reboot-contract.md) §4.5, §4.6) | The `undelivered` class requires that no graph node path names the operation. The `collected` class enumerates a transition operation's record set. | Absence: fine. A pruned operation still has its route and tombstone, both naming it, so it never looks undelivered. **The v3 step-6 classifier must accept pool-or-tombstone for a transition operation's network.** That is a new obligation on that PR. |
| R17 | Service-install drain verifier: `VerifyReleasedPersistentNetworkHistory` (`network_pool_restore_linux.go:350`) via `serviceinstall/forwarding_runtime_linux.go:438-449`, **unlocked** by design | Every allocation must be released. The walk ignores unknown owner subdirectories and files that are not `*.intent.json`, `*.started.json` or `*.stop-intent.json` (`serviceinstall/forwarding_runtime_linux.go:637`). | Yes, given R1's midpoint rule. A racing read can only fail: a vanished file, or a missing released record, which looks unreleased. It cannot pass a state that did not exist. Same argument as #557. Tombstones add walk entries (cap 16,384, `:385`), but each prune removes 3 to 5 pool files per tombstone. |
| R18 | Qualification lane: `qualificationFenceResidue` (`qualification_lane_linux.go:23`), `qualificationIdleResidue` (`:58`); the reboot inventory's qualification-pool check (`reboot_inventory_qualification_pool_linux.go:36`) and graph classifier (`qualificationPoolRecordPath`, `hostruntime/reboot_retirement.go:741`) | Qualification IDs only. Tenant records only through R1 or R13. | Yes, given R1. |
| R19 | Lab observers: `checkpoint_gate_observer.py:381-403`, `checkpoint_network_peer.py:34`, `runtime_ownership_fixture.py:63` | The **live** current operation's staged, activation-intent or active record. | Yes: unreleased. |
| R20 | Lab diagnostics: `service_split_smoke.py:1970`, `:2025` | Copies `persistent-network/*.json` after a run. | Tolerant: copy errors are caught into `retention_errors`. Add `fleet/*/persistent-network-released/*.json` to the glob. |
| R21 | r4 teardown and M5 observe payloads (`scripts/lab/m5_lab02/`) | Nothing in `persistent-network` (grep). r4 removes the workspace as a whole. | Yes. |
| R22 | Qualification history prune (#557), `pruneQualificationHistoryLocked`: `readPoolRecordBytesAt` of the whole pool, below the pool descriptor it then removes from (`qualification_history_retention_linux.go:160`) under lane → pool, with the same bounded wait | Every record, to classify victims. It selects only released `ac-qualification-<id>` sets (`qualification_history_retention.go:87`). | Yes, given R1: a tenant midpoint must read as released, or this prune refuses every renewal. It runs just before the tenant prune under the same `f.mu`, so the two never overlap, but the §3.4 matrix must still cover a tenant midpoint left by an earlier renewal. |

**Readers that make in-place pruning unsafe:** R11 (recovery), R13
(reboot inventory), and, as defense in depth, R2 (reuse). R16 adds an
obligation on a future PR. Everything else is safe with R1's midpoint rule.

## 2. Evidence that an allocation is dead

`X` is a **victim** only when all of D1 to D6 hold. Each is checked under the
locks in §2.1.

| | Evidence | Why it is enough | Readers it covers |
| --- | --- | --- | --- |
| D1 | **Pool: a released set.** `readPoolRecords` returns `X` with `Released`. The set is intent plus active plus released, or for a restore intent plus staged plus activation-intent plus active plus released, every record equal under the existing rules (`network_pool_linux.go:395-452`). The released claim has the active shape: `HostIfIndex >= 1` and both policy digests. The released file's **bytes** equal the active file's (and the staged file's, for a restore); otherwise `X` is kept. **Or** an interrupted prune's midpoint (T1–T3 in §3.2) whose tombstone already holds the released record's bytes: the prune resumes it at its next step, and the keep rules in §4 do not apply. | A released record is written only after the kernel objects were verified gone (`:1377-1388`, `persistent_recovery_linux.go:785-790`), so `X` holds no slot. The active shape means a prepared ownership could have bound it. Without the midpoint rule an interrupted prune would never reach T4. | R1, R3, R4, R7, R8, R9, R17, R18, R22 |
| D2 | **Route.** `fleet/X.json` is valid in `f.entries()` (`fleet.go:154`), with `NetworkMode == restricted_ipv4_egress` and owner `O`. Namespace `ac-persistent-X`. | Every tenant allocation is made after its route is written. A pool ID without a route is damage, or belongs to the qualification lane. It is kept. | R13 (`reboot_inventory_network_linux.go:161-163`), R14 |
| D3 | **Terminal record in `fleet/O`**, one of: (a) `persistent/X.stopped.json` with `State == stopped`, `ValidObservation`, `Evidence.CleanupVerified` and the route's `CommandSHA256`. This is the drain verifier's own test (`serviceinstall/forwarding_runtime_linux.go:616-632`), written by `Stop`, `failedCleanStart` or `publishRecoveredStopped` (`persistent.go:377`, `:562`, `persistent_recovery.go:310`). (b) `persistent-checkpoints/X.checkpoint-stopped.json` plus `X.resume-exited.json` (`checkpoint_stop.go:126-137`). (c) A suspend receipt `persistent-checkpoints/<S>.suspended.json` that passes `SuspendResult.ValidateFor`, with `Command.Source.StartOperationID == X` and a recorded `SourceExit` (`persistent_checkpoint_manager.go:73`, `:290-295`). | The runtime exited and its cleanup was verified. Recovery commands (R12) exist only for prepared runtimes without such a record. §3.6 makes the implementation prove this for each caller. | R11, R12 |
| D4 | **No in-flight authority.** Fleet level: every session map in `PersistentFleet` is empty (`fleet.go:43-59`). That is wider than the history prune's four-map check (`qualification_history_retention_linux.go:257`): it adds the ordinary disposal and cleanup, transition predecessor disposal, ambiguous, never, terminal and resume-disposal maps. Owner level: `f.checkpointActivities[O] == nil`, `snapshotOwnerPending(O)` false (`persistent_snapshot_store.go:340`), `guestExecPending()` false (`hostruntime/guest_exec.go:431`), `checkpointLifecycleFence(fleet/O)` passes (`checkpoint_lifecycle_fence.go:9`), and `persistent-restarts/` is empty. These are the preconditions `PersistentFleet.Delete` already uses (`fleet.go:670-688` at `f6163f95`, `persistent_delete.go:36-41` at `f6163f95`). | No command can be preparing a recovery, disposal, retirement or transition for `O` while the prune runs. | R11, R12, R16 |
| D5 | **No unreleased reuse.** `X` is not the live session's operation (`m.active.OperationID`), and no later pool ID shares `X`'s 10-character link prefix while unreleased. | The live session's own records are R5 and R6. | R5, R6, R19 |
| D6 | **Recovery fence absent.** `recoveryAdmissionFence(f.p)` passes (`reboot_retirement_authority.go:136`). | A registered root's graph binds the pool files (R14). | R13, R14, R16 |

**Not dead in the first implementation** (kept, and counted by kind):

- A released set without the active shape (`intent` plus a base
  `released`, from a failed setup). The reboot inventory refuses these today
  (`reboot_inventory_network_linux.go:131`). Tombstoning them would widen what
  the inventory accepts, which needs its own review.
- Any partial set with no tombstone.
- Qualification namespaces. The history prune owns those.
- An allocation whose terminal record is a resume retirement or recovery
  family without D3: rare failure tails.

### 2.1 Locks and race-free reads

The prune runs under `f.mu`, inside the renewal's retention pass, after
`pruneQualificationHistoryLocked` (`qualification_lane.go:235-241`). The
history prune has released the lane and pool locks by then. Lock order
matches `Start` → `Setup` (`m.mu` → workspace → pool):

1. `f.mu` (held by the renewal). This freezes fleet routes and session maps
   for D2 and D4.
2. Per owner, `m.mu.TryLock()`. If it is held, skip the owner as
   `owner_busy` and never wait. Suspend, capture and restore run outside
   `f.mu` but under `m.mu` (#577 lock analysis).
3. The owner workspace lock. If a live session holds it (`m.lock`), it is
   already this process's. Otherwise take `persistentProfileLock(p)`, which
   is `LOCK_NB` (`persistent_linux.go:28`) and also applies the recovery
   fence (`reboot_retirement_authority.go:161-166`). Busy means skip the
   owner. This excludes the recovery helper and other processes for D3.
4. The pool lock with the same bounded 5 s wait as
   `qualificationHistoryPoolWait`. Busy means skip the whole prune with
   `busy/pool_lock`. The ordinary-recovery session's pool → `f.mu` edge is
   broken by this bound, exactly as in #577.

Hold the pool lock from the pool read through the last fsync of step 3.
Every locked pool reader (R1–R12, R18) then sees the state before the
prune, or the state after a complete step. The read is durable, as in #557:
each record is data-fsynced, then one barrier per directory. The tombstone
directory, the owner's `persistent/` and `persistent-checkpoints/` are read
the same way. Any unreadable or unexpected record fails the owner with
every file in place.

The run is bounded: at most 64 victims per renewal, oldest terminal record
first. That bounds the fleet-lock hold time. At one renewal per 14.5
minutes, that is up to about 6,300 victims a day, far above any churn in §6.

## 3. Removal order and midpoint-tolerant readers

### 3.1 Steps

Mirroring #557: one step is applied to every victim, then the step's
directories are fsynced before the next step begins. All writes and unlinks
go through the durable seam (`durableNamespace`, `durableSyncDir`, the
`durableHook` writers). The AST guard in
`durable_persistent_delete_seam_linux_test.go` must cover the new function.

1. **Tombstone.** In `fleet/O/persistent-network-released/` (created 0700
   if absent, then `fleet/O` fsynced): open an `O_TMPFILE`, write the
   **exact bytes** of `X.released.json`, fsync it, then `linkat` it to
   `X.json`. Then fsync each owner's tombstone directory. This is the
   pattern of the reboot journal writer (`writeRebootJournalWithHook`,
   `reboot_retirement_executor_linux.go:414`), but it writes raw bytes
   rather than re-marshalling. No partial tombstone is ever visible under
   its name, unlike `writeExclusive` (`hostruntime/journal.go:225`), which creates the
   final name first. If `X.json` already exists (a replay), its
   bytes must equal the released record's. Otherwise refuse the owner.
2. **Pool, pre-release records.** Unlink `X.intent.json`, `X.staged.json`,
   `X.activation-intent.json` and `X.active.json` (whichever exist). Then
   fsync the pool directory.
3. **Pool, released record.** Unlink `X.released.json`. Then fsync the pool
   directory.

There is no fourth step: the tombstone stays until reboot collection
removes the owner. #557 needed four steps because it removed from two
places. Here one record is added and the pool is then emptied. The tombstone
plays the lone receipt's role: the last record of `X`, written first.

The bytes are identical by construction. `writePool` marshals the claim
(`hostruntime/journal.go:225-226`). `readPoolRecords` requires released to equal active
(`network_pool_linux.go:439`), and active to equal staged for a restore
(`:425`). The inventory requires canonical bytes (`reboot_inventory_network_linux.go:46-49`).
So `sha256(tombstone) == sha256(X.active.json)`, or `sha256(X.staged.json)`
for a restore. That is the `NetworkClaimSHA256` the prepared ownership
binds (`persistent_ownership_linux.go:203`). This holds only when the same
encoder wrote every record: `readPoolRecords` compares decoded claims, not
bytes, and recovery (R11) hashes the raw active or staged file. A record
written by an older release with a different field encoding would decode
equal yet hash differently. The prune therefore compares the bytes (D1)
instead of relying on this argument, and keeps `X` if they differ.

Cancellation follows #577: the last `ctx.Err()` check comes before the first
`linkat`. After that, the three steps and their barriers run to the end, or
stop at the first I/O error.

### 3.2 States a crash or power cut can leave

Per victim, given the barriers:

| State | Pool | Tombstone |
| --- | --- | --- |
| T0 | full set | absent |
| T1 | full set | present (step 1 done; its barrier may have run) |
| T2 | released plus any subset of the pre-release records | present |
| T3 | released only | present |
| T4 | absent | present |

States that must never appear, and that every reader keeps refusing: a
partial set without a tombstone; a set missing its released record while
earlier records remain; a tombstone whose bytes differ from any present
record.

### 3.3 Reader rules

- **R1 `readPoolRecords`.** Generalize `poolRetiringQualification` to
  `poolRetiring(id, parts)`. It accepts a set whose released record is
  present and some earlier records are gone, for either namespace. Every
  present record must equal what the full set would hold: the intent equals
  `poolBase(released)`, staged and activation-intent equal released (stage
  shape, `stageValid`), and active equals released. For
  `ac-qualification-`, keep today's shape rule. readPool does not look for
  the tombstone, because it has no owner, just as #557's readPool ignores the
  lone receipt. A released record alone proves no slot is held.
- **R2 `setup`.** If `fleet/X.json` exists, resolve `O` and refuse if
  `fleet/O/persistent-network-released/X.json` exists. This is defense in
  depth only.
- **R11 recovery `inspectNetwork`.** If `X` is absent from the pool, or a
  T2/T3 midpoint, read `fleet/O/persistent-network-released/X.json` from
  `p.Workspace`. Its content hash must equal `prepared.NetworkClaimSHA256`,
  and every other binding at `persistent_recovery_linux.go:461` must hold. Treat it as `Released`: no
  namespace, host link or table may exist (`persistent_recovery_linux.go:517`). Drain then writes
  nothing to the pool. `writePool` must never recreate a pruned allocation.
  D3 should already keep recovery from being reached. This rule makes a
  missed case fail closed in the right place instead of on a missing file.
- **R13 reboot inventory.** Add `persistent-network-released` to
  `inventorySupportedFamily` (`reboot_inventory_linux.go:494`) with these
  rules:
  - Each tombstone is a canonical `poolClaim` named `<id>.json`, owned by
    root, mode 0600.
  - The namespace is `ac-persistent-<id>`.
  - A route exists with this owner and restricted mode.
  - With `prepared[id]`, the tombstone's `ContentSHA256` equals
    `NetworkClaimSHA256`, the claim's owner equals `recoveryOwner(p)`, and
    `CreatedAt` is not after `PreparedAtUTC` (the same bindings as `reboot_inventory_network_linux.go:170`).
  - A tombstone with the stage shape refuses with `unsupported retained
    network phase`, as staged pool phases do today (`reboot_inventory_network_linux.go:25-26` at `f6163f95`). That keeps
    acceptance parity: no root becomes inventoriable that was not before.
  - At `reboot_inventory_network_linux.go:224-227`, a restricted prepared ownership is satisfied by pool
    records **or** a tombstone.
  - Pool records and a tombstone together (T1–T3) must agree byte for byte.
  - Edges: `command_parent` from the tombstone to the route node,
    `routePath(id)` (`fleet/<id>.json`, or the owner's retired copy once
    fleet route retention retires a T4 route; fleet-route-retention.md §5),
    and from the prepared ownership to the tombstone.
- **R14/R15 graph and collection.** The tombstone is an ordinary
  owner-private node under `fleet/O/`, so collection removes it with the
  owner. An owner with only tombstones, and no pool nodes, is no longer
  refused by `hostruntime/reboot_collection.go:257-259`.
- **R16 v3.** Recorded as an obligation for the multi-generation step-6 PR:
  the transition classifier accepts the pool form or the tombstone form for
  a transition operation's network.
- **R17 drain verifier.** No change. T0–T4 all pass when every allocation is
  released. Add `TestDrainVerifierAcceptsEveryTenantPrunePoolMidpoint`.

### 3.4 Matrix rows to add

Add a `tenant-network-prune` row to the hostruntime power-loss, I/O-error
and process-death matrices (`durable_transfer_*_linux_test.go`), with an
`hjFixture.state` acceptance condition. In every reachable state:

- `readPool` succeeds;
- `VerifyReleasedPersistentNetworkHistory` passes;
- the reboot inventory (fixture snapshot) accepts, with the same prepared
  bindings;
- recovery `inspectNetwork` accepts the released or tombstone form against
  a fake kernel with nothing present;
- `Setup(X)` refuses;
- the next prune converges to T4 with no extra unlinks.

Treat a replay that refuses as a violation, not as "failed closed" (the
#557 review fix). The fixture needs two owners, one restore (staged)
allocation, one plain allocation, one unreleased live allocation, one
qualification allocation, and the history prune's row in the same root, so
the two prunes' interleaving is covered. I/O injections: a failed
`O_TMPFILE` write, fsync or `linkat`, an EIO on each unlink, and an EIO on
each directory fsync. Each must stop with every later file in place.

### 3.5 Mutations the tests must kill

- Drop each of D1 to D6.
- Unlink released with the others.
- Unlink before the tombstone barrier.
- Skip each fsync.
- Write the tombstone from active instead of released bytes.
- Accept a stage-shaped tombstone in the inventory.
- `readPool` accepting a partial set without a released record.
- Recovery accepting a tombstone whose hash differs.
- `Setup` ignoring the tombstone.
- Prune a base-shaped (never activated) set.
- Prune under a held `m.mu`.
- Ignore the recovery fence.

### 3.6 Required source-scan guards

- Every call of `readPool`, `readPoolRecords`, or a path join containing
  `"persistent-network"` must be listed, with its reader class from §1. An
  unlisted new reader fails the test. This keeps #557's rule that a new
  reader outside the fleet lock must take the pool lock.
- The prune takes the owner workspace lock only through
  `persistentProfileLock`, which applies `recoveryAdmissionFence`, and the
  pool lock only through `poolLock` (the bounded wrapper
  `qualificationHistoryPoolLock` calls it). It must pass the owner-lock guard
  in `reboot_fence_coverage_test.go` without a new `nonOwnerLockSites`
  entry.
- Every call of `inspectRecoveryResources*` (R12) is listed with the gate
  that refuses an operation that has D3 evidence. That pins the D3 claim per
  caller. A caller that cannot be pinned keeps its operations out of the
  victim set: add its family to "Not dead".

## 4. Keep rules

A victim also needs all of these:

1. **Age.** Its D3 terminal record is more than 24 hours old: `StoppedAt`,
   or the suspend receipt's `CompletedAt`. This is a margin for diagnosis
   and for late CP reads.
2. **Newest per owner.** It is not among the 2 newest released allocations
   of `O`. The latest suspended source and its predecessor stay readable in
   the pool for operators and lab observers.
3. **Newest per node.** It is not among the 16 newest released tenant
   allocations on the node.
4. **Fences untouched.** No prune while the recovery fence holds the root
   (D6), or while `checkpointLifecycleFence` holds the owner (D4).
   Qualification fences, journals and allocations are never touched.
   Unreleased, staged-unfinished, base-shaped and route-less allocations are
   never touched.
5. **Caps stay as backstops.** A pool past 1,024 IDs is still refused, and
   the prune, which cannot read it, removes nothing.

Steady state: allocations kept are about one day of churn, plus 16, plus up
to 2 per owner, plus about 100 for qualification. At 480 launches a day with
20 owners (the heaviest row in §6), that is about 640, well under 1,024.
Above about 880 launches a day the 24-hour floor would itself fill the pool.
The implementation should report pool occupancy, so that point is visible
before it is reached.

Reporting reuses `qualification_retention_report.go` with a third prune
value, `tenant_network`. It gets the same counters and the same event, with
fixed `class` words: `owner_busy`, `pool_lock`, `in_flight_session`,
`recovery_required` and `io`. Never IDs, paths or error text.

## 5. Upgrade and downgrade

- **Upgrade.** Nothing changes until the first prune. Existing pool files
  are read as before.
- **Downgrade is one-way for reboot registration after any prune.** Unlike
  #557, a *completed* tenant prune leaves a new family: the tombstones. An
  older helper reacts like this:
  - Normal operation is fine. The pool holds only full sets after a
    completed prune, and live sessions never read tombstones.
  - Its **reboot inventory refuses** `persistent-network-released` as an
    unsupported family, and also refuses a restricted prepared ownership
    with no pool record. Reboot registration on that root then needs this
    release again.
  - After an *interrupted* prune (T2, T3), its `readPool` refuses every
    allocation, tenant and qualification alike. The node blocks, as with
    #557's midpoints.
  - Its recovery refuses a pruned operation. D3 makes that unreachable for
    victims.
  - Its drain verifier passes: unknown owner subdirectories and non-journal
    file names are ignored.
- The implementation PR adds this to `docs/operator/upgrade.md` under
  "Rollback limits" (`docs/operator/upgrade.md:833-834`). The release notes say: do not roll back below
  this release on a node that may need reboot registration.
- No CP or wire change, and no migration. The CP never reads pool files.

## 6. Ceiling estimate

**Today.** `setup` refuses at 1,024 pool IDs (`network_pool_linux.go:970`),
and `readPool` above 1,024 (`:390`). With #557, qualification holds about
100 allocations at steady state (one day of renewals at 14.5 minutes). That
leaves about **920 restricted tenant launches for the node's lifetime**.
Every one adds an allocation, even if it fails after setup:

- a start;
- each restart (a new operation);
- each resume attempt, including a `resume_retryable` retry;
- each transition resume.

`isolated_no_nic` machines use none.

| Profile (restricted machines × launches per machine per day) | Launches/day | Days to the pool ceiling today |
| --- | --- | --- |
| Lab or M5 node: 2 × 2 | 4 | about 230 |
| Light: 5 × 4 | 20 | about 46 |
| Idle-wake, moderate: 10 × 12 (wake every 2 h) | 120 | about 7.7 |
| Idle-wake, heavy: 20 × 24 (wake hourly; the idle timeout may be as low as 60 s, [idle-wake-orchestration.md](idle-wake-orchestration.md)) | 480 | about 1.9 |

At the ceiling every new allocation is refused, qualification included. The
lane then cannot renew, and the node stops being qualified.

**With this design.** The pool stops binding below about 880 launches a day
(see §4). The next lifetime ceilings, none of them changed here, are:

| Ceiling | Where | Counts | Days at 120/day, 10 owners |
| --- | --- | --- | --- |
| `fleet/` entries ≤ 2,048 | `fleet.go:167` | One route per launch of **any** network mode, plus one directory per owner | about 17 ((2,048 − 10) / 120) |
| Runtime UIDs < base + 1,024 | `fleet.go:566` | Owners ever created (UIDs are never reused) | n/a (owners, not launches) |
| Owner history < 1,024 | `persistent.go:169` | Launches of one owner | about 85 days for one machine at 12/day |
| Drain verifier walk ≤ 16,384 | `serviceinstall/forwarding_runtime_linux.go:385` | Files under the base, excluding skipped subtrees | depends on per-launch files |

So pool pruning alone raises the runway from about 920 restricted launches
to about 2,048 launches of any kind, minus the owner count: about 2.2× for
an all-restricted fleet.

**Correction (#595).** That runway is for normal launches only. The reboot
inventory and the drain verifier each refuse past 16,384 walked entries
(`reboot_inventory_linux.go:78-81`, `serviceinstall/forwarding_runtime_linux.go:385`).
At about 9–14 files per launch, that is about 1,200–1,800 lifetime
launches, so for reboot registration and service-install drains the
entry bound binds before the `fleet/` cap. Publication import also refuses
once `fleet/` holds 1,024 live routes (`publication_import.go:121`). See
[fleet-route-retention.md](fleet-route-retention.md) §7.

**Fleet route retention is the next design.** A route is the reuse witness
(`fleet.go:566-601`) and the reboot inventory's anchor (`reboot_inventory_linux.go:562`, `:597`), so it needs the same
reference analysis. That is out of scope here.

## 7. Implementation outline (for the separate PR)

1. `poolRetiring` in `readPoolRecords` (R1), with unit tests for each shape.
2. The tombstone writer and reader (`O_TMPFILE` writer, path helpers).
   Recovery fallback (R11) and the `Setup` guard (R2).
3. The reboot inventory family, graph node kind and collection scope (R13,
   R14, R15), with Linux-root fixtures for T0–T4 and both shapes.
4. `pruneTenantNetworkHistoryLocked`: victim selection (D1–D6, §4), locks
   (§2.1), steps (§3.1), reporting (§4), and the hook in `runQualification`
   after the history prune.
5. Matrix rows, AST and source-scan guards, mutations (§3.4–§3.6). A
   long-run test: 3,000 launches across 10 owners alongside 1,250 renewals.
   The pool must peak well under 1,024, and the fleet route ceiling must be
   reported, not hidden.
6. Operator docs: rollback limit, diagnostics glob (R20).
