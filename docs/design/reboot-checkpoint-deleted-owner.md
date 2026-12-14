# Reboot registration of a checkpoint-deleted owner (design, CKP-102)

Status: **Accepted; CD0, CD1 and CD2 implemented** (version 1 scope, §10). Q1 (§9) was
decided by the owner on 2026-12-05: option (a). CD0 is [#918](https://github.com/Shapehost/shapebox/pull/918);
CD1 and CD2 are [#999](https://github.com/Shapehost/shapebox/pull/999) (migration 0098). The rest of this note is the design as
reviewed; §10 records what the implementation narrowed.
This is the decision B extension that the
[remaining-families design](reboot-inventory-remaining-families.md) §3.5 asks for
(its slice "D2, `checkpoint-deletions`"). PR #874 already uses the name "D2" for the
`guest-files` and `exec-retirement` part, so this note calls its slices **CD0–CD3** (§8).

Base: `codex/network-retention-integration` at `160d0404`. Citations were written against
that commit, except those marked **#874** (pinned at its head `3fdf38e3`) or **01f6f17d**. Unpinned `path:line` citations name current lines (re-mapped since 2026-12-06 with `scripts/ci/doc_citations.py` and by hand); a citation written `path:N` at `<commit>` keeps that commit.

Findings: [CKP-102](../security/findings-register.md#ckp-102) remainder (2) and
[CKP-06](../security/findings-register.md#ckp-06). Inputs: the deleted-owner design
[reboot-deleted-owner-registration.md](../reboot-deleted-owner-registration.md) (D1, #821),
#874 (D2), #675 and #910, and the
[reader doc](../reboot-inventory-reader.md#completed-abort-closure-ckp-102).

## Summary

- **Problem.** A checkpoint delete (`machine.checkpoint.delete`) ends with the machine
  `deleted` and its reservation released. It never writes a `machine_deletions` row. The
  host keeps `fleet/<O>/checkpoint-deletions/{intent.json,completed.json}` next to the
  owner's checkpoint history. The inventory refuses that family by name
  (`checkpoint_cleanup_history`). Even without that refusal, the CP would send the
  unheld owner to `rebootCleanedOwner`, which refuses it. So **a root holding any
  checkpoint-deleted owner cannot be registered.** That includes every owner that went
  through the accepted D1 integrity recovery and was then deleted (CKP-102).
- **Proposal.** Add a fourth owner class beside *held*, *cleaned* and *deleted*: the
  **checkpoint-deleted** owner.
  - **Authority.** The anchor `machine_checkpoints` row whose `cleanup_operation_id` is
    the delete's operation and whose `cleanup_receipt` is the completed
    `CheckpointCleanupResult`.
  - **Graph binding.** The host's `completed.json` and `intent.json` are bound by the
    digest of that receipt and of its command. The CP derives each digest by canonical
    re-encoding, as D1 does.
  - **Collected checkpoints.** The host binds every checkpoint the delete collected. The
    integrity-marked receipt of a D1 abort is read with the reader drafted in #675.
  - **Collection.** A storage-only collection variant releases nothing.
- **Scope.** v1 covers the four non-cold delete variants. The cold variants stay under
  CKP-10 Q6. A migration makes the completed cleanup columns immutable, as 0086 did for
  `machine_deletions`.
- **No new human decision is needed for the class.** One evidence-retention question
  (§9) concerns the collection only.

## 1. Facts

| # | Fact | Where |
|---|---|---|
| F1 | **Variants.** `DeleteCheckpointMachine` admits five variants. The plain variant needs the machine `stopped` or `suspended`. The recovery variant needs `recovery_required`, with the recovery anchor bound to its probe. The aborted variant needs `resume_refused`, with the anchor `aborted` and its receipt valid for its command. The retryable variant is a `resume_retryable` anchor, which forces a version 2 command with resume disposals. The cold variant has a `machine_checkpoint_cold_recoveries` row. | `internal/machines/checkpoint_cleanup.go:83-107`, `:167-197`, `:219-248` |
| F2 | **What the command pins.** It pins every checkpoint row with a suspend receipt, ordered by ID. That includes a `retired` row that a typed collect already collected. It names the anchor's disk owner and profile. It takes the start operation from the machine's current command, the anchor's source (aborted, cold) or the failed attempt's source (retryable). Admission sets the anchor to `cleaning` and stores `cleanup_operation_id` and `cleanup_command`. Except for a cold variant that has only `Cold`, it also sets `desired_state='deleted'`. | `internal/machines/checkpoint_cleanup.go:108-150`, `:218`, `:256-263` |
| F3 | **Schema.** `cleanup_operation_id` is `UNIQUE REFERENCES operations(id)`, null exactly when `cleanup_command` is null. `cleanup_receipt` needs a command. No trigger stops a later UPDATE of these columns or a DELETE or TRUNCATE of the row. 0047 fences `machine_checkpoints` only through the machine's `machine_reboot_retirements` row, and a deleted machine never has one. | `migrations/0034_managed_checkpoints.sql:24-29`, `migrations/0047_reboot_retirement.sql:71` |
| F4 | **Completion.** `CompleteCheckpointCleanup` locks each pin `FOR UPDATE`. A pin with an earlier collect must already be released by that collect. Every other pin's `machine_checkpoint_reservations` row is released with the raw cleanup receipt, and the pin becomes `retired`. Then the anchor's `cleanup_receipt` is set. A replay must be byte-equal. | `internal/machines/checkpoint_cleanup.go:320-369` |
| F5 | **Machine end state of the non-cold variants.** Completion sets `compute_released_at` (if NULL) and `released_at`. It does not set `disk_released_at` (the same CKP-38 situation as D1). It sets `observed_state='deleted'` only `WHERE current_operation_id = checkpointCleanupCurrentOperation(command)`, and it does not check the row count. The `operations` row becomes `succeeded`, with the raw receipt as `observed_state`. | `internal/machines/checkpoint_cleanup.go:456-468` at `160d0404`, `:477-494` at `160d0404` |
| F6 | **Retryable variant: observed state.** The command's start operation is the source's, not the failed attempt's (`internal/machines/checkpoint_cleanup.go:211-213` at `160d0404`). The machine's current operation is the failed attempt (`internal/machines/checkpoint_resume.go:178`). So `checkpointCleanupCurrentOperation` returns an operation that is not current, and the `observed_state` UPDATE matches no row. The test of this path asserts storage but not the machine state (`internal/machines/checkpoint_resume_disposal_integration_test.go:185-193` at `160d0404`). Confirmed on the lab (§7.1): the machine stays `observed_state='suspended'`. The fix is CD0 (§8), done as separate work. | `internal/machines/checkpoint_cleanup.go:205-214` at `160d0404`, `:460` at `160d0404` |
| F7 | **Cold variants.** `Cold` leaves the machine `stopped` and alive under its cold target. Disposal, launch recovery and contained recovery delete it, but only with `disk_released_at` already set and a cold row present. The CP refuses every machine with a cold row (`reboot_ownership.go:255`) and every command with `ColdOrigin` (`:229`). A cold target reads its source's `checkpoint-deletions/completed.json`. | `internal/machines/checkpoint_cleanup.go:372-478`, `internal/hostruntime/checkpoint_cold_origin_manager.go:31` |
| F8 | **No path into a machine deletion.** `Delete` admits only a machine whose desired and observed states are `running` or `stopped`, with no unreleased checkpoint hold. So a checkpoint-deleted machine can never also get a `machine_deletions` row. A D1-deleted machine is `deleted`, which `DeleteCheckpointMachine` refuses (F1). | `internal/machines/deletion.go:102-115` |
| F9 | **Helper writer.** `CleanupCheckpoint` runs under the profile lock and the exec retirement fence. It checks the command against the owner's projection (`checkpointCleanupAuthorityMatches`). If the projection is active, it recovers the exit. It then makes `checkpoint-deletions` (0700) and writes `intent.json` with `writeExclusive`. For each pin, it retires and collects in the owner store `checkpoint-artifacts` (`RetireDamaged`/`CollectDamaged` for the abort's integrity pin), then removes the capture. It removes each unretired resume's backing, then every runtime's `persistent-disks/<id>`. It requires every pin's collection receipt to match its integrity. Last, it writes `completed.json`. Its `Deleted` receipt names the start operation and the delete operation. | `internal/hostruntime/checkpoint_cleanup_manager.go:218-438`, `internal/hostruntime/checkpoint_integrity.go:7-16`, `internal/hostruntime/checkpoint_owner_store.go:23` |
| F10 | **Bytes.** `writeExclusive` writes `json.Marshal(value)`. A failed write or data fsync empties or unlinks the file. `CheckpointCleanupCommand.SHA256()` and `snapshotHash` are SHA-256 of `json.Marshal`. So `intent.json` hashes to `command.SHA256()` and `completed.json` to `snapshotHash(result)`. | `internal/hostruntime/journal.go:225`, `internal/hostruntime/persistent_snapshot.go:67-71`, `internal/hostruntime/checkpoint_cleanup.go:107-112` |
| F11 | **Completed shape, by the writer's own reader.** The directory is 0700 and owned by the caller. It holds at most `intent.json` and `completed.json`. `completed.json` is `ValidFor` its own command and matches the projection. `intent.json` hashes to the same command. | `internal/hostruntime/checkpoint_cleanup_manager.go:157-197` |
| F12 | **Today's refusals.** The walk refuses the family by name. #675 left the abort adapter refusing collection or cleanup after an abort. The other collection readers refuse an integrity-marked receipt. | `internal/hostruntime/reboot_inventory_linux.go:472-473` at `47b6e082`, `internal/hostruntime/reboot_inventory_linux.go:1022-1027` at `47b6e082`, `internal/hostruntime/reboot_inventory.go:61-71` at `47b6e082`, `internal/checkpoint/collection_snapshot.go:14`, `:31` |
| F13 | **Drafted reader.** `ValidateDamagedCollectionSnapshot` accepts an integrity-marked receipt only with: the exact evidence, ownership at `RetireDamaged`'s revision 2 with a source exit and no consumer, no disposal chain, and an intent naming exactly the provenance objects. It was removed in `412dbceb` because nothing called it. | `internal/checkpoint/damaged_snapshot.go:87-115` at `01f6f17d` |
| F14 | **The D1 class.** Registration reads the machine and its reservation `FOR SHARE`, then the deletion row and its operation. It binds the canonical re-encoding of the jsonb receipt to the stored raw digest. It refuses a deleted machine with any checkpoint row (decision B). | `internal/machines/reboot_deleted_owner.go:104-130`, `:147-149`, `:158-166` |
| F15 | **Dispatch.** Owners are dispatched as held, deleted (`persistent-deletions` nodes) or else cleaned. A held owner with deletion records refuses `deletion_pending`. | `internal/machines/reboot_ownership.go:107`, `:132-161` at `160d0404` |
| F16 | **D2 (#874).** `guest-files` and `exec-retirement` join the deleted-owner allowlist. The exec-retirement fence must be the committed canonical state with its receipt. Every guest file intent must name a start that has a **stop record**. The CP checks `machine_files`, `file_transfers` and the `exec_helper_retirements` binding. | **#874** `internal/hostruntime/reboot_inventory_deletions_linux.go:276-324` at `3fdf38e3`, **#874** `internal/machines/reboot_deleted_owner.go:229` at `3fdf38e3` |
| F17 | **Lock order.** `checkpointNode` locks the machine `FOR UPDATE`, then the checkpoint row. `DeleteCheckpointMachine` locks the machine, then the checkpoint rows. | `internal/machines/checkpoint_delivery.go:19-51`, `internal/machines/checkpoint_cleanup.go:67`, `:108` |
| F18 | **Old-generation grant.** The cleanup grant is signed for the command's own node generation, and the helper verifies it against that generation. The profile lock still passes `recoveryAdmissionFence`. | `internal/machines/checkpoint_cleanup.go:294`, `internal/localhelper/runtime_checkpoint_cleanup.go:68`, `internal/hostruntime/reboot_retirement_authority.go:136`, `:161` |

## 2. Scope (v1)

**In scope: a command with no cold field** (`Cold`, `Disposal`, `LaunchRecovery`,
`ContainedRecovery` all nil). These are the plain, recovery, aborted and retryable
variants (F1), with an optional abort and optional resume disposals. Only these end
with the machine `deleted` and no cold row.

**Out of scope, kept refused:**

- Every cold variant. The host refuses the cold families by name
  (`cold_recovery_history_ckp10_q6`), and the CP refuses the cold row (F7). Their CKP-10
  Q6 gate is unchanged.
- An owner that also holds `ordinary-resume-*` records other than terminal history the
  writer's projection already accepts, the R1 restore and import markers, any transition
  family, or `persistent-deletions`. Each needs its own composition.

## 3. Host evidence (inventory adapter)

Let `O` be the owner directory. Let `c` be the command in `intent.json`, `z` the result
in `completed.json`, and `P` the set of `c.Checkpoints`.

### 3.1 The journal

| Path under `fleet/<O>/` | Required |
|---|---|
| `checkpoint-deletions/` | directory, UID 0, mode 0700, exactly the two entries below, nothing nested |
| `intent.json` | regular, 0600, one link, at most 512 KiB (`checkpointCleanupMetadataLimit`), canonical `json.Marshal` of a `CheckpointCleanupCommand` with `Valid()` and no cold field |
| `completed.json` | same object rules, canonical `CheckpointCleanupResult`, `z.ValidFor(c)`, and `z.Command` byte-equal to `c` |
| binding | `c.DiskOwnerOperationID == O`. The route of `c.StartOperationID` has `Owner == O` and its command digest equals `c.StartCommandSHA256`. `c.ProfileSHA256` equals the owner profile. `c.NodeID` equals the root's node, and `c.NodeGenerationSHA256` equals the registration's old generation. `c.OperationID` is not a route of the root |
| authority | `checkpointCleanupAuthorityMatches(c, profile, g)` holds on a projection `g` rebuilt from the inventoried `persistent-checkpoints` records with the writer's own rules, with `g.active == false`. This is the rule `CleanupCheckpoint` applied before it wrote (F9, F11), so the adapter adds no claim of its own |

**Graph nodes, no new kind.** `intent.json` is an `intent` node owned by `O`, with
`ContentSHA256 = c.SHA256()` and a `command_parent` edge to the start route.
`completed.json` is a `result` node with `ContentSHA256 = snapshotHash(z)` and an edge
to the intent (F10). The graph version is unchanged.

### 3.2 What the delete removed (must be absent)

The writer removed these, so each must be absent:

- `checkpoint-artifacts/<id>/`, the published directory of every `id ∈ P`;
- `checkpoint-captures/<id>` for every `id ∈ P`. `checkpoint-captures/` itself may be
  absent or empty;
- `persistent-disks/<r>` for every runtime in the writer's runtime set: each pin's
  source start, each unretired resume, `c.DiskOwnerOperationID`, and every restart
  lineage member and predecessor (`checkpoint_cleanup_manager.go:330-349`). The
  prepared-runtime loop gets a `checkpointDeleted.removed(id)` term in the `retired`
  disjunction (`reboot_inventory_linux.go:801` at `47b6e082`), the same hook D1 and #437 use.

Anything left refuses `checkpoint_deleted_owner_storage_remains`.

### 3.3 What the delete left (bound)

For each `id ∈ P`, `checkpoint-artifacts/` holds `<id>.provenance.json`,
`<id>.ownership.json`, `<id>.collection-intent.json` and `<id>.collected.json`. Plans may
also remain in `checkpoint-cleanup-files/` (`snapshotHash(relative).json`). These are
the plans for the capture and backing paths the writer removed, and nothing else. Each
pin is read with exactly one reader, chosen by the command, never by the record:

| Pin | Reader | Expected receipt |
|---|---|---|
| `checkpointCleanupIntegrity(c, pin) != nil` (the abort's checkpoint with D1 evidence) | `ValidateDamagedCollectionSnapshot` (F13), restored | integrity equal to `c.Abort.Command.Refusal.Integrity`. That is also the evidence the #675 abort adapter bound for this owner, so both must be the same bytes |
| the pin has resume retirements and `c.ResumeDisposals` names them | `ValidateCollectionSnapshot`, disposal-chain form | `ResumeDisposals` equal to the subset of `c.ResumeDisposals` that its retired attempts name (`checkpointCollectionIntegrityMatches`) |
| a pin a typed collect already collected (F2) | the existing `checkpoint-collections` adapter (`inspectCheckpointCollections`, `reboot_inventory_linux.go:741`) | unchanged; the cleanup's own `Collect` is a replay that rewrites nothing |
| any other pin | `ValidateCollectionSnapshot` | a version 1 receipt with no integrity |

So an integrity-marked receipt is accepted only for the one pin the command's own abort
names, and only together with the #675 abort closure of that same abort. The rule at
`reboot_inventory_linux.go:1022-1027` at `47b6e082` changes from "abort plus collection refuses" to
"abort plus collection is accepted only beside this owner's completed checkpoint
delete". Without one, it still refuses.

### 3.4 Families allowed beside a completed checkpoint delete

- D1's list and #874's (F16): `persistent`, `persistent-lineage`,
  `persistent-ownership`, `persistent-disks` (empty), `persistent-shutdown`,
  `guest-exec`, `guest-exec-jobs`, `retired-routes`, `persistent-network-released`,
  `guest-files`, `exec-retirement`.
- The checkpoint families, each still passing its own adapter: `persistent-checkpoints`
  (complete suspend and resume pairs, retired resume history, at most one abort pair),
  `checkpoint-artifacts`, `checkpoint-captures` (empty), `checkpoint-cleanup-files`,
  `checkpoint-collections`, the resume retirement group (retirements, disposals,
  quarantine, refusals), and `checkpoint-network` (N2, a completed restricted resume).
- **Guest file composition, changed from #874.** A start of a checkpoint-deleted owner
  usually ends in a suspend source exit, not a stop record. Recommended: an intent must
  name a start that has a stop record **or** a `.suspended.json` source exit, and it
  must not start after that end. Like D2, the CP's `machine_files` and `file_transfers`
  rule decides outcomes (`DeleteCheckpointMachine` already refuses open transfers for
  the recovery, aborted and cold variants, `internal/machines/checkpoint_cleanup.go:174-208`).
  The widening applies only beside a completed checkpoint delete. The D1/D2 deleted-owner
  class keeps #874's stop-record rule unchanged. A start whose runtime ended any other
  way (for example a resumed runtime ended only by a `.resume-exited.json` record, as in
  the recovery variant) has neither end, so its intents still refuse (fail closed).
- **Exec retirement.** Same as #874. `CleanupCheckpoint` holds the same fence as
  `Delete` (`checkpoint_cleanup_manager.go:222`).

Any other family beside a completed checkpoint delete refuses
`checkpoint_deleted_owner_history`.

### 3.5 Typed host refusals

| State | How it arises | Reason |
|---|---|---|
| `checkpoint-deletions/` empty | crash after the mkdir | `unfinished_checkpoint_deletion` |
| intent alone, storage present or absent | crash or error between the intent and `completed.json` | `unfinished_checkpoint_deletion` |
| empty (poisoned) or torn record | failed write or fsync (F10) | `unfinished_checkpoint_deletion` |
| `completed.json` without intent; intent ≠ `z.Command`; non-canonical bytes; an unknown name, nested entry, wrong UID, mode, link count or size | no writer leaves it | `checkpoint_deletion_record` |
| binding or authority row of §3.1 fails | substitution, or a foreign owner | `checkpoint_deletion_record` |
| a pin's store records fail their reader (§3.3), or a reader is chosen for a pin the command does not assign it to | substitution, or an integrity receipt on the wrong pin | `checkpoint_deletion_record` |
| storage of §3.2 remains | crash before `completed.json` that the writer would replay, or substitution | `checkpoint_deleted_owner_storage_remains` |
| a cold field in `c`, or any cold family | cold variant | `cold_recovery_history_ckp10_q6` (unchanged, refused by name first) |
| `checkpoint-deletions` together with `persistent-deletions` or `ordinary-resume-cleanups` | two authorities claimed (F8) | `checkpoint_deletion_record` |
| a family outside §3.4 | history this class does not compose | `checkpoint_deleted_owner_history` |

`checkpoint_cleanup_history` is retired once the adapter ships, as
`restricted_checkpoint_network_history` was by N2.

## 4. Control-plane class

### 4.1 `rebootCheckpointDeletedOwner`

Inputs: the registration, the owner profile `o` and the graph. Reads happen in lock
order (§4.3). The owner is accepted only if every rule holds:

1. **Machine.** `machines m` has `id = o.MachineID`, `project_id = o.ProjectID`,
   `operation_id = o.OwnerOperationID`, `node_id` equal to the registration's node, and
   `desired_state = observed_state = 'deleted'`.
2. **Reservation.** Its `node_id` is this node, `released_at` and `compute_released_at`
   are set, and `reboot_storage_release_receipt IS NULL`. **`disk_released_at` is not
   read** (CKP-38 decision A, as D1).
3. **No other authority.** The machine has no `machine_deletions` row (F8) and no
   `checkpoint_ordinary_resume_cleanups` row. It has no `machine_reboot_retirements`
   row and no `machine_reboot_collections` row with a result.
4. **The anchor.** Exactly one `machine_checkpoints` row of `m` has
   `cleanup_operation_id IS NOT NULL`. Call it `A`, with `cleanup_receipt IS NOT NULL`.
   The `operations` row `A.cleanup_operation_id` has action `machine.checkpoint.delete`,
   status `succeeded` and project `o.ProjectID`.
5. **The receipt.** `A.cleanup_command` decodes strictly to `c` and `A.cleanup_receipt`
   to `z`. Then:
   - `z.ValidFor(c)` holds;
   - `c.OperationID = A.cleanup_operation_id`, `c.MachineID = m.id` and `c.NodeID` is
     this node;
   - `c.NodeGenerationSHA256` is the old generation;
   - `c.DiskOwnerOperationID = o.OwnerOperationID` and `c.ProfileSHA256 =
     o.ProfileSHA256`;
   - there is no cold field.
6. **Current operation.** `m.current_operation_id = checkpointCleanupCurrentOperation(c)`
   (F5). The retryable variant failed this rule (F6) until CD0:
   [#918](https://github.com/Shapehost/shapebox/pull/918)
   ([CKP-112](../security/findings-register.md#ckp-112)) binds the completion through
   the anchor with `checkpointCleanupMachineCommand(A, c)`. For the retryable variant
   that is the anchor's failed attempt; for every other variant it equals
   `checkpointCleanupCurrentOperation(c)`. So CD1 states rule 6 with
   `checkpointCleanupMachineCommand(A, c)`, and the retryable variant passes it.
   The refusal is `checkpoint_deletion_pending`, which fails closed.
7. **Every checkpoint row closed.** Every `machine_checkpoints` row of `m` is
   `retired`, and every `machine_checkpoint_reservations` row is released. The pins of
   `c` are exactly the rows with a suspend receipt, each with the suspend receipt's
   manifest digest. A pin's `release_receipt` is either the canonical `z` or the pin's
   own valid collect receipt (F4). If `c.Abort != nil`, then `A.abort_receipt` equals
   `c.Abort` (`sameCheckpointJSON`). If `c.Abort == nil`, no row of `m` has an
   `abort_receipt` (the writer's authority check already refuses that state, F9).
8. **Start command.** `loadCommand(node, c.StartOperationID)` names `m`, hashes to
   `c.StartCommandSHA256`, is on the old generation and has no `ColdOrigin`.
   `c.StartOperationID` is `O` or has `DiskOwnerOperationID = O`. The existing
   incarnation loop (`reboot_ownership.go:188-217`) still covers every route.
9. **Graph binding.** `fleet/<O>/checkpoint-deletions/completed.json` is a `result`
   node owned by `O` with `ContentSHA256 = sha256(json.Marshal(z))`. `intent.json` is an
   `intent` node with `ContentSHA256 = c.SHA256()`. No `persistent-deletions` or
   `ordinary-resume-cleanups` node exists for `O`.
10. **D2 composition.** `rebootDeletedOwnerFamilies` (F16) runs unchanged for `m`.

The existing per-machine rule (`reboot_ownership.go:255`) and the manifest loop
(`:268-291`) still apply. The manifest loop is what makes every checkpoint row's
manifest appear in the graph, and every graph manifest appear in a row.

**Digest choice (recommended).** Compare the canonical re-encoding of the jsonb receipt,
exactly as D1 does (F14). No new column is needed, because the CP stored
`json.Marshal(input)` (`internal/machines/checkpoint_cleanup.go:323`, `:369`). The CD1 cross-package test
(§7) must prove that `json.Marshal(decode(jsonb))` is byte-equal to the helper file for
every variant, including the abort with integrity evidence and the version 2 disposals.
If any variant does not round-trip, add a `cleanup_receipt_sha256 bytea` column in the
CD1 migration and backfill no row: rows without it refuse.

```go
type RebootCheckpointDeletedOwnerBinding struct {
    OwnerOperationID   string `json:"owner_operation_id"`
    CleanupOperationID string `json:"cleanup_operation_id"` // machine_checkpoints.cleanup_operation_id
    CheckpointID       string `json:"checkpoint_id"`        // the anchor A
    StartOperationID   string `json:"start_operation_id"`
    CommandSHA256      string `json:"command_sha256"`       // c.SHA256() = intent.json digest
    ResultSHA256       string `json:"result_sha256"`        // sha256(json.Marshal(z)) = completed.json digest
}
// RebootOwnershipClosure gains:
CheckpointDeleted []RebootCheckpointDeletedOwnerClosure `json:"checkpoint_deleted,omitempty"`
```

The field is `omitempty` and keeps the closure version, as `Deleted` did. An older CP
never registers this owner. `validateRebootClosureProgress` compares it byte for byte,
like `Cleaned` and `Deleted`.

### 4.2 Dispatch

| Owner state | Rule |
|---|---|
| held | as today. Holding `checkpoint-deletions` nodes refuses `checkpoint_deletion_pending` (host complete, CP not) |
| unheld, `persistent-deletions` nodes only | `rebootDeletedOwner` (D1), unchanged. It still refuses any checkpoint row |
| unheld, `checkpoint-deletions` nodes only | `rebootCheckpointDeletedOwner` |
| unheld, `ordinary-resume-cleanups` nodes only | `rebootCleanedOwner`, unchanged |
| unheld, more than one of these, or none | refuse |

CP refusals use the D1 type `RebootDeletedOwnerRefusal` (409):
`checkpoint_deletion_pending`, `checkpoint_deletion_receipt_mismatch` (rules 4–9),
`checkpoint_deleted_owner_scope` (rule 3, a cold row, a second authority), and the
existing `deleted_owner_collected` and `deleted_owner_generation`.

### 4.3 Locks and immutability

- **Lock order.** After the node's held machines, read the machine and its reservation
  `FOR SHARE`. Then read every `machine_checkpoints` row of `m` `FOR SHARE ORDER BY id`,
  their reservation rows, and the cleanup operation row. Every writer of these rows locks
  the machine `FOR UPDATE` first (F17). A completed anchor sees only replays.
- **Immutability (migration in CD1; its number is the next free one at merge time).** Once `cleanup_receipt IS NOT NULL`, refuse:
  - any UPDATE of `cleanup_operation_id`, `cleanup_command`, `cleanup_receipt`,
    `abort_receipt`, `suspend_receipt` or `state`;
  - DELETE of the row;
  - TRUNCATE of `machine_checkpoints`.

  Also refuse an UPDATE or DELETE of a released `machine_checkpoint_reservations` row of
  that machine. Use 0086's pattern: row triggers with their own function and constraint
  name, and a statement-level TRUNCATE trigger with its own function that raises the
  shared `retained_history_truncate` constraint, so the 0082 guard count is unchanged. No current writer updates a completed
  anchor (`grep` shows the only `cleanup_receipt=` write at `internal/machines/checkpoint_cleanup.go:369`).
  So no product path changes.
- **No fence migration.** As in D1, the deleted machine is never reboot-fenced (F3). Its
  rows are protected by the locks, the immutability triggers and the re-check at
  collection admission.

## 5. Storage-only collection (CD2)

- **Command.** A version 2 collection command gets a `CheckpointDeletedOwner` variant,
  with empty reservations, beside `DeletedOwner`.
- **Migration** (the next free number at merge time). `machine_reboot_collections` gets a
  `checkpoint_cleanup_operation_id text UNIQUE REFERENCES
  machine_checkpoints(cleanup_operation_id)` column. The one-authority CHECK grows to
  four columns. A `BEFORE INSERT` trigger in 0086's shape requires:
  - the anchor's receipt is set, and the machine is deleted and released on that node;
  - the machine was never fenced or reboot-released, and has no `machine_deletions` row.
- **Execution.** Admission, every grant and completion re-run §4.1 `FOR UPDATE`
  (D1's `rebootDeletedCollectionPreconditions` shape). The host removes `fleet/<O>/` as
  storage only. Its crash midpoints are D1's (deleted-owner design §3.5).
- **Collection refusal.** Refuse if any other route or command on the CP or the host
  names `O` as a cold origin. v1 excludes cold variants, so no such reference can exist.
  The check guards a future cold slice (F7).

## 6. Crash windows

| Window | Host | CP | Outcome |
|---|---|---|---|
| CP admitted the delete (`cleaning`), no host write yet | no `checkpoint-deletions` | held, anchor `cleaning` | ordinary held owner. Registration as today; retirement refuses `cleaning` (busy). Not this class |
| mkdir done, no intent | empty directory | held | `unfinished_checkpoint_deletion` |
| intent written, pins partly retired or collected, captures or runtimes partly removed | intent alone, storage partial | held | `unfinished_checkpoint_deletion` |
| everything removed, `completed.json` not written | intent alone, storage absent | held | `unfinished_checkpoint_deletion` |
| `completed.json` written, `CompleteCheckpointCleanup` not committed | complete | held, `cleaning` | host accepts. CP refuses `checkpoint_deletion_pending` |
| completion committed | complete | deleted, anchor receipt set | accepted |
| a pin completes between the host capture and registration | n/a | anchor already completed (immutable) | no change possible. Before completion the owner is held, so the class does not apply |

**Completing an interrupted delete after a reboot.** The grant is bound to the
command's old generation (F18), so the delete is not lost when the node changes
generation. The helper replays the delete from its intent (`internal/hostruntime/checkpoint_cleanup_manager.go:315-324`, `:287-292`), and
`LookupCheckpointCleanup` returns the completed result without the profile lock. The
replay holds the profile lock, which is refused once `recoveryAdmissionFence` is set.
**Runbook rule, as D1: complete every pending checkpoint delete before you register the
root.** This design adds no host-only completion path. CD1 must prove the replay with a
crash row at each window above, in which the node reports a new generation.

## 7. Tests that would prove it

### 7.1 Lab probe for F6 (this note, `dsgn102-retryable2`)

**Confirmed.** The probe ran `TestResumeDisposalProvenanceAndExactlyOnceAccounting`
(PG 16, `-tags integration`) on base `160d0404`, with one added log line that is not
committed. After the terminal cleanup and its replay, the line reported
`desired=deleted observed=suspended`. The machine's current operation was the failed
resume attempt, not the command's start, and `released_at` and `compute_released_at`
were set while `disk_released_at` was not. So a retryable-variant checkpoint delete
leaves a released machine that is not `observed_state='deleted'`. The test still
passes, because it asserts storage only. CD0 (§8) fixes this as separate work. Until
that lands, rule 6 refuses the owner `checkpoint_deletion_pending`.

### 7.2 Host (`internal/hostruntime`, real writer)

- **Accepted closures**, each built by the real `CleanupCheckpoint`:
  - plain: suspended, and stopped after a resume;
  - recovery (`recovery_required` exit);
  - aborted, with the incompatible pre-claim abort;
  - aborted, with the **D1 integrity abort**, which uses real `RetireDamaged` and
    `CollectDamaged`. This is the CKP-102 case;
  - retryable, with version 2 disposals;
  - a pin a typed collect collected earlier;
  - with `guest-files` (intent ended by a suspend source exit) and `exec-retirement`;
  - a restricted resume with its `checkpoint-network` journal.

  Each test asserts that every inode, mode, ctime and byte under the root is unchanged,
  that a read-only replay is identical, and the digests of §3.1.
- **Refusals:** every row of §3.5, including the integrity receipt moved to a non-abort
  pin, the abort evidence differing from the #675-bound evidence, a disposal-chain
  integrity receipt, both authorities, and each cold variant keeping its Q6 reason.
- **Crash rows:** seam-driven midpoints of `CleanupCheckpoint` (after the mkdir, after
  the intent, after each pin's retire and collect, after the capture, backing and
  runtime removals, a torn `completed.json`). Each gives its §6 reason. Each replay on a
  new generation completes before the fence and refuses after it.
- **Audit and graph:** `TestRebootInventoryFamilyAuditCoversWriters` maps
  `checkpoint-deletions` to the new adapter. A root without the family keeps a
  byte-identical graph.

### 7.3 Control plane (PG, `-tags integration`)

- **Acceptance per variant** through the real `DeleteCheckpointMachine`,
  `AuthorizeCheckpointCleanup` and `CompleteCheckpointCleanup` path. A
  **cross-package digest test** shows that the helper's `completed.json` bytes equal the
  CP's canonical re-encoding, for every variant of §7.2.
- **Refusals:**
  - host complete, CP pending;
  - the receipt digest, command, node, generation, profile or disk owner differs;
  - a second anchor;
  - an unretired row or an unreleased checkpoint hold;
  - an anchor abort receipt different from `c.Abort`;
  - a cold row;
  - `observed_state <> 'deleted'` (F6);
  - the operation not `succeeded`;
  - an open file outcome or an unacknowledged exec retirement (D2);
  - a `machine_deletions` or ordinary cleanup row forced in by SQL.
- **Immutability:** each listed UPDATE, the DELETE and the TRUNCATE refuse with the
  named constraint.
- **Locks:** registration blocks on a concurrent writer that holds the machine
  `FOR UPDATE`, and it never deadlocks with the replay of `CompleteCheckpointCleanup`.
- **Collection:** the authority trigger, re-checks at admission, grant and completion,
  and nothing released (CD2). Add an I/O-fault matrix sequence
  `reboot-collection-checkpoint-deleted` beside `reboot-collection-deleted`.

### 7.4 Mutations (each must be killed by a named test)

- **Host:**
  - the reader choice per pin;
  - the integrity pin check;
  - the abort-evidence equality;
  - each absence rule of §3.2;
  - the allowlist entries;
  - the guest-file end rule (stop or source exit);
  - the authority-match call;
  - canonical bytes.
- **CP:**
  - rules 1–10 of §4.1 one at a time;
  - `FOR SHARE` dropped;
  - each trigger column;
  - the dispatch exclusivity rows of §4.2.

## 8. Slices

| Slice | Content | Gate |
|---|---|---|
| CD0 | Fix F6, so that a retryable-variant checkpoint delete leaves `observed_state='deleted'`. This is separate work, already in progress when this note was reviewed; this note does not specify the fix and only depends on its result. Done in [#918](https://github.com/Shapehost/shapebox/pull/918) (CKP-112, rule 6 above) | §7.1 result |
| CD1 | Registration: host adapter (§3), the restored `ValidateDamagedCollectionSnapshot`, the CP class (§4), the closure field, the immutability migration, typed reasons, and the tests of §7.2–7.3 | #874 merged (it reuses D2's composition and allowlist) |
| CD2 | Storage-only collection (§5) and its migration, executor variant and matrix sequence | CD1, and §9 Q1 for the abort-evidence owner |
| CD3 | Docs: reader doc rows, register rows CKP-102 (remainder 2), CKP-06, CKP-07 (new trigger), and `docs/operator/upgrade.md` (upgrade the CP first, as for D1 and D2) | with CD1 and CD2 |

CD1 can ship without CD2. The owner then registers but stays uncollectable, which fails
closed. **Upgrade order:** a host with CD1 against an older CP fails closed. The unheld
owner reaches `rebootCleanedOwner` and is refused.

## 9. Questions

**For the human owner:**

1. **Q1. On-host integrity evidence at collection.** For an owner deleted after a D1
   integrity abort, collection removes the host's abort records, the integrity-marked
   collection receipt and its provenance. These are the host-side evidence of a detected
   checkpoint integrity failure. The CP keeps the abort receipt and the integrity-marked
   cleanup receipt, immutable after CD1. The options:
   - **(a) Collect** such an owner like any other checkpoint-deleted owner. The CP rows
     are then the only retained evidence.
   - **(b) Keep it uncollected.** The owner registers but CD2 refuses to collect it, so
     its directory stays on the host until a separate forensic export exists.

   **Recommendation (this note): (a).** The CP copy is immutable, and a forensic export is
   a separate feature. This gates only CD2 for that kind of owner. The registration (CD1)
   needs no answer.

   **Decided 2026-12-05 (owner, decisions-brief batch C and its follow-up): (a).** A
   D1-integrity-abort owner is collected like any checkpoint-deleted owner; the CP's
   immutable abort and cleanup receipts (migration 0098) are the retained evidence. CD2
   is not gated on Q1.
2. **CKP-38 decision A (existing).** It applies here unchanged. The class never reads
   `disk_released_at`, which stays NULL for these variants (F5), so the class holds under
   either answer.

**Design choices this note recommends (design review, not the owner):**

- canonical re-encoding instead of a new digest column (§4.1), with the fallback stated;
- v1 scope without cold, transition, ordinary-cleanup or restore-marker history (§2);
- widening #874's guest-file rule to a suspend source exit (§3.4);
- immutability of the completed anchor and of the released holds, with no fence
  migration (§4.3);
- one reader per pin, chosen by the command (§3.3);
- relying on CD0 (separate work) for the retryable variant, with rule 6 failing closed until it lands;
- the slice split CD1 / CD2.

## 10. Implementation (CD1 and CD2, version 1)

Implemented in [#999](https://github.com/Shapehost/shapebox/pull/999) with migration `0098_reboot_checkpoint_deleted_owner.sql`. Where it
differs from §2–§5 it is narrower, and every excluded shape fails closed with a typed
reason:

- **Host adapter** (`internal/hostruntime/reboot_inventory_checkpoint_deletions_linux.go`).
  §3.1 as written, with the writer's own `checkpointCleanupAuthorityMatches` applied to a
  projection of the inventoried suspends, resumes and abort. §3.2 is stricter: the
  owner's `persistent-disks`, `checkpoint-captures` and every payload directory under
  `checkpoint-artifacts` must be empty. §3.3 reads each pin with the reader its command
  assigns: `checkpoint.ValidateDamagedCollectionSnapshot` (restored from `01f6f17d`) for
  the pin the command's own abort names with D1 evidence, which must equal the evidence
  the #675 abort closure bound; `ValidateCollectionSnapshot` with a version 1, unmarked
  receipt for every other pin; a pin a typed collect collected stays that adapter's. The
  capture plan of every pin and the backing plan of every resumed runtime in
  `checkpoint-cleanup-files` are required and bound. Typed reasons:
  `unfinished_checkpoint_deletion`, `checkpoint_deletion_record`,
  `checkpoint_deleted_owner_storage_remains`, `checkpoint_deleted_owner_history`.
  `checkpoint_cleanup_history` is retired.
- **Version 1 family scope (narrower than §3.4).** Allowed beside the delete: D1's list
  with `guest-files` and `exec-retirement` (#874's composition unchanged, so a guest file
  intent must still name a start with a **stop record**; the widening to a suspend source
  exit of §3.4 is not implemented), and `persistent-checkpoints` (only suspend, resume,
  resume-exit and abort phases), `checkpoint-artifacts`, `checkpoint-captures` (empty),
  `checkpoint-cleanup-files`, `checkpoint-collections`. Refused as
  `checkpoint_deleted_owner_history`: the resume retirement group (so the retryable
  variant with version 2 resume disposals), the ordinary resume families,
  `checkpoint-network`, settled suspend records and the owner-root restore and import
  markers. A resumed runtime whose exit no later suspend ended (the recovery variant, and
  a machine stopped after a resume) has no exact successor and still refuses (the
  existing resume-exit rule). These are follow-ups.
- **CP class** (`internal/machines/reboot_checkpoint_deleted_owner.go`): §4.1 rules 1–10
  and §4.2 dispatch as written, with the canonical re-encoding of the strictly decoded
  jsonb command and receipt (no digest column). Rule 7 requires every checkpoint row
  `retired`, so a settled suspend row beside a checkpoint delete refuses
  `checkpoint_deleted_owner_scope`. The class refuses the shapes the host adapter
  leaves out of version 1 with the same reason: a version 2 command (resume disposals,
  the retryable variant), and a delete start or completed resume whose runtime no
  pinned suspend ended (a machine stopped after a resume, the recovery variant), so
  the CP accepts exactly the host's shapes (review of #999). Refusals: `checkpoint_deletion_pending`,
  `checkpoint_deletion_receipt_mismatch`, `checkpoint_deleted_owner_scope`, plus the D1
  reasons it shares.
- **Immutability (§4.3)**: once the anchor's `cleanup_receipt` is set, the anchor's
  bound columns, every pinned row's `state`, `suspend_receipt` and machine, the rows
  themselves and their released holds refuse UPDATE and DELETE
  (`machine_checkpoint_cleanup_history`, `machine_checkpoint_cleanup_release_history`);
  both tables refuse TRUNCATE (`retained_history_truncate`, own function).
- **CD2 (§5)**: the version 2 `CheckpointDeletedOwner` collection variant, the
  `checkpoint_cleanup_operation_id` authority column with the four-column one-authority
  CHECK and the `reboot_checkpoint_deleted_collection_authority` trigger, and admission,
  grant and completion re-running the class `FOR UPDATE`. It releases nothing.
  The `reboot-collection-checkpoint-deleted` sequence runs the power-loss and
  I/O matrices on a completed D1 integrity abort and checkpoint delete. See
  the [operator upgrade order](../operator/upgrade.md) for migration 0098.
- **Lock order (§7.3)** is exercised by
  `TestRebootRegistrationCheckpointDeletedOwnerLockOrderWithCleanupReplay`. It
  blocks a real cleanup replay on the anchor, observes the registration ownership
  reader waiting on the replay's machine lock, then releases the anchor. Both must
  finish and the reader must return the original cleanup binding.
- **Interrupted delete (§7.2)** is covered in part by
  `TestRebootInventoryCheckpointDeletionInterruptedCreates`. It
  interrupts the D1 writer immediately before and after each journal file creation.
  Inventory refuses all four states as `unfinished_checkpoint_deletion`. Exact
  manager replay completes when creation never happened. An existing empty record
  still requires recovery.

### Same-boot deletion midpoints on 14 December 2026

The [midpoint test](../../internal/hostruntime/reboot_inventory_checkpoint_midpoints_linux_test.go)
uses the manager's durability hook to return an error at a chosen operation.
A fresh manager replays the same command under the original generation.

| Fixture | Points observed |
| --- | --- |
| D1 integrity abort | After the intent directory sync, after retirement, after collection, after unlinking each of the four capture files, after removing the capture directory and after removing the source runtime directory |
| Two pins after a warm resume and a second suspend | After each pin collection, after unlinking each resumed backing file and after removing the resumed runtime directory |

The store has its own internal hook. To construct the D1 retirement midpoint,
the test stops the manager after the intent sync and calls `RetireDamaged`
under the owner lock. The collection cases stop just before creation of the
corresponding capture removal plan. They check which pins have collection
receipts and validate each receipt against its integrity evidence.

In all 14 cases the completion file was absent. Inventory reported
`unfinished_checkpoint_deletion` without changing the protected tree.
Exact replay completed, inventory accepted the deletion binding and another
replay returned the same receipt digest. The Linux arm64 run used an
isolated container and synthetic files. Interruption inside store operations,
physical power loss, generation changes and replay across the root fence
remain outside this test.

### Collection fault matrix on 14 December 2026

At `edc5e03d4` the isolated Linux ARM64 run exercised
`reboot-collection-checkpoint-deleted` after a D1 integrity abort and
completed checkpoint deletion. The baseline covered 73 operations at 70
points and 844 modeled power-loss states without a violation. The
[full matrix](../../internal/hostruntime/durable_transfer_fault_linux_test.go)
injected 228 faults and evaluated 216,605 modeled states. Every injection
was reached. None failed, required a retry that failed closed or was
classified as tolerated. These are modeled storage outcomes on a running
kernel. They cannot establish actual power-loss durability.

With Go 1.27.3 in the [hostruntime test environment](../testing/hostruntime-test-environment.md)
run the complete sequence without sampling.

```sh
SHAPEBOX_HJ_SEQUENCES=reboot-collection-checkpoint-deleted SHAPEBOX_HJ_STRIDE=1 \
  go test -count=1 -v -timeout=15m \
  -run '^TestHostruntimeTransfer(PowerLoss|IOErrorInjection)AtEveryDurableBoundary$' \
  ./internal/hostruntime
```

At the same revision the cleanup replay and registration lock test passed
twice under the race detector against disposable PostgreSQL 16.16. It
exercises the ownership reader inside a transaction. The follow-up Linux
run at `dd9d3d9cf` added all fourteen same-boot midpoints and repeated the
four interrupted journal creations, completed collection and cold marker
checks. The cold fixtures used byte copies. Installed reboot and recovery
across a new fence remain open.
