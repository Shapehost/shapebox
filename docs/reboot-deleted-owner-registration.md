# Reboot registration of deleted owners (design)

**Status:** implemented in #821 (slice D1 of
[reboot-inventory-remaining-families.md](design/reboot-inventory-remaining-families.md)).
The CP half, the migration and the helper half ship in one PR. The migration is
**0086**, not 0069 (§3.4), because 0069–0085 were taken first. The readings that
implementation records are in the remaining-families design's D1 status. In short:
the §2.4 allowlist is used exactly as written, so the later `guest-files` and
`exec-retirement` families refused beside a completed delete. Slice D2 admits
both, composed with the delete from their writers (the remaining-families
design's D2 status and the reader's
[D2 section](reboot-inventory-reader.md#deleted-owners-with-guest-file-and-exec-retention-history-ckp-06-d2-2026-11-30)). The design closes
[CKP-99](security/findings-register.md#ckp-99) and asks for the
[CKP-38](security/findings-register.md#ckp-38) decision (§4), which is still open. The
class never reads `disk_released_at`, so it holds under either answer.

Unpinned citations name current lines. A citation written `path:N` at `<commit>` names that commit:
`8973baa7` (`codex/network-retention-integration`, the design base) or, where marked **#598**, PR #598's head `56527ce1`
(`t3/reboot-persistent-shutdown-deletions`, not merged at the time of writing). The bare
`:N` lines in §1.1's delete order are `internal/hostruntime/persistent_delete.go` at `8973baa7`.
Paths without a directory are in `internal/hostruntime/`.

Inputs: #598 and its report
[reboot-inventory-shutdown-deletions-2026-11-23.md](reports/reboot-inventory-shutdown-deletions-2026-11-23.md)
(on the #598 branch), migration 0067 and #437 (cleaned owners, the closest
precedent), #413/#424/#445 (inventory families),
[multi-generation-reboot-contract.md](design/multi-generation-reboot-contract.md),
[fleet-route-retention.md](fleet-route-retention.md) and
[tenant-network-pool-retention.md](tenant-network-pool-retention.md).

## Summary

- **Problem.** A completed machine delete leaves the owner directory
  `fleet/<owner>/` on the host, with `persistent-deletions/<head>.{intent,receipt}.json`.
  The CP has released the reservation. From #598 until D1 (#821) the reboot inventory refused the
  family by name (`deleted_owner_history`, **#598** `reboot_inventory_linux.go:104` at `56527ce1`); D1 accepts it (`internal/hostruntime/reboot_inventory_linux.go:507`).
  Before #598 it refused it as `unsupported_family`. Even if the host accepted it, the CP
  would refuse: `validateRebootOwnership` sends every unreserved owner to
  `rebootCleanedOwner` (`internal/machines/reboot_ownership.go:114-126` at `8973baa7`), and that requires
  an accepted ordinary cleanup. So **any root with a deleted machine cannot be
  registered**. Its deleted owners hold UIDs, `fleet/` entries and inventory budget until
  collected (fleet-route-retention §7: about 680 deleted machines).
- **Proposal.** Add a third owner class next to *held* and *cleaned*: **deleted**.
  - **Host:** the inventory accepts `persistent-deletions` only as the exact closure of
    one completed `PersistentManager.Delete` (§1). Anything partial refuses with a
    typed reason.
  - **CP:** `rebootDeletedOwner` accepts the owner only against a completed
    `machine_deletions` row on this node and old generation. The row's `receipt_sha256`
    must equal the raw digest of the host receipt (§2). The closure gains
    `deleted` (omitempty), like 0067's `cleaned`.
  - **Collection:** a storage-only variant of the version 2 collection command,
    `DeletedOwner`, with empty reservations. It releases nothing (§3).
- **CKP-38.** The class does not read `disk_released_at` at all, so it works whichever
  meaning the user picks. **Recommendation: option 1.** For a machine deleted by
  `machine.delete`, the completed `machine_deletions` receipt *is* the storage
  release, and `disk_released_at` stays NULL as written. **This is an accounting
  decision for the user** (§4).
- **Scope.** Single generation only. Deleted owners whose CP or host history
  includes checkpoints, transitions, resumes, cleanups, cold recovery or
  owner-loss recovery stay refused (`deleted_owner_history`). Nothing here touches
  Q1–Q11 or step 6's `checkpoint-transition-deletions` (§8).
- **Pool and route retention.** These cannot share one pass with collection: the
  prunes refuse while the recovery fence is held, and collection runs only under it.
  Instead, #592's prune should treat a deleted owner's allocations as victims
  without its per-owner and per-node keep rules (rules 2 and 3), so that the
  collection, which refuses shared pool records, can remove the owner (§6).

### Decisions this design asks for

| # | Decision | Whose | Recommendation |
|---|---|---|---|
| A | What "storage released" means for a deleted machine (CKP-38) | **User**: accounting semantics; CKP-38 already asks for human confirmation | Option 1 (§4) |
| B | v1 scope: refuse deleted owners with any checkpoint-family history | design review | Refuse; extend later with its own adapter (§2.4) |
| C | #592 keep rules 2 and 3 do not apply to a deleted owner's allocations | #592 implementation review | Yes (§6.2) |

Only A changes what an existing accounting column means. B and C narrow or order
work. None widens what an authority path accepts beyond §2.

## 1. Host-side shape of a completed delete

### 1.1 Writer

The only writer is `PersistentManager.deleteLocked` (`persistent_delete.go:39-201`).
It is reached through `PersistentFleet.Delete` (`fleet.go:649-669`), and through
`DeleteRetainedStopped` for a typed retained peer (`retained_peer_linux.go:121-138`).
The workspace is the owner directory `fleet/<O>/` (`fleet_journal.go:256`). The call is keyed by
the machine's **current** operation `H` (the *head*). The CP passes
`machine_deletions.create_operation_id`, which is `machines.current_operation_id` at
delete time (`internal/machines/deletion.go:163`). `H == O` only when the machine was
never restarted. **The #598 report's sketch says `create_operation_id` equals the
owner. That is wrong for restarted machines. The CP rule below binds `H`, not `O`.**

Order, with every durable step through the seam (`durable_persistent_delete_seam_linux_test.go`):

1. Preconditions: no lifecycle fence or pending guest exec (`:36-41`). `H` is not the
   live session (`:52-57`). The profile lock is held. `history[H]` is `stopped` with
   `ValidObservation()` and the same command and profile (`:65-78`). `M = lineage.members(H)`
   (`:79-86`). Every member is stopped, valid and of this profile. Every linked member's
   lineage record is launched and retired, and its predecessor is already absent
   (`:87-102`).
2. `mkdir fleet/<O>/persistent-deletions` (0700), fsync `fleet/<O>`. The directory must
   be a root-owned 0700 directory (`:103-117`).
3. Build the receipt `R = DeleteReceipt{1, "persistent_linux_delete", H, cmd(H), deleteID,
   profile, DeletedAt=now, true, true}` (`:118`).
   - If `H.intent.json` exists: decode it. It must be valid, name `H`, and match
     command, delete ID and profile. Then `R` = the saved intent, so `DeletedAt` is fixed
     at first write (`:119-129`).
   - Otherwise a receipt must not exist, every member's cgroups and netns must be
     absent, and the intent is written with `writeExclusive` (`:130-139`).
4. fsync the directory (`:145`).
5. If `H.receipt.json` exists, it must equal `R`. Every member must be absent. fsync, then
   return (idempotent replay, `:148-162`).
6. Otherwise remove every member's `persistent-disks/<m>` tree (`removePersistentChain`,
   `persistent_delete_linux.go:141-182`). Then prove them absent and write
   `H.receipt.json` with `writeExclusive` (`persistent_delete.go:166-178` at `8973baa7`).

`writeExclusive` writes `json.Marshal(R)`, fsyncs the file, then fsyncs the directory
before returning (`internal/hostruntime/journal.go:225-260`). A failed write or data fsync truncates or
unlinks the record (#453 D4). So when the CP sees a receipt, its bytes are
durable on the host. `CompleteDelete` hashes `json.Marshal(r)` of the same struct
(`internal/machines/deletion.go:255-256`). `DeleteReceipt` has not changed since
`1b46c1ef` (#34), so **the CP's `receipt_sha256` equals the SHA-256 of the host file's
bytes**. Intent and receipt are byte-equal by construction.

### 1.2 The completed shape (what the inventory accepts)

Let `O` be the owner, `H` the head, `M = members(H)` recomputed by the inventory with
the writer's own rule (`readRestartLineage` + `members`) from the inventoried lineage
records.

| Path under `fleet/<O>/` | Required |
|---|---|
| `persistent-deletions/` | directory, UID 0, mode 0700, exactly two entries |
| `persistent-deletions/H.intent.json` | regular, UID 0, 0600, one link, ≤ 64 KiB, strict decode of `DeleteReceipt`, `Valid()`, `OriginalOperationID == H` |
| `persistent-deletions/H.receipt.json` | same checks, and **bytes equal** to the intent |
| receipt fields | `CommandSHA256 == routes[H].CommandSHA256`; `ProfileSHA256 == owner.ProfileSHA256`; `DeleteOperationID` matches the operation pattern and is not `O`, `H` or any route of the root |
| `persistent/<m>.stopped.json` for every `m ∈ M` | already validated by the `persistent` adapter. `State == stopped`, `ValidObservation()`, and command equal to the route's. `DeletedAt ≥ StoppedAt` for `H` (the CP's rule, `internal/machines/deletion.go:330`) |
| `persistent-disks/<p>` for every prepared `p` of `O` | **absent**, members and non-members alike. `persistent-disks/` itself may be absent or an empty directory with its existing ownership rule |
| every route of `O` | already accepted by the existing adapters. The head route `fleet/H.json` has `Owner == O` |
| everything else in `fleet/<O>/` | only families in the v1 allowlist (§2.4); each still passes its own adapter |

**Graph nodes.** The intent becomes an `intent` node owned by `O`, with a
`command_parent` edge to `routePath(H)`. That is `fleet/H.json` today, and a
retired copy after fleet route retention (fleet-route-retention R13). The
receipt becomes a `result` node owned by `O`, with a `command_parent` edge to
the intent. Both kinds already exist (`internal/hostruntime/reboot_retirement.go:130-131`). No
new node or edge kind is needed.

**Prepared-runtime rule.** The existing prepared loop
(**#598** `reboot_inventory_linux.go:670-700` at `56527ce1`, the `retired` line is `:686` at `56527ce1`) adds `deleted.removed(id)` to the
`retired` disjunction. That makes the existing absence checks for files and
directories apply. This is the same hook #437 added for `cleaned.removed(id)`.
A deleted owner's retained jailer PID file is inside the removed tree, so it is absent too.

The adapter adds no claim beyond the writer's. It does not infer that cgroups or netns
are absent: they died with the old boot, and the collection result already asserts
`RuntimeAbsent` for the new boot (`internal/hostruntime/reboot_collection.go:704`).

### 1.3 Interrupted and substituted states (all refuse)

New typed reasons, as constants beside `RecoveryRefusalDeletedOwnerHistory`
(**#598** `reboot_inventory.go:31-39` at `56527ce1`):

| State | How it arises | Reason |
|---|---|---|
| `persistent-deletions/` empty | crash after step 2 | `unfinished_deletion` |
| intent only, any member tree present or absent | crash or error in steps 3–6 | `unfinished_deletion` |
| intent empty (poisoned) or torn | failed write or fsync (#453 D4) | `unfinished_deletion` |
| receipt without intent | no writer produces it | `deletion_record` |
| intent ≠ receipt, in bytes or in any field | substitution | `deletion_record` |
| more than one pair, or a pair for a non-head operation | no fleet writer produces it. `retainedCount` (`retainedCountAt`) tolerates several, but only for legacy non-fleet workspaces (`persistent_delete.go:210-291`) | `deletion_record` |
| unknown name, nested entry, wrong UID, mode or link count, > 64 KiB | substitution | `deletion_record` |
| receipt command, profile or owner ≠ the route's | substitution | `deletion_record` |
| any `persistent-disks/<p>` entry of `O` remains | crash in step 6 before the receipt, or substitution | `deleted_owner_storage_remains` |
| a member is not `stopped`, or is missing | substitution | existing `persistent` / lineage failures, or `deletion_record` |
| completed pair, plus any family outside the v1 allowlist (§2.4) | deleted after checkpoint, transition, resume, cleanup, cold or recovery history | `deleted_owner_history` (the #598 name keeps its meaning: "blocked by a deleted owner we do not register") |
| completed pair **and** ordinary-cleanup records | both authorities claimed | `deletion_record` |

**CP-pending, host-complete** (the receipt is durable, `CompleteDelete` never
committed) is accepted by the host but refused by the CP. Its reservation is still
held and `machine_deletions.completed_at IS NULL`, so the existing busy query refuses
it (`reboot_ownership.go:255`). §2.3 adds a typed reason. The ordinary delete path finishes it:
`deleteLocked` step 5 replays the saved receipt without touching storage. But this
works only while the root is not yet fenced (`persistentProfileLock` →
`recoveryAdmissionFence`, `reboot_retirement_authority.go:136-153`). **Runbook rule:
complete every pending CP delete before registering a root.** This design adds no
host-only completion path.

## 2. CP-side class: deleted owner

### 2.1 What proves the owner was deleted

The authority is the row `CompleteDelete` writes (`internal/machines/deletion.go:250-399`)
in one transaction:

- `machine_deletions`: `completed_at`, `receipt_sha256` (the raw receipt digest),
  `runtime_receipt` and `completion` are all set together. 0012's CHECKs enforce
  this (`migrations/0012_machine_deletion.sql:8`).
- `machines`: `observed_state = 'deleted'`. `desired_state` was already `'deleted'`.
  The delete operation is `succeeded`.
- `machine_reservations`: `released_at` and `compute_released_at` are set.
  `disk_released_at` is **untouched** (CKP-38).

`runtime_receipt` is `jsonb`, which reorders keys, so its bytes are never hashed.
Only the `receipt_sha256` bytea is compared.

### 2.2 `rebootDeletedOwner` (new, beside `rebootCleanedOwner`)

Inputs: registration, owner profile `o`, graph nodes. All rows are read `FOR SHARE`.
The owner is accepted only if every condition holds:

1. `machines m`: `m.id = o.MachineID`, `m.project_id = o.ProjectID`,
   `m.operation_id = o.OwnerOperationID`, `m.node_id = registration.NodeID`, and
   `desired_state = observed_state = 'deleted'`.
2. `machine_reservations r` of `m`: `r.node_id = registration.NodeID`, `released_at`
   and `compute_released_at` set, and `reboot_storage_release_receipt IS NULL`.
   **`disk_released_at` is not read** (§4).
3. `machine_deletions d` of `m`: `completed_at` set, `d.node_id = registration.NodeID`,
   and `d.create_operation_id = m.current_operation_id`. Call that `H`.
   - The `operations` row `d.operation_id` is `succeeded` with action `machine.delete`.
   - `runtime_receipt` decodes strictly to a `DeleteReceipt` with `Valid()`,
     `OriginalOperationID = H`, `DeleteOperationID = d.operation_id` and
     `CommandSHA256 = d.command_sha256`.
4. `loadCommand(node, H)`: `MachineID = m.id`, `SHA256() = d.command_sha256`, and
   `NodeGeneration = registration.OldGenerationSHA256`. Either `H = O`, or
   `DiskOwnerOperationID = O`.
5. The incarnation loop in `validateRebootOwnership` already requires every
   incarnation of `m` on the node to be on the old generation and routed to `O`
   (`reboot_ownership.go:187-241`). That covers every member of the chain.
6. No `machine_reboot_retirements` row for `m`. No `machine_reboot_collections` row
   for `m` with a result.
7. **v1 scope (decision B):** no `machine_checkpoints` row for `m`, and therefore no
   checkpoint hold, ordinary cleanup, transition lifecycle or resume attempt. Also no
   `machine_checkpoint_cold_recoveries` row (already refused at `:255`).
8. **Graph binding:**
   - the node at `fleet/<O>/persistent-deletions/<H>.receipt.json` is a `result` node,
     owned by `O`, with `ContentSHA256 = hex(d.receipt_sha256)`;
   - the node at `…/<H>.intent.json` is an `intent` node with the same digest;
   - the root graph contains no node under `fleet/<O>/ordinary-resume-cleanups/`.

The existing per-machine check at `reboot_ownership.go:255` still applies. It covers
non-deleted disk snapshots of the machine, pending stops and deletions, open sessions,
and so on.

**Known blocker, kept.** A machine whose snapshot (`disk_snapshots.state <> 'deleted'`)
outlives the machine refuses the whole root. That rule predates this design and
applies to every class. Lifting it needs its own snapshot-provenance review.

Result:

```go
type RebootDeletedOwnerBinding struct {
    OwnerOperationID  string `json:"owner_operation_id"`
    HeadOperationID   string `json:"head_operation_id"`   // machine_deletions.create_operation_id
    DeleteOperationID string `json:"delete_operation_id"`
    CommandSHA256     string `json:"command_sha256"`      // head command
    ReceiptSHA256     string `json:"receipt_sha256"`      // hex(machine_deletions.receipt_sha256)
}
type RebootDeletedOwnerClosure struct {
    MachineID, ProjectID, NodeID string
    Binding RebootDeletedOwnerBinding
}
// RebootOwnershipClosure gains:
Deleted []RebootDeletedOwnerClosure `json:"deleted,omitempty"`
```

There is a single digest, unlike 0067's two. For a cleanup, the CP stores a typed result
(`ResultSHA256`) and separately binds the raw record (`RecordSHA256`). For a delete,
the CP's own stored digest is already the raw digest.

### 2.3 Dispatch and exclusivity in `validateRebootOwnership`

| Owner state | Rule |
|---|---|
| held (reservation row found) | as today. It must hold **no** `persistent-deletions` node and no cleanup node. A held owner with deletion records is the CP-pending case → `deletion_pending` |
| unheld, graph has a deletion node for `O` | `rebootDeletedOwner` only |
| unheld, graph has a cleanup node for `O` | `rebootCleanedOwner` only (unchanged) |
| unheld, both or neither | refuse |

`validateRebootClosureProgress` compares `Deleted` byte for byte, as it already does
for `Cleaned` (`:227-233`). A deleted owner makes no progress within a registration.
Retiring or collecting another machine on the root must not change it.

Typed CP refusals: today the CP returns a bare `ErrConflict` here, which loses the
host's diagnostic. Return a typed reason through the #464 pattern
(`RebootVersionRefusal`):

- `deletion_pending`;
- `deletion_receipt_mismatch`;
- `deleted_owner_scope` (rule 7);
- `deleted_owner_collected` (rule 6);
- `deleted_owner_generation` (rule 4 or 5);
- `deleted_owner_v3` (§8).

The HTTP mapping stays `409`.

### 2.4 v1 family allowlist for a deleted owner

Inventoried and allowed beside the completed pair:

- `persistent`
- `persistent-lineage`
- `persistent-ownership`
- `persistent-disks` (empty)
- `persistent-shutdown` (#598)
- `guest-exec` and `guest-exec-jobs` (terminal records only, per their adapters; CP 0066
  ends every job of a deleted machine)
- once they ship: `retired-routes` (fleet route retention) and `persistent-network-released`
  (#592)
- since CKP-06 D2: `guest-files` and `exec-retirement`, composed with the delete (the
  fence is exactly its committed state with its receipt; every guest file intent names a
  stopped start and precedes its stop), and on the CP side closed file outcomes and the
  acknowledged retirement row bound to the graph's committed state

Any other family (checkpoint, transition, resume, ordinary-resume, cleanup, cold,
recovery or restarts) refuses as `deleted_owner_history`. This is decision B. Such
owners do occur: a machine that once suspended and resumed, then was deleted, has
retired checkpoints. Registering them needs the delete closure composed with those
adapters' terminal closures and the CP's checkpoint rows, which is a separate review.
The retained-peer delete path already refuses any owner with a checkpoint projection
(`retained_peer_linux.go:56-58`), so its host shape is wholly inside v1. The CP side
still applies §2.2 items 4–5: a retained peer serves a *historical* generation
(`historicalGenerationAllowed`, `internal/localhelper/runtime_retained_peer.go:42`),
so its deleted owner registers only when that generation is the registration's
`OldGenerationSHA256`. Otherwise it refuses (`deleted_owner_generation`).

## 3. Storage-only collection variant

### 3.1 Command

The design extends **version 2** with a second variant, mirroring
`version3VariantValid`'s exactly-one rule (`internal/hostruntime/reboot_collection.go:369-389`):

```go
DeletedOwner *RebootDeletedOwnerBinding `json:"deleted_owner,omitempty"`
```

A version 2 command needs exactly one of `CleanedOwner` and `DeletedOwner`, plus:

- empty retirement fields;
- `Reservations.cleanedEmpty()`;
- `SelectedOwnerIDs == [Owner]`;
- `OperationID` not equal to `DeleteOperationID`, `HeadOperationID` or `OwnerOperationID`;
- `RebootDeletedOwnerBound(g, b)`, the graph check of §2.2 item 8.

Every other `ValidFor` rule is unchanged, including the owner-subgraph hash
(`:194-251`) and its refusal of shared-directory nodes such as pool records.

Version 3 commands never carry `DeletedOwner` (§8).

### 3.2 What is removed and what is kept

**Removed** (the same resource plan the version 2 executor already derives,
`expectedCollectionObjects`, `:439-472`):

- every graph node owned by `O`: all its families, including both deletion records;
- the owner directory, and every observed directory under it, including an empty
  `persistent-disks/`;
- every route `fleet/<op>.json` of `O`: the owner route, restart routes and the head
  route the receipt is keyed by.

**Kept:**

- every CP row: the machine stays `deleted`, and `machine_deletions` is unchanged and
  becomes immutable (§3.4);
- every reservation column: the collection releases nothing;
- root-level shared records. Pool records refuse the collection (§6.1). Qualification
  records are never owner nodes;
- other owners.

### 3.3 Receipts

- **Host:** the existing `RebootCollectionResult` (`internal/hostruntime/reboot_collection.go:674-707`).
  No new field is added, because the variant is bound through `CommandSHA256`.
- **CP:** `CompleteRebootCollection` gains a variant branch beside the cleaned branch
  (`internal/machines/reboot_collection.go:626-660`). It sets the collection result
  and marks the operation succeeded with `RebootStorageReleaseReceipt{Kind:
  "reboot_deleted_owner_collection", …}`. **No `machine_reservations` update**: under
  0063, `reboot_storage_release_receipt` requires `disk_released_at`
  (`migrations/0063_reboot_storage_collection.sql:78`), and there is nothing left to
  release.
- **Preconditions** at admission, before each grant and at completion
  (`rebootDeletedCollectionPreconditions`, modelled on `internal/machines/reboot_cleaned_owner.go:130-175`) re-run §2.2
  items 1–7 under `FOR UPDATE OF m`. They also require:
  - binding equality;
  - idle: `rebootCollectionBusy` with no exception. A delete leaves no pending
    operation, unlike the cleaned owner's failed resume;
  - no references.

### 3.4 Migration (one, next free number: `0069` at this base)

```sql
ALTER TABLE machine_reboot_collections ADD COLUMN deletion_operation_id text UNIQUE
  REFERENCES machine_deletions(operation_id);
ALTER TABLE machine_reboot_collections DROP CONSTRAINT machine_reboot_collections_one_authority;
ALTER TABLE machine_reboot_collections ADD CONSTRAINT machine_reboot_collections_one_authority
  CHECK(num_nonnulls(retirement_operation_id,cleanup_operation_id,deletion_operation_id)=1);
-- require_deleted_reboot_collection(): BEFORE INSERT; when deletion_operation_id IS NOT NULL
-- require: d.operation_id = NEW.deletion_operation_id, d.machine_id = NEW.machine_id,
-- d.node_id = NEW.node_id, d.completed_at IS NOT NULL, machine project = NEW.project_id,
-- machine desired/observed 'deleted', reservation released_at and compute_released_at
-- set and reboot_storage_release_receipt IS NULL, no machine_reboot_retirements row,
-- no machine_checkpoints row.
-- preserve_completed_machine_deletion(): BEFORE UPDATE OR DELETE on machine_deletions;
-- refuse when OLD.completed_at IS NOT NULL.
```

The immutability trigger is new. `machine_deletions` has only the reboot-fence trigger
today (`migrations/0047_reboot_retirement.sql:73`). Its only writer is
`CompleteDelete`'s single `UPDATE` (`internal/machines/deletion.go:391`), and the replay path never
updates. The trigger therefore changes no behaviour. It makes the bound receipt digest
as immutable as the 0063 collection rows that bind it.

Update `migrations/reboot_fence_completeness_integration_test.go:39-42` for the new
column.

**Number.** `0068` is the newest file at this base. No branch or open PR (#587, #591,
#596, #598, #600 at review time) adds a `0069` file. Two other planned migrations are
unnumbered and would also take the next free number: the multi-generation contract's
§5.1 migration (step 7), and any schema for cancelling expired-certificate recovery
tickets (`docs/operator/known-gaps.md:36` at `8973baa7`; since closed, `docs/operator/known-gaps.md:115`). Whichever merges second renumbers; the
number here is not a reservation.

### 3.5 Executor changes and crash midpoints

The helper executor is the existing version 2 path (`reboot_collection_linux.go`). It
keys several decisions on `c.Version == 2`, meaning "cleaned":

- `:109` and `:152`: may create the registry entry and root fence;
- `:175-183`: the non-retirement proof;
- `:346-350`: duplicate detection.

`rebootCollectionCleanedProof` (`:380`) returns `ErrRecoveryRequired` unless
`CleanedOwner != nil`. The CP has the same pattern at
`internal/machines/reboot_collection.go:509-514` at `8973baa7` and `:599-608` at `8973baa7`.

The complete list of sites that read "version 2" as "cleaned owner", at this base:

| Site | Today, for a v2 command without `CleanedOwner` |
|---|---|
| host `internal/hostruntime/reboot_collection.go:273-277` at `8973baa7` (`ValidFor` case 2) | refuses (`b == nil`) |
| host `internal/hostruntime/reboot_collection.go:306` (`ValidFor` case 1) and `:369-389` (`version3VariantValid`) | do not look at `DeletedOwner` at all, so each must refuse it explicitly |
| host `reboot_collection_linux.go:109`, `:152` | registry and root-fence creation allowed (wanted for `DeletedOwner` too) |
| host `reboot_collection_linux.go:175-184` at `8973baa7` | calls the cleaned proof, which refuses (`:381-382` at `8973baa7`) |
| host `reboot_collection_linux.go:350` | nil-guarded on both sides, so the owner/cleanup comparison is skipped; the same-machine check at `:347` still refuses a second collection of the machine |
| CP `internal/machines/reboot_collection.go:509-514` at `8973baa7` | refuses (`:510-512` at `8973baa7` nil check) |
| CP `internal/machines/reboot_collection.go:600-608` at `8973baa7` | **dereferences `c.CleanedOwner.CleanupOperationID` at `:608` at `8973baa7` with no nil check** |
| CP `reboot_cleaned_owner.go:227` | admission builds every v2 command as a cleaned owner |

Today `:608` is unreachable for such a command: `CompleteRebootCollection` runs the
preconditions (`:587`) first, and `:510` refuses. Once `:509` branches on the variant
and `:600` does not, a `DeletedOwner` completion **panics at `:608`**. That is the
one crash; every host site fails closed.

Every such site must branch on the **variant**:

- **non-retirement proof:** for `DeletedOwner`, "no retirement journal names the
  machine" (the same scan);
- **duplicates:** a second command for the same owner or the same delete operation
  refuses;
- **CP completion:** the `UPDATE … AND deletion_operation_id=$4` guard.

A source-scan guard lists every `Version == 2` comparison in both packages, and
fails if one does not also name a variant. **A `DeletedOwner` command reaching
`*c.CleanedOwner` would panic**, so mutation M15 (§5.3) must be killed by a test,
not only by the guard.

Crash midpoints are those of the version 2 executor, unchanged (`:20-33`):

- `registry_created`;
- `root:*`;
- `intent:*`;
- `quarantine_created`;
- `renamed:*`;
- `renames_synced`;
- `quarantined:*`;
- `deleted:*`;
- `quarantine_removed`;
- `result:*`.

On the CP side, the midpoints are:

- admitted, not granted;
- granted, not run;
- host result durable, completion lost: replay through `RebootCollectionReceipt` and
  an idempotent `CompleteRebootCollection`;
- completed.

As for a cleaned owner, a deleted-owner collection may be the first recovery mutation
of the root. It then publishes the root fence, which blocks ordinary admission on that
root (`reboot_collection_linux.go:80-85`). The operator note must say so.

## 4. CKP-38: what "storage released" means for a deleted machine

Facts:

- `CompleteDelete` sets `released_at` and `compute_released_at` and leaves
  `disk_released_at` NULL (`internal/machines/deletion.go:364`).
- **Every accounting reader filters `released_at IS NULL` first.** That covers
  `usageWhere` (`internal/machines/store.go:114`), the hold observer
  (`internal/machines/observability.go:314`) and the M5 abandon report. So a
  NULL `disk_released_at` on a released row counts nothing today.
- Two authority rules key on `disk_released_at IS NOT NULL`:
  - the cleaned-owner reservation predicates (`reboot_cleaned_owner.go:40` at registration,
    `:133` at collection, and the 0067 trigger);
  - the 0063 constraint that a storage-release receipt needs it.
- The deleted machine's bytes on the host are already gone: `DisksRemoved = true`,
  proved absent before the receipt (§1.1). What remains is history files, which no CP
  accounting has ever counted.

Options:

| | Meaning | Change | Consequences |
|---|---|---|---|
| **1** | For a `machine.delete` machine, the completed `machine_deletions` receipt **is** the storage release. `disk_released_at` stays NULL; it means "released by a disk-only path" and does not apply to deletes. | Documentation only. CKP-38 becomes accepted-as-designed. | No row is rewritten. The deleted-owner class reads the receipt, which is stronger evidence than a timestamp. The cleaned and deleted predicates stay disjoint at the reservation level (NOT NULL against NULL), on top of disjoint authority rows. Capacity reports that look at `disk_released_at` without `released_at` would mislead, but none exists in the tree. |
| 2 | `disk_released_at` means "disk released" on every path. | `CompleteDelete` sets `disk_released_at = COALESCE(disk_released_at, now)`, and the migration backfills completed deletions with `completed_at`. | The column becomes uniform. But it **retroactively edits accounting rows** of past deletions. The 0067 predicate would then also match deleted machines, safe only because that trigger also requires an accepted cleanup. Downgrade keeps the backfill. |
| 3 | Storage is released when the owner directory is collected. | The deleted-owner collection sets `disk_released_at` at completion. | Rejected. It conflates the disk release with collecting the history. It contradicts cleaned owners, whose column was set at cleanup while their directory remained. It also tempts a `reboot_storage_release_receipt` for a collection that releases nothing. |

**Recommendation: option 1.** It changes no data, keeps the evidence chain
receipt-based, and the §2 class is correct under it.

**This is the user's decision.** It is an accounting-semantics choice, which CKP-38
already marks "human confirm accounting semantics". It is **not** a security decision
for this design: §2 and §3 never read `disk_released_at`, so option 2 could be
adopted later without changing the class. Implementation of §2 and §3 can proceed
before the decision. Only the CKP-38 register row waits for it.

## 5. Tests, matrix rows and mutations the implementation must have

Linux-root fixtures write records with the **production** writers (`Delete`,
`DeleteRetainedStopped`, `StopAuthorized`, `Restart`), as #598's tests do. PG
fixtures use the real CP paths `Delete` → `AuthorizeDelete` → `CompleteDelete`.

### 5.1 Host (`internal/hostruntime`)

- **`TestRebootInventoryDeletedOwnerClosures`**: accepted shapes.
  1. A single start, stopped and deleted.
  2. Owner plus two restarts, deleted through the head (`H ≠ O`).
  3. An authorized stop (#598 shutdown records) then delete.
  4. A restricted owner with bound pool records.
  5. Terminal guest-exec records then delete.
  6. The retained-peer delete.

  Each checks:
  - the node kinds, owners, UIDs and modes;
  - both edges;
  - intent and receipt byte-equal;
  - every `persistent-disks/<p>` absent;
  - an unchanged read-only replay.
- **`TestRebootInventoryRefusesUnfinishedOrSubstitutedDeletions`**: every row of §1.3,
  each applied to a closure that is first proven accepted. Each checks the typed reason
  and path. It also covers each receipt field changed alone, in both the intent and the
  receipt.
- **`TestRebootInventoryDeleteCrashRows`**: kill the production `Delete` before each
  durable operation (via `durableHook`), for chains of length 1 and 3, then inventory
  the root.
  - Expected: accepted as an ordinary stopped owner until the `mkdir`.
  - Then `unfinished_deletion` from the `mkdir` through the receipt's bytes.
  - Then accepted as deleted only after the receipt's directory fsync.
  - Assert every kill point is reached.
- **Guard updates.** `TestRebootInventoryPersistentFamiliesClassified` (**#598**) moves
  `deletions` to *inventoried*. `TestRebootInventoryRefusesPersistentFamiliesByName`
  keeps `deleted_owner_history` for the out-of-scope mix.
- **Collection** (`durable_reboot_collection_linux_test.go`): the version 2 crash and
  I/O matrix rows, run for the `DeletedOwner` variant too. That is every stage in §3.5,
  with the registry created by the collection and with it pre-existing. Plus the #453 D6
  registry-barrier rows, which that report could only fix statically for version 2.
- **`ValidFor`** unit tests:
  - exactly one variant;
  - `DeletedOwner` with non-empty reservations, a second selected owner, `OperationID`
    equal to any bound ID, an absent or relabelled receipt node, or an intent digest
    different from the receipt;
  - version 1 or 3 carrying `DeletedOwner`.

### 5.2 CP (`internal/machines`, PG integration)

- **Accept:** a completed delete gives `closure.Deleted` with the exact binding, for
  `H = O` and `H ≠ O`, with `disk_released_at` NULL **and** non-NULL (class independent
  of CKP-38).
- **Golden:** `reboot_v1_golden_test.go` bytes are unchanged for roots without deleted
  owners (omitempty).
- **Refuse**, one fixture each: every §2.2 item negated alone. That includes:
  - pending deletion;
  - receipt digest off by one byte;
  - `create_operation_id ≠ current_operation_id`;
  - deletion on another node;
  - delete operation not `succeeded`;
  - head command on another generation;
  - any `machine_checkpoints` row;
  - a retirement row;
  - a completed collection;
  - missing or relabelled intent or receipt node;
  - an extra cleanup node;
  - a held owner with deletion nodes;
  - a non-deleted snapshot (existing rule).
- **Closure progress:** retiring another machine leaves `Deleted` equal. A mutated
  `Deleted` refuses.
- **Collection:**
  - admit → grant → complete;
  - the reservation row is byte-identical before and after, and project and node usage
    are unchanged;
  - an identical replay is a no-op; a differing result refuses;
  - repair generations work as for version 2;
  - a second admission for the machine or the delete operation refuses.
- **Migration:**
  - the new trigger refuses an insert without a completed deletion, and each condition
    alone;
  - the one-authority CHECK refuses each pair of authorities;
  - the `machine_deletions` immutability trigger refuses `UPDATE` and `DELETE` after
    completion, while `CompleteDelete` replay still succeeds;
  - fence-completeness registry updated.
- **Downgrade simulation:** decode a stored deleted-owner command with `DeletedOwner`
  dropped. `SHA256For` mismatches, and authorize and complete refuse.

### 5.3 Mutations (each must be killed by a named test)

| # | Mutant |
|---|---|
| M01 | the host accepts an intent without a receipt |
| M02 | intent/receipt byte equality dropped (field equality only) |
| M03 | the receipt's command not compared to `routes[H]` |
| M04 | `persistent-disks/<p>` absence checked for `H` only, not for every prepared `p` |
| M05 | members from the receipt's head only, not `members(H)` |
| M06 | the directory UID or mode check dropped |
| M07 | a second pair tolerated (the `retainedCount` rule reused) |
| M08 | checkpoint families allowed in a deleted owner |
| M09 | the CP binds `create_operation_id = owner` instead of `= current_operation_id` |
| M10 | the CP compares `runtime_receipt` jsonb bytes instead of `receipt_sha256` |
| M11 | the CP accepts a pending deletion |
| M12 | the CP skips the `machine_checkpoints` scope rule |
| M13 | the CP requires `disk_released_at IS NOT NULL` (breaks option 1) |
| M14 | `Deleted` omitted from the closure-progress comparison |
| M15 | a version 2 site keeps `c.CleanedOwner` dereference for a `DeletedOwner` command |
| M16 | the duplicate check ignores the delete operation |
| M17 | collection completion updates `machine_reservations` |
| M18 | the migration trigger omits `no machine_checkpoints` |
| M19 | the one-authority CHECK left at two columns |
| M20 | the immutability trigger fires on incomplete rows (breaks `CompleteDelete`) |
| M21 | the dispatch accepts an owner with both deletion and cleanup nodes |
| M22 | the intent edge targets `fleet/<O>.json` instead of `routePath(H)` |

## 6. Interplay with tenant pool and fleet route retention

### 6.1 One pass? No. The fence orders them.

The #557, #592 and route-retention prunes run in normal operation under `f.mu`. They
refuse while the recovery fence holds the root (#592 D6, route K9). Collection runs
**only** under a registration of a rebooted root, behind the same fence. The two can
never run together, so they cannot be one pass. They run in sequence on one root's
life:

1. **Normal operation:** delete, then the per-owner prune pass.
2. **Reboot:** registration.
3. **Collection.**

What matters is that step 1 leaves the deleted owner in a shape step 3 can collect.

### 6.2 Tenant pool (#592)

- The deleted owner's prepared ownerships stay, and they bind pool records
  (#592 R13). Registration therefore needs the pool records **or** their tombstones.
  That works today: the network adapter is unchanged.
- **Collection refuses any owner with a root-level pool node** (`internal/hostruntime/reboot_collection.go:257-266`).
  A restricted deleted owner is collectable only after #592 has tombstoned every
  allocation (T4). Tombstones live under `fleet/<O>/persistent-network-released/`, so
  they are collected with the owner.
- **Decision C.** #592's keep rule 2 (two newest per owner) would pin a deleted
  owner's two newest allocations **forever**, because a deleted owner never launches
  again. Rule 3 (16 newest per node) pins them until 16 newer allocations exist on the
  node, which on a quiet node may be never. Without a change, every restricted deleted
  owner is registrable but never collectable. Proposed amendment to #592: when the owner holds a
  valid completed delete pair (§1.2), rules 2 and 3 do not apply to its allocations.
  Rule 1 (24 h age from the D3 terminal record), rule 4 (fences) and rule 5 (caps)
  stay. D1–D6 are unchanged; for a deleted owner, D3 is the members' `stopped.json`.
- **Residual window.** An unplanned reboot less than 24 h after a delete (rule 1)
  leaves that owner registrable but not collectable in that registration. That case
  refuses with a typed reason at admission, `deleted_owner_pool_pending`, instead of
  `owner_subgraph` `ErrConflict`. After a later reboot, the generation rules (host
  `prepared provenance` bound to the old boot, CP incarnation generation) refuse
  the stale owner. That is multi-generation territory (§8). The runbook should
  therefore collect deleted owners in the first registration after a reboot.
- **Rejected alternative:** the collection also removes the owner's released pool sets.
  The pool is shared with the qualification lane, which writes to it at boot
  concurrently. Collection would need the pool lock and #592's midpoint reader rules,
  which is a much larger executor change.

### 6.3 Fleet route retention

- Route K4 pins the head route, the delete receipt's key (D5, R9 accounting,
  `fleet.go:287-295`), and K1 pins the owner route. Other terminal restart routes of
  a deleted owner may be retired into `fleet/<O>/retired-routes/`. Both forms are
  collected with the owner (route R16), so retention neither blocks nor helps this
  design.
- The intent edge must target `routePath(H)` (M22). The CP's single-route-node rule
  (route R15) applies to the deleted owner's routes as to any other.
- **Runway.** Fleet-route-retention §7 counts deleted machines as holding a directory,
  an owner route and a delete-key route until reboot collection. This design is what
  makes "until reboot collection" reachable. Collecting a deleted owner also frees its
  runtime UID (`fleet.go:462`), as cleaned and retired collections already do.
- **Follow-up, not proposed:** a deleted owner is dead in the CP, so the §2 binding
  could later authorize collecting it **without a reboot**. That would move the
  `fleet/` and UID runways in normal operation. It needs a non-reboot executor and its
  own live-runtime absence proof, because `RebootCollectionResult` requires a boot
  change (`internal/hostruntime/reboot_collection.go:704`).

## 7. Upgrade and downgrade

**Order: CP first (migration and code), then the helper.** Both halves fail closed
in either order.

| Combination | Behaviour |
|---|---|
| new CP, old helper | The helper refuses `persistent-deletions` (`deleted_owner_history` since #598, `unsupported_family` before), so no graph with a deleted owner reaches the CP. Nothing changes. |
| old CP, new helper | `validateRebootOwnership` sends the unheld owner to `rebootCleanedOwner`, which refuses (`ErrConflict`, no accepted cleanup). Still refused, but the operator loses the host's typed reason. This is why the CP goes first. |
| new both | Registration and collection as designed. |
| CP downgrade after the migration | The old CP never inserts deletion authority, and the widened CHECK accepts its rows. A stored `DeletedOwner` command decodes without the field, so `SHA256For` mismatches and authorize/complete refuse. In-flight deleted-owner collections stall closed until re-upgrade. Old registrations with a `deleted` closure fail `validateRebootClosureProgress`. |
| helper downgrade | Registration is refused again. An old executor refuses a version 2 command without `CleanedOwner` (`ValidFor`, `internal/hostruntime/reboot_collection.go:273-277` at `8973baa7`), whether its decoder rejects or drops the unknown field. **A collection midpoint left by the new helper (intent or quarantine published) cannot be resumed by the old one, and the root stays fenced until re-upgrade.** This goes in `docs/operator/upgrade.md` under "Rollback limits". |

- The migration is forward-only.
- The immutability trigger and the widened CHECK accept every existing row. No row is
  rewritten under option 1; option 2 would add a backfill (§4).
- **Wire:**
  - `RebootOwnershipClosure.deleted` and `RebootCollectionCommand.deleted_owner` are
    `omitempty`, so existing goldens are unchanged;
  - `DeleteReceipt` is unchanged;
  - no protocol version bump. The helper's refusal of an unknown variant is the gate.
- **On-disk:** no new host file. The adapter only reads what `Delete` has written since #34.
- **Release placement:** after REV_S3 is frozen, like #598, and after #598 merges.
  This design builds on its `deleted_owner_history` constant and family guard.

## 8. Boundaries: multi-generation contract

- **Single generation.** Every incarnation must be on `registration.OldGenerationSHA256`
  (§2.2 items 4–5), and every prepared record on the old boot (the existing host rule).
  Nothing here relaxes B3–B11 or reads a generation set.
- **Version 3 registrations** refuse an unheld owner with deletion records, with
  `deleted_owner_v3`. A version 3 command never carries `DeletedOwner`. Adding it there
  is a later step of the multi-generation contract, after its §9 review. It is not
  proposed here.
- **Q1–Q11 untouched.**
  - There is no transition, undelivered attempt (Q1, Q2, Q10, Q11), generation-set bound
    (Q3, Q6, Q8, Q9), straddle (Q4), grant-signature question (Q5) or
    `transition_running` (Q7).
  - A deleted machine whose history straddles generations is refused by existing rules,
    as Q4's option (a) prescribes.
- **Step 6 untouched.** `checkpoint-transition-deletions` is a different family, written
  by transition cleanup. It stays refused with `transition_history_cross_generation`
  (**#598** walk order: the transition check precedes the deletions check). The
  `CleanedTransition` variant is unaffected. The contract's one migration (§5.1, step 7)
  does not touch `machine_reboot_collections`. This design's migration only widens the
  one-authority CHECK. If step 6 persists cleaned-transition collections through a new
  authority column, it widens the CHECK again.

## 9. Implementation outline (for the separate PRs)

1. **CP PR:**
   - migration `0069` (§3.4);
   - `rebootDeletedOwner` and its dispatch (§2.2–2.3);
   - the closure field;
   - the typed refusals;
   - admission, preconditions and completion for the `DeletedOwner` variant (§3.3);
   - the shared `RebootDeletedOwnerBinding`, `RebootDeletedOwnerBound` and `ValidFor`
     changes in `hostruntime` (the CP and the helper share them);
   - the §5.2 tests and the CP mutations.
2. **Helper PR:**
   - the inventory adapter (§1.2–1.3);
   - the prepared-loop hook;
   - the family guard update;
   - the executor variant branches and the source-scan guard (§3.5);
   - the §5.1 tests and the host mutations.
3. **#592 implementation:** decision C amendment and its matrix row (one deleted
   restricted owner reaches T4 for all allocations despite rules 2 and 3).
4. **Docs:**
   - operator runbook: complete pending CP deletes before registering; collect
     deleted owners in the first registration;
   - "Rollback limits";
   - the CKP-99 register row to fixed; the CKP-38 row per decision A.
