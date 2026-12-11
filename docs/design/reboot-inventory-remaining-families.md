# Reboot inventory: the remaining refused families (design, CKP-06)

Status: **Proposed.** Design only. No code, migration, graph kind, wire format or on-disk
layout changes here. Decisions that belong to the human owner are in §6. Every slice that
waits on one is marked **HUMAN**.

Base: `codex/network-retention-integration` at `bc62c4f7` (after #748). Every `path:line`
citation is against that commit. On 2026-12-06 its `path:line` citations were re-mapped to `cfa584ab` (`scripts/ci/doc_citations.py`: lines that only moved through git history, the rest by hand); a citation written `path:N` at `<commit>` keeps that commit.

Findings: [CKP-06](../security/findings-register.md#ckp-06) (the families) and
[CKP-07](../security/findings-register.md#ckp-07) (CP fence coverage). Also read:
[CKP-10](../security/findings-register.md#ckp-10) Q6,
[CKP-38](../security/findings-register.md#ckp-38) and decision A of
[reboot-deleted-owner-registration.md](../reboot-deleted-owner-registration.md), the
[family audit](../reboot-inventory-reader.md#family-audit-ckp-06-2026-11-26) (#680, #719),
the CKP-102 abort closure (#675) and the tenant pool retention (#635).

## Summary

- **Most urgent: `qualification-provenance`.** Every node whose renewal runs with a resource
  envelope and runtime profiles (the current install shape) writes a capture into the
  registered root about every 14.5 minutes. The walk refuses the directory by name, even
  empty. So today **every such root** refuses `qualification_provenance_history`. Only
  legacy profiles skip the capture (F3). The capture holds no PID. It can be accepted
  as observed root context without asserting which binary any PID ran (§3.3). This is
  decision-free and comes first.
- **Paired snapshot and publication records** get two answers (§3.1). Records bound to
  one owner (restore and import markers, the import allocation journal) join the
  existing machine class. Records that outlive their machine (`paired-snapshots`,
  `snapshot-exports`) need a new **node-held artifact** class. It binds each record to its
  CP row on the node, and registration only preserves it: nothing is retired, collected
  or released. Closed forms only. A capture, delete or export that was still running at the
  reboot refuses.
- **`checkpoint-network` with the tenant pool** (§3.2): one pool ID has exactly one
  provenance. The stage-shaped restore set is accepted only together with a closed rebind
  journal, or with a restore marker of the same operation. Tombstones stay limited to the
  D3 (a) form that #635 accepts. The prune keeps checkpoint owners `owner_fenced` until
  the inventory accepts the tombstone form that a D3 (b)/(c) prune would leave.
- **`persistent-restarts`:** keep the refusal. No writer has ever existed (§3.4).
- **Gated:** the cold families and the damage fence wait on CKP-10 Q6 (**HUMAN**; decided 2026-12-05: no old-boot recovery until the reboot contract review, so they stay refused until that review).
  `persistent-deletions` waits on the CKP-99 implementation, which is decision-free. The
  CKP-38 decision A gates only the register row, not the adapter.
  `checkpoint-deletions` waits on a design extension of decision B (not a human decision).
  Transition families wait on the multi-generation contract.
- **Gap found:** four owner-root files are missing from the audit: `restore.json`,
  `restore-prepared.json`, `publication-import.json` and `publication-import-prepared.json`.
  A restored or imported owner refuses as generic `unsupported_family`, without a typed
  reason (F9).

## 1. Facts

| # | Fact | Where |
| --- | --- | --- |
| F1 | The typed reasons and their tables. Owner families: `checkpoint-network`, `persistent-restarts`, `publication-import-allocation`. Root children: `paired-snapshots`, `snapshot-exports`, `snapshot-restores`, `publication-import-aborts`, `publication-import-allocation`, `qualification-provenance`. | `internal/hostruntime/reboot_inventory.go:159-181` at `bc62c4f7`, `:186-190` at `bc62c4f7`, `:194-201` at `bc62c4f7` |
| F2 | The walk refuses by name. Transition, `persistent-deletions`, `checkpoint-deletions` and the cold families come first, then the typed tables. Anything else is generic: `unsupported_family` for an owner family, `unsupported_root_context` for a root child. | `internal/hostruntime/reboot_inventory_linux.go:453-457`, `:468-478` |
| F3 | **Provenance is written in the registered root.** Every successful renewal writes `<challenge>.capture.json`, and after CP acceptance `<challenge>.accepted.json`. The prune removes the capture before the acceptance, so an orphan acceptance is a legal state until the next prune. The capture is skipped only for a legacy profile (no resource envelope or runtime profile) or an incomplete transition generation. | `docs/qualification-provenance-retention.md:9-15`, `internal/hostruntime/qualification_lane.go:175-179`, `internal/hostruntime/qualification_provenance.go:100-102`, `internal/hostruntime/qualification_provenance_files.go:113`, `internal/hostruntime/qualification_provenance_binding.go:62`, `internal/hostruntime/qualification_provenance_retention.go:287-296` |
| F4 | **A capture holds no process identity.** It holds root and lane `HostGeneration` (boot ID, `HelperSHA256`, profile, workspace inode and so on), compatibility values, the smoke receipt and its hash. The PID linkage the reader refuses to assert comes from the pool owner hash `SHA256(boot:helper-PID:start-ticks)`, not from the capture. | `internal/hostruntime/qualification_provenance.go:13-23`, `internal/hostruntime/generation.go:23-33`, `docs/reboot-inventory-reader.md:333-335` |
| F5 | Graph kind `qualification` is valid only for paths under `qualification/operations`. A REV_S3 CP therefore refuses a graph with a provenance node of that kind. That fails closed. | `internal/hostruntime/reboot_retirement.go:131`, `:141`, `:686-696` |
| F6 | **Snapshots outlive their machine.** `disk_snapshots` carry their own node-scoped charge in `snapshot_reservations`. A snapshot records its capture generation and the shutdown evidence of a stopped source. Restore admits on the node's current reported generation. | `migrations/0020_disk_snapshots.sql:1-14`, `:16-21`, `internal/hostruntime/persistent_snapshot.go:28-30`, `internal/machines/snapshot_restore.go:104` |
| F7 | **The CP refuses** a root whose machine has any snapshot that is not `deleted`, in every registration class. The deleted-owner design keeps that rule and asks for a separate snapshot-provenance review. | `internal/machines/reboot_ownership.go:180` at `bc62c4f7`, `docs/reboot-deleted-owner-registration.md:245-247` |
| F8 | The host's own consistency rules for `paired-snapshots`. Delete comes only after ready, with the same manifest. `deleted` needs a delete intent. A ready, undeleted snapshot needs its pair directory. `snapshotOwnerPending` treats a snapshot that is neither ready nor deleted as an owner that is busy. | `internal/hostruntime/persistent_snapshot_store.go:43`, `:111-114`, `:340-349` |
| F9 | **Owner-root restore markers.** A snapshot restore writes `fleet/<owner>/restore.json` before the clone and `restore-prepared.json` after it. A publication import writes `publication-import.json` (state `receiving`) and `restore.json`, then the allocation, then `restore-prepared.json` and `publication-import-prepared.json`. None is a directory, so the audit test does not see them, and the walk refuses them as `unsupported_family`. The import allocation journal is per owner, written through the owner manager's profile. | `internal/hostruntime/persistent_snapshot_restore.go:232`, `:237`, `internal/hostruntime/publication_import.go:185`, `:191`, `:197`, `:299`, `:303`, `internal/hostruntime/publication_import_allocation_linux.go:34-36`, `docs/reboot-inventory-reader.md:35` |
| F10 | Root-level restore references (`snapshot-restores/<op>.json`) and import aborts (`publication-import-aborts`, intent plus `RemovedAt` receipt) record work on machines that the CP tracks in `snapshot_restore_references` and `publication_restore_aborts`. | `internal/hostruntime/persistent_snapshot_restore.go:28-34`, `:213-225`, `internal/hostruntime/publication_import_abort.go:11-15`, `:25-28` |
| F11 | **CP fence.** 0047 fences `disk_snapshots`, `snapshot_operations` and `snapshot_publications`. The completeness test classifies only tables created after 0047. So the other nine tables of 0020–0025 (`snapshot_reservations`, `snapshot_publication_reservations`, `snapshot_publication_quotas`, `snapshot_publication_dispatch`, `snapshot_publication_cancellations`, `snapshot_restore_references`, `snapshot_transfer_references`, `publication_restore_references`, `publication_restore_aborts`) are not in its scope. The 0047 trigger also keys a snapshot row on its source machine's `machine_reboot_retirements` row, so a snapshot whose source is deleted or not selected is never fenced. | `migrations/0047_reboot_retirement.sql:52-53`, `:81-83`, `migrations/reboot_fence_completeness_integration_test.go:250-271` |
| F12 | **Restricted warm restore network.** The resume stages a fresh pool claim, then writes `checkpoint-network/<R>.request.json`, `.ack.json` and `.active.json`. The live verifier treats a partial journal as retained uncertainty, and a completed resume needs all three, equal to `Evidence.CheckpointNetwork`. | `internal/hostruntime/checkpoint_network_linux.go:80-85`, `:94-103`, `internal/hostruntime/checkpoint_network_journal.go:17-25`, `:114-140` |
| F13 | The inventory's pool reader accepts only `intent`, `active` and `released`, and only the active shape. A restore's `staged` and `activation-intent` phases refuse. A tenant tombstone is accepted only bound to the owner's stopped allocation. | `internal/hostruntime/reboot_inventory_network_linux.go:25-27` at `bc62c4f7`, `:103-105` at `bc62c4f7`, `:157-175` at `bc62c4f7`, `internal/hostruntime/network_pool_linux.go:314` at `bc62c4f7`, `:362-376` at `bc62c4f7` |
| F14 | **#635 prune.** Only D3 form (a), an ordinary stop, is implemented. An owner with any `persistent-checkpoints` record, or a non-empty `persistent-restarts`, is kept `owner_fenced`. A restore's stage-shaped set is kept (`restore`). | `internal/hostruntime/tenant_network_retention.go:25-31`, `:45-48`, `internal/hostruntime/tenant_network_retention_linux.go:613-627`, `docs/tenant-network-pool-retention.md:17-20` |
| F15 | **`persistent-restarts` has no writer.** It first appeared as a reader in `87db3d46`. The forwarding drain verifier accepts it empty and refuses any entry. The cold launch, cold contained and cold disposal managers refuse it. | `internal/serviceinstall/forwarding_runtime_linux.go:524-529`, `internal/hostruntime/checkpoint_cold_launch_manager.go:58`, `internal/hostruntime/checkpoint_cold_disposal_manager.go:14` |
| F16 | Deleted owners. Decision B (refuse checkpoint history) belongs to design review. Decision A (CKP-38) is the user's, but the class may be implemented before it: only the register row waits. | `docs/reboot-deleted-owner-registration.md:70-74`, `:522-526` |
| F17 | Cold recovery from an old-boot checkpoint pair is S6b, gated on Q6, a security decision for the human owner. | `docs/design/checkpoint-damaged-recovery.md:283`, `:343-346`, `:576-578` |

## 2. Constraints

1. **Exact writer output only.** Every adapter accepts the closed states its writer, or its
   prune, can leave, byte for byte from the captured snapshot. An unfinished state refuses
   with its own typed reason. Nothing is replayed, repaired or removed.
2. **No authority from context.** A record accepted as context authorizes no execution,
   restore, collection or release. Accepting a record must never let a consumer infer a
   binding the records do not carry (F4).
3. **No silent omission.** On the CP side every held CP row on the node must match the
   graph, and every graph record must match a CP row, as `internal/machines/reboot_ownership.go:105` does
   for machines.
4. **Fail closed across versions.** A REV_S3 CP must refuse a graph it cannot fully
   validate (F5). No existing node kind changes meaning.
5. **Fence before class.** A CP table a new class reads must be fenced, or exempt with a
   reason, before that class ships (F11).

## 3. Proposal

### 3.1 Paired snapshot and publication records: the registration class

The records split into two groups by what they outlive.

**(a) Owner-bound: join the existing machine class. No new class.** This covers
`restore.json`, `restore-prepared.json`, `publication-import.json`,
`publication-import-prepared.json`, the per-owner
`publication-import-allocation` journal, and each `snapshot-restores/<op>.json` whose
operation is a route of a graph owner. A restored or imported machine is an ordinary
owner with a reservation row. Its command is checked like any other
(`internal/machines/reboot_ownership.go:229`). The adapter accepts the following:

- the markers, equal to the record the writer derives from the restore spec and manifest,
  bound to the owner's start route and prepared runtime. `restore.json` must equal
  `restore-prepared.json`. An import's `publication-import.json` must be the `receiving`
  form of the same spec as its `prepared` status;
- the allocation journal's closed attempts, numbered contiguously from 1. Each `retired`
  attempt equals its own intent and names the same restore spec. Its files were removed
  before it was written, so its seals are not compared with the disks
  (`internal/hostruntime/publication_import_allocation_linux.go:320-323`). Only the last
  attempt may be `complete`, and only its pair seals must equal the owner's prepared disks;
- a restore reference equal to its marker.

An attempt with only an intent, `restore.json` or `publication-import.json` without its
prepared marker, or a marker without its prepared runtime, refuses `unfinished_restore`.
On the CP side the restore reference row must name this machine. A
`snapshot-restores/<op>.json` whose operation is not a graph owner's route (for example,
its machine was deleted) keeps its typed refusal. This design does not class it.

**(b) Node-held: a new node-held artifact class.** This covers each `paired-snapshots/<id>`
set and each `snapshot-exports/<publication>.seal.json`. A ready snapshot is an immutable
disk pair of a stopped source (F6). No process holds it. It survives a reboot unchanged.
The class adds `Snapshots []RebootSnapshotBinding` to the closure (snapshot ID, project,
manifest hash, state, reservation disk MiB). The CP rule:

- the scope is every `disk_snapshots` row on the node whose state is not `deleted`, plus
  each `deleted` row whose host tombstone is still present. That set must equal the
  graph's snapshot sets one to one;
- `ready` in CP needs a host `intent` + `ready` with an equal manifest hash, and the pair
  directory's exact identities. `deleted` needs `delete` + `deleted` and the directory
  absent (F8's rules, applied to captured bytes);
- `capturing` and `deleting` refuse `unfinished_snapshot`. So do a host intent without
  ready, or a delete without deleted. The CP rule at `internal/machines/reboot_ownership.go:180` at `bc62c4f7` is
  narrowed only for snapshots bound this way;
- an export seal is accepted only for a publication that is canceled, or settled by
  publication journal retention, with its seal bound to the snapshot's `seals.json`.
  A publication still dispatching refuses `unfinished_publication`;
- **concurrent change.** The registration transaction reads the scoped `disk_snapshots`
  and `snapshot_reservations` rows `FOR SHARE`, as the machine scope locks its rows
  (`internal/machines/reboot_ownership.go:107`). A state change between the host capture and
  that transaction makes the one-to-one match fail and refuse. It never binds a stale
  state. A host set without a CP row in scope refuses, so a host record cannot resurrect a
  `deleted` row, and a CP row without its host set refuses, so nothing is silently dropped.
  After the transaction, the node-scoped fence of F1′ keeps the rows still until the
  registration is retired. The 0047 source-keyed trigger is not enough (F11);
- registration **preserves** these artifacts. It never retires, collects or releases a
  snapshot or publication hold. Snapshot collection after a reboot is not designed here.

A completed import abort (`publication-import-aborts`, intent plus receipt) is a released
root tombstone. It becomes nonselected root context bound to its completed
`publication_restore_aborts` row. An abort without its receipt refuses
`unfinished_publication_import`.

Whether a preserved snapshot stays **restorable** on the new boot is question Q1. Until it
is answered, the class only preserves.

### 3.2 `checkpoint-network` with the tenant pool records

**Rule: each pool ID has exactly one provenance, decided by its owner's records.**

| Pool set for ID `X` | Accepted only with | Form |
| --- | --- | --- |
| Active-shape `intent`/`active`(/`released`) | `X`'s prepared ownership (existing) | ordinary |
| Released tombstone in `persistent-network-released` | an ordinary stop of `X` (D3 (a), #635) | tombstone |
| Stage-shaped `intent`/`staged`/`activation-intent`/`active`(/`released`) | (i) `checkpoint-network/X.{request,ack,active}.json`, the exact chain of F12, with `X` the warm resume route of a retained suspend receipt and the resume result carrying the same `CheckpointNetwork`; or (ii) a restore marker of `X` (§3.1 a) | restore |

- The stage-shaped set binds to `X`'s prepared ownership by the staged claim digest, which
  equals the active payload (`internal/hostruntime/checkpoint_network_linux.go:111-112`).
- A source runtime's own claim keeps its ordinary form: released and equal to active.
- A journal with only `request`, or `request` and `ack`, refuses
  `unfinished_checkpoint_network`, and so does an `active` record without its completed
  resume. The live verifier treats such a journal as uncertainty (F12).
- One ID matching two forms, or a journal entry without its stage-shaped set, refuses.
- **Open for N2 (recorded by N1, #780).** An abandoned restore, `intent`, `staged`,
  optionally `activation-intent`, then `released`, is also a closed state of the pool
  writer: `Close` writes `released`, equal to the staged claim, only after
  `verifyGoneLocked` (`internal/hostruntime/network_pool_linux.go:1377-1388`). The table
  above lists only the sets with an `active` record, so N1 refuses this one as
  `unfinished_restore_network`. N2 decides whether it becomes a form beside the journal
  of a resume that failed before activation. **N2 keeps it refused** (see the N2 status
  below).
- **Ordering with #635.** The prune keeps checkpoint owners `owner_fenced`, and D1 keeps
  every stage-shaped set whatever its owner (`internal/hostruntime/tenant_network_retention.go:25-31`).
  So these sets are never tombstoned, and the inventory needs no tombstone form for them. A later prune of
  D3 (b)/(c) must not ship before the inventory accepts the stage-shaped tombstone form
  that prune leaves. This is the same rule as fleet route retention K8.

No CP change. Checkpoints register by suspend receipt and manifest
(`internal/machines/reboot_ownership.go:268`), and the CP reads no pool record.

### 3.3 `qualification-provenance` without asserting PID binaries

**Yes, it can be accepted.** The capture never names a process (F4). The adapter adds a
nonselected root context kind, `qualification-provenance`:

- the directory is root-owned 0700. Files are `<id>.capture.json` (each at most 64 KiB,
  at most 256) and `<id>.accepted.json` (each at most 4 KiB), canonical, single-link and
  0600;
- a capture is `Valid()`, with `ReceiptSHA256` equal to its receipt. An acceptance names
  its capture's ID, node and generation hash. An orphan acceptance is accepted, because
  the prune leaves one (F3);
- the signature is not verified as authority. The CP that issued it re-reads its own
  acceptance rows if it needs to;
- **no edge** goes to ownership, pool or `qualification-network` nodes. The only possible
  edge is content-hash equality with a retained `qualification/operations` receipt. So the
  graph states "these bytes were present", never "helper PID P ran binary H".
  `docs/reboot-inventory-reader.md:335` stays true;
- captures from an earlier boot are accepted as observed. Registration derives nothing
  from them. Whether one may serve as a transition source after the reboot is for the
  multi-generation contract.

### 3.4 `persistent-restarts`

Keep `restart_ownership_history` for any present directory, including an empty one. No
writer has ever produced it (F15), so a present one has an unknown origin. No slice.

### 3.5 Families that stay gated

- **Cold families** and source `.cold-*` records: CKP-10 Q6 (**HUMAN**, F17; decided 2026-12-05: not before the reboot contract review). Registering
  them decides whether a pre-reboot pair keeps booting a fresh owner. No decision-free
  slice was found.
- **Damage fence** `.damage-fenced.json`: no writer exists yet. Its writer is CKP-10 slice S2 (gated on CKP-10 Q1, not this note's Q1), and registering a fenced owner waits on Q6.
- **`persistent-deletions`**: the CKP-99 class and storage-only collection, as designed.
  This is decision-free. Only the CKP-38 register row waits on decision A (F16).
- **`checkpoint-deletions`**: a deleted owner with checkpoint history. It needs the
  decision B extension (design review, with the damaged collection reader recoverable
  from `01f6f17d`). It is not a human question. Designed (Proposed) in
  [reboot-checkpoint-deleted-owner.md](reboot-checkpoint-deleted-owner.md).
- **Transition families**: the multi-generation contract. Unchanged.

## 4. Slices

| Slice | Family | Gate | Content |
| --- | --- | --- | --- |
| P1 | `qualification-provenance` | none | Host adapter, new context kind, CP `valid()` extension, tests from the real writer and the prune midpoints |
| A0 | restore markers | none | Add the four files to the family audit as typed `snapshot_publication_history`, and extend the audit test to file literals |
| N1 | stage-shaped pool set | none | Pool reader form "restore", without a provenance binding yet (refuses unless N2 or R1 binds it) |
| N2 | `checkpoint-network` | N1 | Journal adapter and composition (§3.2) |
| R1 | owner-bound restore and import (§3.1 a) | N1 for restricted restores | Markers, allocation journal, restore references; CP restore-reference check |
| F1′ | CP fence | none | One migration classifying the 0020–0025 snapshot and publication tables as fenced or exempt, a node-scoped fence for the snapshot rows S1 binds (F11), and widening the completeness test |
| S1 | `paired-snapshots`, `snapshot-exports`, import aborts (§3.1 b) | F1′ | Node-held artifact class: host adapter, closure field, CP scope rule. Preserve only. Also the node-scoped fence for the snapshot rows it binds (F11), moved here from F1′ because only S1 defines that binding |
| S2 | snapshot restore after reboot | **HUMAN** Q1 | Lift the preserve-only rule |
| D1 | `persistent-deletions` | none (CKP-99 design) | Already designed; register row waits on **HUMAN** CKP-38 A. Built in #821 (migration 0086) |
| D2 | `guest-files`, `exec-retirement` beside a delete (built, see the D2 status); `checkpoint-deletions` | none for the first two; design review (decision B) for the rest | Deleted owner with guest file and exec retention history; deleted owner with checkpoint history |
| C1 | cold families, damage fence | **HUMAN** CKP-10 Q6 (decided 2026-12-05: waits on the reboot contract review) | S6b |
| — | `persistent-restarts` | — | None (§3.4) |

Recommended order: P1 (it unblocks every real root), A0, N1, N2, F1′, S1, R1. D1 runs
in parallel.

Status: F1′ is built in migration 0084, except the node-scoped fence. 0084 fences eight
of the nine tables of F11 by their machine lineage. Snapshot and publication holds follow
the snapshot's source machine, as the 0047 rows do. Restore references and restore
aborts follow the restored machine only: a reference is the target's hold, and keying it
on the source too would refuse deleting a restored machine whose source is fenced.
`snapshot_publication_quotas` is project scoped and exempt. The node-scoped fence for the
snapshot rows S1 binds moves to S1, because only S1 defines which rows a registration
binds.

Status: S1 is built in #806, with migration 0085 for the node-scoped fence. The
implementation records four readings of §3.1 b for review. None of them is a human question:

- **Deleted pair directory.** `deleteSnapshotPair` unlinks only the two disks. The pair
  directory and its `seals.json` stay, and `snapshotDeletedPairAbsent` requires them. So the
  `deleted` form is "both disks absent, `seals.json` present", not "the directory absent".
- **Publication scope.** A publication follows its snapshot's scope. A publication of a
  deleted snapshot whose host tombstone is gone carries no host set. A publication still
  `pending` (including one not yet dispatched), `verified` or `canceling` refuses, whatever
  its snapshot's scope. "Settled by publication journal retention" is read as the settled
  states of [publication journal retention](../publication-journal-retention.md): `released`
  and `canceled_dispatched`, each bound by its stored release receipt. The node's journal
  retirement row is not required, because the node keeps its 512 newest records unretired.
- **Fence lifetime.** A registration has no retired state. The fence lasts the
  registration's own lifetime (its `expires_at`, at most 15 minutes). Every later use
  (confirmation, retirement or collection admission) re-reads the rows `FOR SHARE` under a
  fresh registration. A longer hold, for example until a reboot collection, would be a new
  rule.
- **Closure version.** The closure field takes closure version 3, because version 2 is
  the reserved multi-generation closure that the step 2 gate refuses.

Status: R1 is built in #813. No migration: the restore reference rows are fenced by
0084 through the restored machine, and registration reads them after the machine locks.
The implementation records these readings of §3.1 a for review:

- **No restore form of the tenant pool.** A snapshot restore or a publication import of
  a restricted owner starts through the ordinary `Setup`, which leaves the active-shape
  set that the pool reader already accepts. Only a warm checkpoint resume calls
  `SetupForRestore`. So §3.2 (ii) has no writer, and R1 binds no stage-shaped set. The
  gate "N1 for restricted restores" is met without a binding.
- **The import's prepared marker is optional.** `SealPublicationRestore` writes
  `restore-prepared.json` and then `publication-import-prepared.json`.
  `StartPublicationRestore` starts from the first alone, so an import that crashed
  between the two writes is a closed state. When present, the second must be the
  `prepared` form of the receiving marker.
- **`publication-import-disks.json`.** The fifth marker (found by A0) holds the complete
  attempt's pair seals. It must equal that attempt, and the prepared runtime must
  have opened exactly that pair in that jail.
- **Pre-journal import.** The live reader still reads a completed import whose
  `publication-import-disks.json` has no allocation journal. R1 keeps that form refused
  as `snapshot_publication_history`, because no current writer leaves it. Accepting it is
  a question for review, not for the owner.
- **Collection.** The root reference `snapshot-restores/<op>.json` stays in the root,
  because the snapshot's delete reads it. A storage collection selects only
  `fleet/<owner>/`, so a snapshot-restored owner is registrable but not collectable. An
  imported owner has no root record.
- **Graph version.** R1 adds no node kind. The binding is a new `omitempty` field
  `restore` on the owner's `restore.json` node. An older control plane refuses it as an
  unknown field (`DecodeRecoveryGraph`), and a graph without a restored owner is
  byte-identical. So the version stays, as for P1 and S1.

Status: N2 is built (no migration, no control-plane change). The implementation
records these readings of §3.2 for review. None of them is a human question:

- **Abandoned restore stays refused.** Every warm resume that stages a claim writes
  its journal request before it prepares a runtime. So an abandoned set lies beside a
  partial journal entry, which this section refuses as `unfinished_checkpoint_network`,
  or beside no entry if the crash came before the request (`unfinished_restore_network`).
  Accepting the pool form alone would make no root registrable. Accepting it together
  with the partial journal needs a closed resume outcome that names that journal (an
  ordinary terminal recovery of a launched, never-acknowledged resume, or a
  never-launched retirement or abort). No adapter binds a network journal to one yet.
  The resume retirement executor already requires this pool state
  (`retirementNetworkAbsent` refuses an unreleased entry and proves the namespace
  gone), so a retired restricted resume is the natural first owner of that form.
  When both refuse, the journal's reason is named first. Since CKP-106 (below), a
  receipt that closes the resume binds both.
- **Empty journal directory.** `checkpointDirectory` makes the directory before the
  request write, so an empty directory is a writer state of a resume that never wrote
  its request. It refuses `unfinished_checkpoint_network`, not silently.
- **Two-forms rule.** A completed journal whose ID has no stage-shaped set (absent,
  ordinary or tombstone form) refuses `checkpoint_network_record`. A stage-shaped set no
  journal binds keeps its N1 refusal. The claim binding is the staged claim's digest
  plus the stage fields `restoreStage` derives from the claim (the slot's addresses and
  the tap MAC as gateway MAC), because the digest does not constrain those fields.
- **Typed reasons.** `checkpoint_network_record` for any state the writers cannot
  leave, `unfinished_checkpoint_network` for a resume that did not complete, an empty
  directory or a torn record. `restricted_checkpoint_network_history` is retired.

Status: D1 is built in #821, with migration 0086. It implements the CKP-99 design
([reboot-deleted-owner-registration.md](../reboot-deleted-owner-registration.md)) as
designed: the host adapter, the control-plane class with typed refusals, the closure
field, the version 2 `DeletedOwner` collection variant and its migration. The register
row of CKP-38 still waits on decision A, and the class reads no `disk_released_at`, so it
holds under either answer. The implementation records these readings for review. None of
them is a human question:

- **Family allowlist.** The allowlist is the design's §2.4 list, exactly:
  `persistent`, `persistent-lineage`, `persistent-ownership`, an empty
  `persistent-disks`, `persistent-shutdown`, `guest-exec`, `guest-exec-jobs`,
  `retired-routes` and `persistent-network-released`. Families added after that design,
  `guest-files` and `exec-retirement`, and the restore and import markers of R1, refuse
  `deleted_owner_history` beside a completed pair. Whether to admit them is a question
  for review.
- **Torn and substituted records.** A record that does not decode is torn and refuses
  `unfinished_deletion`. A record that decodes but is not the writer's canonical encoding
  of a valid receipt for its file name refuses `deletion_record`.
- **Closure version.** `Deleted` is `omitempty` and keeps the closure version, as
  `Cleaned` did. An older control plane never registers a deleted owner, so no stored
  closure can lose the field.
- **Migration.** 0086 also makes a completed `machine_deletions` row immutable
  (UPDATE, DELETE and TRUNCATE), as the design asked. It uses its own TRUNCATE function,
  so the 0082 guard count stays 33.
- **Registration ownership check.** Collection admission's ownership query
  (`ownedRebootCollectionRegistration`) now also lists `deleted` closure entries.
  Without this, every deleted-owner collection would be refused as unauthorized.
- **Lock order** (the S1/R1 rule). Registration reads the deleted machine and its
  reservation `FOR SHARE` after the node's held machines, then the deletion row and the
  delete operation `FOR SHARE`. Every writer of those rows (`Delete`, `AuthorizeDelete`,
  `CompleteDelete`) locks the machine `FOR UPDATE` first.
- **Graph version.** D1 adds no node kind and no graph field. The records are owner
  nodes of kinds `intent` and `result`. So the version stays, as for N2.

Status: the first part of D2 is built (no migration, no control-plane wire
change), as the #821 review recommended: any machine that ever transferred a file
holds `guest-files`, so D1 still refused many real deleted owners. Both families
join the deleted-owner allowlist, composed with the delete from their writers.
Restore and import markers stay refused (`deleted_owner_history`): their CP
references are released by `CompleteDelete`, so they need their own composition.
The implementation records these readings for review. None of them is a human
question:

- **The fence is frozen by the delete.** The delete runs only while the
  exec-retirement fence is its committed `state.json` with a receipt
  (`checkpointLifecycleFence`), migration 0046 refuses the delete's
  `desired_state` change while a batch is unacknowledged, and
  `NextExecRetirement` issues a batch only for a running machine. So beside a
  completed delete the only writer state is that committed state, and every
  other shape (empty directory, pending successor, missing receipt, torn or
  non-canonical state) refuses `deleted_owner_exec_retirement` rather than the
  adapter's `unfinished_exec_retirement`.
- **Exec retirement is bound to its row.** Registration reads the machine's
  `exec_helper_retirements` row `FOR SHARE` after the machine lock, requires it
  acknowledged, of this owner and node, and requires the graph's
  `state.json` node to carry the digest of `json.Marshal` of its command and
  receipt, which is what `execRetirementJournal.write` publishes. A machine without a row
  must have no such record. Refusal: `deleted_owner_exec_retirement_binding`.
- **Guest files are not bound row by row.** The control plane row is the
  outcome authority, so registration refuses a `pending` or `unknown`
  `machine_files` row and a non-terminal `file_transfers` row of the deleted
  machine (`deleted_owner_file_outcome`), as `rebootCollectionBusy` already does
  at collection. The host records authorize nothing; the host adapter accepts
  only their writer's closed output and adds one composition rule: every intent
  names a stopped start and did not start after its stop
  (`deleted_owner_guest_file`). The expiry and the replay of an existing intent
  still write on a deleted owner, and their records are judged by the guest file
  adapter as for a live owner.
- **Residual.** A file command whose row stays `pending` (never delivered) or
  ends `unknown` keeps its machine unregistrable, deleted or not: the
  per-machine rule already refused such machines before D1. D2 only names the
  reason for a deleted owner.
- **Lock order.** `NextExecRetirement` locks the machine before the row;
  `AuthorizeExecRetirement`, `CompleteExecRetirement` and `AckExecRetirement`
  lock the row and then at most share the machine. The registration shares
  the machine, then shares the row, so neither order deadlocks.
- **Compatibility.** No node kind, graph field, closure field, wire field or
  migration. A deleted owner without these families registers exactly as under
  D1. An older helper refuses the families beside a delete
  (`deleted_owner_history`). An older (D1) control plane accepts the graph
  without the exec retirement binding and the typed file reason, but its
  per-machine rule still refuses an unacknowledged batch and an open file
  outcome. So, as for D1, upgrade the control plane first.

Follow-up from the N2 review (#817), low priority, recorded as
[CKP-106](../security/findings-register.md#ckp-106). A retired or ordinarily terminal
restricted resume leaves a partial `checkpoint-network` journal beside an abandoned
stage-shaped set. Status: built (no migration, no control-plane change). The partial
journal and the released set are bound to the receipt that names the resume: the resume
retirement receipt (whose executor proves the pool entry released and the namespace gone,
`retirementNetworkAbsent`; never launched, so at most the request) or the ordinary
terminal recovery receipt (whose drain releases the claim; any journal prefix). The set
is accepted only released, in the writer order the journal allows, against the
request's stage. An abort is pre-claim and never stages a claim, so it binds no journal.
Torn records and an empty journal directory stay `unfinished_checkpoint_network`. The
details are in [the reader's section](../reboot-inventory-reader.md#closed-restricted-resume-ckp-106-2026-12-03).
It gates nothing: M5 settles lab02's restricted resumes through the transition and the
drain.

## 5. Compatibility

- **Graph.** P1 adds a node kind. S1 adds a typed snapshot binding beside `Manifest`.
  An older CP refuses both through `RecoveryGraphNode.valid()` (F5), and an older helper
  never emits either. N1, N2, R1 and A0 add no kind: `network`, `intent` and `result`
  are enough, as #675 showed.
- **Decision (2026-11-27, #756): P1 keeps the graph version.** This note first said the
  version must be raised for P1. The coordinator decided to keep it, as the P1 author
  did. Reason: a CP that predates the `qualification-provenance` kind refuses the graph
  through `RecoveryGraphNode.valid()` whether or not the version changes, so a bump adds
  no safety. It would also change the graph schema for every root, including roots
  without the directory, whose graphs P1 leaves byte-identical. S1 is decided separately
  when it is written.
- **N2 keeps the graph version.** It adds no node kind and no field: the journal
  records are owner nodes of kinds `intent` and `result`, and the pool records of kind
  `network`, as §5 foresaw. A graph without a restricted warm resume is byte-identical.
  An older control plane accepts the graph unchanged, which is safe because it reads no
  pool or journal record either. An older helper refuses the family by name.
- **S1 keeps the graph version too (#806, for confirmation in review).** The reason is
  the one above. S1's three node kinds (`snapshot`, `snapshot-export`, `import-abort`) are
  refused by an older CP's `RecoveryGraphNode.valid()`. Their bindings are new `omitempty`
  fields, so a graph without these directories stays byte-identical.
- **Closure.** S1 adds a closure field, which needs a new closure version. A registration
  under the old version keeps today's refusal of snapshot machines.
- **Migrations.** F1′ and S1 need at most one migration each, at the next free number when
  they are written (0080 at this base).
- **D1 keeps the graph version too.** Its records are owner nodes of the existing
  kinds `intent` and `result`. Its closure field `deleted` and its collection field
  `deleted_owner` are `omitempty`. An older helper refuses the family by name, and an
  older control plane refuses the unheld owner through `rebootCleanedOwner`.
- **No change to live writers.** The prune ordering rule (§3.2) binds a future #635 phase.
  It changes no current behavior.

## 6. Questions for the human owner

1. **Q1, snapshot restore after a reboot.** May a snapshot captured before the reboot be
   restored on the new boot? Recommended: yes. It is a cleanly stopped pair (F6), and
   restore already admits across generations. This differs from CKP-10 Q6, whose pair
   comes from a checkpoint with lost RAM state. Until answered, S1 preserves only.
2. **CKP-10 Q6** (existing): old-boot cold recovery. It gates C1. **Decided 2026-12-05:
   no old-boot recovery until the reboot contract review**, so C1 waits on that review.
3. **CKP-38 decision A** (existing): it gates only the CKP-38 register row, not D1.
4. **CKP-10 Q1** (existing): it gates the damage fence writer (CKP-10 S2), not a slice
   here. Until S2 ships, `.damage-fenced.json` has no writer and C1 waits only on Q6.

Not human: decision B's extension (D2), the older-boot capture rule (§3.3) and the
F1′ classification. These go to design review.
