# Same-node reboot retirement and retained-root recovery

Status: retirement and typed storage collection are implemented at source level (see [Typed storage collection](#typed-storage-collection-implemented-source-level)); no installed acceptance. This extends M5-03/M5-05 and the source plan's same-host reboot/fencing requirements. Existing quarantines, original schemas, source artifacts and reservations remain held. A reboot or installation-directory move is not a cleanup receipt.

Existing [dead-resume recovery](checkpoint-cold-launch-recovery.md) and [contained recovery](checkpoint-cold-contained-recovery.md) require same-boot ownership. [Integrity recovery](checkpoint-integrity-recovery.md) addresses a different failure class. This proposal must not weaken their boot, process, cgroup or provenance checks. It initially permits retirement and explicit collection on the same authenticated node; it does not authorize restoring old RAM, cross-host failover, or silently adopting a quarantine into ordinary scheduling.

## Authority and retained-root registration

The control plane retains the original NodeID and authenticated node identity. A replacement installation with a different node identity cannot infer authority from the machine-id file. An operator with node-administrator recovery permission explicitly registers an existing retained root through a dedicated recovery-only action. Registration requires the original CP ownership records and accepted host generation, a fresh signed observation from that same node, and a privileged helper inspection of the exact root. Missing original identity requires a separate reviewed infrastructure-fencing procedure; this slice refuses it.

Proposed `RecoveryRootRegistration` fields: `Version`, `RegistrationID`, `NodeID`, `OldGenerationSHA256`, full `OldGeneration`, full `CurrentGeneration`, `CurrentGenerationSHA256`, `OldProfileSHA256`, full old profile, `RootIdentity`, `RootDescriptorSHA256`, `GraphSHA256`, `IssuedAt`, `ExpiresAt`. The full canonical graph is a separately bounded artifact addressed by `GraphSHA256`; it need not be duplicated in the envelope. `RootIdentity` includes the absolute configured path and device/inode, filesystem identity, UID/GID/mode, plus device/inode identities for each opened ancestor beneath an administrator-configured recovery parent. Hash dependencies are acyclic: first hash the canonical root identity descriptor, excluding inventory, envelope hashes and signatures; next hash the canonical graph bound to that descriptor hash and old profile hash; finally hash the registration envelope containing those hashes and generation bindings. Sign the envelope hash. Neither the descriptor nor graph refers to the final registration hash or signature. The current helper profile explicitly lists allowed recovery parents; a request cannot enlarge that allowlist or supply an arbitrary filesystem root. Root paths are not execution or deletion authority by themselves.

Open roots and descendants without following symlinks, retain directory FDs, and recheck named/held identities before mutations. Reject foreign ownership, writable ancestors, unexpected hard links, mounts, replaced files, unbounded directory inventories and unknown record names. Quarantined installation files are a separate registered resource set, never implicitly included by prefix. The original runtime root may remain at its original location while installation files are quarantined elsewhere.

Require identical authenticated NodeID, identical nonempty MachineIDHash, and distinct valid old/current BootID values. Bind current generation to a fresh local observation under the helper lock. Kernel/helper/profile changes are recorded explicitly and do not waive persistent ownership checks. A matching MachineIDHash alone is not trusted fencing: cloned identities or an uncertain original node require refusal. Registration is recovery-only and cannot yield an ordinary fleet start, resume or exec grant.

## Commands, grants and receipts

Proposed names below are new types, not currently supported APIs. Canonical encoding uses explicit versioned DTOs, UTC timestamps, bounded collections, deterministic ordering and domain-separated SHA-256. Do not change legacy manifest or command bytes.

`RebootRetirementCommand`: `Version`, `OperationID`, `NodeID`, `ProjectID`, `MachineID`, `RegistrationSHA256`, `OldGenerationSHA256`, `CurrentGenerationSHA256`, `OldBootID`, `CurrentBootID`, `GraphSHA256`, `FenceEpoch`, `FenceSHA256`, `SelectedOwnerIDs`, `SelectedOperationIDs`, `IssuedAt`, `ProcessStateLossAcknowledged`. Root registration is node-administrator scope; retirement is project/machine scope. The full graph may contain unrelated projects and machines. Sorted selected owners must equal every graph owner matching the command ProjectID and MachineID; sorted selected operations must equal every fleet route operation belonging to those owners. A caller cannot omit a matching ancestor or add a peer. CP must independently validate semantic lineage and project permission; these structural sets do not replace that check. Only the selected closure is retired or eligible for compute release. Unselected owners, operations, artifacts and holds remain unchanged. The helper/CP must not return the full node inventory to a project caller. The immutable CP fence record binds the machine, all owner/runtime/checkpoint operations in the graph, old generation, registration, operation and assignment epoch. Authorize only after committing that fence transaction and rejecting new execution grants for every covered lineage member. Reauthorize against the current fence and current node certificate; stale valid grants from the old boot cannot authorize current-helper execution.

Dedicated signed grant scope: `linux_reboot_retirement`, bound to the complete command hash, current node generation, registration and short expiration. A different scope, root, graph, epoch, node or boot must fail before mutation. The helper owns durable local exclusion as well as CP exclusion: it locks the registered root and writes its retirement intent before granting any recovery-only mutation. No ordinary writer may open a locally fenced root.

`RebootRetirementResult`: `Version`, full `Command`, `CommandSHA256`, `RegistrationSHA256`, `GraphSHA256`, `FenceSHA256`, `OldGenerationSHA256`, full observed `CurrentGeneration`, `CurrentGenerationSHA256`, `RetirementJournalSHA256`, `RetiredOperations` (sorted exact IDs and ownership-record hashes), `TerminationBasis` fixed to `authenticated_same_node_boot_transition`, `ProcessStateLost` true, `CompletedAt`. It must not assert graceful shutdown, successful cgroup.kill, original-PID death inspection, or payload removal. CP validates the full receipt against its fence and original graph before accepting it.

Collection is a separate action with scope `linux_reboot_collection`. `RebootCollectionCommand` binds the retirement receipt hash, registration, exact selected resource identities and original reservation IDs, graph hash, new operation ID and current generation. `RebootCollectionResult` binds the command, per-resource prior identity/hash and durable deletion receipts, remaining graph hash, and completion time. It cannot collect a retained resource referenced by a surviving descendant, export, transfer or mapped-file pin. Source/target disk dependencies remain explicit. A planned future cold recovery would need its own execution authorization and disk-retention contract; this collection action does not imply one.

## Canonical retained graph

The registered root is the **fleet base workspace**, matching the old host generation's WorkspaceDevice/WorkspaceInode and base profile. Owner workspaces are descendants `fleet/<owner>`, not alternative interpretations of that root identity. The graph also includes an explicit root-owned fleet-directory descriptor and a root-owned directory descriptor for each owner, each with exact absolute path, device/inode, UID/GID and protected mode. Require direct root → fleet → owner ancestry, one device, and no directory or regular-file identity aliases. These directory identities participate in the graph hash, so replacing only an owner directory invalidates prior registration and commands even if its files are moved intact. Runtime `PersistentOwnership.Work` identities are deeper runtime directories and cannot substitute for these owner-directory pins. The graph binds the complete base `Profile`, original `FleetLimits`, and sorted unique `RecoveryOwnerProfile` descriptors. Derive each owner's profile exactly as `PersistentFleet.manager` does: preserve base artifacts/settings, replace workspace, runtime UID/GID, runtime shape and persistent network mode. Each descriptor includes the owner project/machine identity, which future inventory must authenticate from CP and durable source records. Each descriptor binds its exact owner routing record's raw SHA-256; that record must occur once at `fleet/<owner>.json`. Every fleet node carries a typed `RecoveryFleetRoute` using the existing fleet-entry fields, names `fleet/<route-operation>.json`, and resolves its exact owner profile, UID/GID, network mode and runtime shape. Restart and resume routes may have an operation ID distinct from the owner ID; the canonical owner route remains mandatory. All aliases and descendant routes additionally require semantic inventory verification against that owner. Each manifest resolves exactly one owner and matches that derived profile, network mode and runtime resources; it must not be compared to the fleet-base profile hash. Neither registration nor this structural foundation opens an ordinary manager.

The foundation supports at most 1,024 owner descriptors, 16,384 graph nodes, 16,384 edges and an 8 MiB canonical graph artifact. This accommodates the existing per-owner checkpoint reader's 8,192-record limit only when the complete inventory also fits the global bounds. Larger supported-runtime histories can exceed this recovery envelope: refuse explicitly and retain all holds, never truncate. Expansion requires measured bounds and tests before admitting those histories. These are recovery input limits, not a claim that every possible fleet history is already supported.

Wire bounds (CKP-19). Each canonical contract artifact (graph, registration, command, collection receipt) is at most 8 MiB, and one HTTP body carries at most two of them. The bounds are `hostruntime.MaxReboot*Bytes`, and every hop uses the same ones: the control plane's ingress, the node and user clients, and the helper socket. Each sender refuses an over-bound body before sending it, with a typed `RequestTooLargeError`. The control plane answers a body over its route's bound with `413 {"error":"request_too_large","limit_bytes":N}`. If the declared length is already over the bound, it answers before reading the body.

| Body | Bound |
|---|---|
| Administrator registration (`POST /v1/recovery/roots`): registration and graph | client and store: 16 MiB canonical (`MaxRebootRegistrationBytes`); ingress: 16 MiB + 64 KiB |
| Control-plane replies carrying a command and its graph (authorize, prepare-authorize, prepared-authorize, receipt, collection authorize), and the node's request to its helper | 16 MiB + 64 KiB (`MaxRebootAuthorityBytes`) |
| Node completions (retirement result, collection receipt) and the other node reboot requests | 8 MiB (`MaxRebootCompletionBytes`) |
| Project retirement and collection admission, administrator collection repair | 16 KiB |

The 64 KiB envelope allowance covers everything that is not an artifact: the JSON keys, the grant, the collection authority and repair, and the retirement result. `TestRebootWireBoundsCoverMaximalContracts` measures the largest envelope at 7,416 bytes. It also builds the largest valid inventory, 16,384 nodes with a canonical graph of exactly 8 MiB. That inventory's registration request is 8,390,464 bytes, over the former 8 MiB ingress. The registration is the only body above the control plane's 8 MiB guard. It is read only after the session's platform-administrator check, so no other caller can make the control plane buffer it.

Upload time (CKP-19 residual). The control plane's `ReadTimeout` (20 s) is a whole-request deadline, not a per-read one, and the handler's 15 s request context starts before authentication. So the registration upload, the session lookup and the store transaction must all finish within 15 s, and the user client's whole-request timeout is 20 s. The largest valid registration is about 8.4 MB, because the registration envelope beside an 8 MiB graph is a few KiB. Uploading it in time needs about 4.5 Mbit/s sustained from the administrator's host; a slower link fails closed. Retrying the same `shapebox` request name resends the same pinned body, and the store answers a registration it already committed idempotently. These timeouts are not raised for this route.

Inventory all registered fleet routes, ownership prepared/contained/launched records, start/restart/resume intents and results, suspend manifests and artifact provenance, backing pins, checkpoint collection receipts, cold recovery descendants, transfer/export holds and network phase receipts. Include incomplete operations and historical collected records needed to authenticate successors. Never reduce the graph to the latest checkpoint or the currently charged rows.

Each graph node has a kind, operation/owner ID, relative path, exact raw-record SHA-256, device/inode, owner/mode/link count and size; regular payload nodes additionally bind existing publication digest/provenance where available. Edges explicitly name command-parent, manifest-parent, backing, writable-disk, mapped-memory and reservation relationships. Sort nodes by kind/owner/path and edges lexically; reject duplicate IDs/paths/edges and dangling references. Derive bounds from supported lifecycle limits before parsing; do not silently truncate. Hash the canonical graph together with `RootDescriptorSHA256` and old profile identity. Do not include the registration envelope hash: that envelope binds this graph hash afterward.

Immutable records must match exactly. Mutable retained disks need an authenticated ownership identity and a freshly measured inventory digest, distinguished from immutable publication hashes; never invent a pre-reboot digest. Registering an observed digest alone does not establish ownership. Missing provenance remains held. Old ephemeral cgroup/network identities are recorded as old-boot facts, not compared to reused current kernel inode numbers as if they were the same resources. Reject any current conflicting resource; never remove it on a name-only match.

## Journal and accounting boundaries

| Durable state | Action/replay rule | Reservations |
| --- | --- | --- |
| Registration and inventory observed | Read-only pre-admission inspection; bind exact root and graph. This observation does not freeze writers or authorize mutation. | All held. |
| CP fence committed | Admission validates the observed registration, then transactionally denies competing execution; retain pending recovery across node/helper loss. | All held. |
| Registration and inventory revalidated | Under the local exclusive root lock, re-read the exact registered graph after the CP fence. Any difference requires refusal and a newly admitted observation/fence; never silently update the command. | All held. |
| `retirement-intent` fsynced | Revalidate current boot, registration and full graph under exclusive locks. Missing result is uncertainty, not success. | All held. |
| `retirement-complete` fsynced | Replay exact receipt; never rewrite old lifecycle journals or manufacture stop receipts. | Helper projection may release only covered compute, preserving durable accounting provenance. CP compute remains held until result transaction. |
| CP retirement completion | Compare-and-swap exact fence and graph; mark retired operations; record original compute release receipt once. | Release covered vCPU/RAM/overhead only. Logical machine, disk, checkpoint and transfer holds remain. |
| `collection-intent` fsynced | Pin exact selected resources and prove no surviving reference. | Relevant storage remains held. |
| Per-resource deletion and `collection-complete` fsynced | Follow durable collection protocol: unlink only pinned owned objects, fsync parents, retain tombstones/provenance. Resume interrupted deletion from the exact intent; unexplained absence refuses. | Storage remains held until authoritative receipt is accepted. |
| CP collection completion | Validate full receipt and original reservation mapping in one transaction; preserve prior release receipts and reject double release. | Release only collected storage; logical-machine hold ends only after complete typed final deletion. |

Atomic publication requires file fsync, rename and directory fsync. Replay after rename uncertainty completes the durability boundary before returning success. A second reboot before retirement completion invalidates the current-generation authorization; require a fresh command/fence binding the new observed boot while retaining the old incomplete journal as evidence. A completed retirement proof remains historical fact, but later collection still needs current authorization and a fresh root/graph observation. Loss of result delivery is resolved through exact typed lookup, not a second operation that bypasses the first fence.

## Implementation and acceptance sequence

1. Shared bounded DTOs, canonical graph/registration validation, dedicated grant scopes and immutable journal parsing. Negative fixtures include unknown records, foreign roots and incomplete ancestry.
2. Full CP admission/authorization/completion plus node delivery, helper dispatch, CLI and recovery-only root opening. Keep ordinary `inspectRecoveryResourcesMode` boot equality unchanged. Integrate typed results into `readCheckpointProjectionBound`, fleet accounting and `CompleteCheckpointCleanup` without treating retirement as collection.
3. Real Linux filesystem/kernel tests and PostgreSQL lifecycle races: changed boot/root/graph, conflicting current resource, stale grant, concurrent cold/cleanup action, each fsync/crash boundary, replay, second reboot and exact reservation deltas.
4. Installed fresh isolated acceptance: preserve an original CP schema and a multi-checkpoint lineage, interrupt one operation, reboot the isolated VM, register the retained root, retire compute, explicitly collect storage, and verify zero owned debt only after final receipts. Record preservation of unrelated applications and all preexisting quarantines.
5. Assess each existing quarantine separately against the proven contract. Do not remove its original evidence, rewrite its failed result, migrate its database rows manually, or declare normal cleanup merely because the fresh test passed.

The first implementation slice is the complete retirement-only vertical through CP receipt acceptance with disk holds retained. Typed storage collection and installed end-to-end cleanup remain mandatory follow-ups before claiming old-boot recovery complete or using the feature to discharge existing quarantines. This boundary reduces implementation size without weakening the unresolved safety obligations.

## Typed storage collection (implemented, source level)

Status: source implementation with unit, PostgreSQL and Linux-root tests. No installed acceptance. Retirement still releases only compute. Storage, checkpoint and logical-machine holds are released only by this separate typed collection, and only after the helper publishes a durable deletion receipt. The machine row stays `reboot_fenced`/`reboot_retired`: collection never lifts the fence, and the helper registry entry for the root stays in place.

### Authority

| Step | Who | Contract |
| --- | --- | --- |
| Fresh registration | Node administrator, then the original node | Same `NodeID`, root descriptor and old generation as the completed retirement. `validateRebootOwnership` and closure progress are rechecked, so a collected owner can never be silently omitted or re-added. |
| `AdmitRebootCollection` (`POST /v1/projects/{p}/machines/{m}/reboot-collect`, `shapebox reboot-collect --acknowledge-storage-loss`) | Project writer | Needs the current, unsuperseded, **completed** retirement receipt for that machine, a registration confirmed within 30 s, and `storage_loss_acknowledged`. Its selected-owner subgraph (owner profiles, nodes, edges, runtime contexts and fleet identity) must be byte-identical to the retired graph's. The machine must be `reboot_fenced`/`reboot_retired`, with no operation in flight and no unfinished retirement, checkpoint, ordinary-recovery, stop, delete, exec-retirement or file-transfer authority. Snapshots, cold recoveries, and unreleased snapshot or publication restore references refuse. The command binds the exact unreleased holds: machine disk, every checkpoint reservation and every additional resume copy. Only one collection can exist per machine and per retirement. |
| `AdmitRebootCollectionRepair` (`POST /v1/recovery/collections/repair`, `shapebox reboot-collect-repair`) | Administrator | Appends only the next generation (1–16), with a 10-minute window, for the same immutable command. Replaying a generation returns it. A skipped generation, or any generation after completion, refuses. |
| `AuthorizeRebootCollection` (`/v1/nodes/recovery/collection/authorize`) | Original node certificate | The node sends its fresh helper generation. Generation 0 requires the registration's exact current generation, inside the registration window. A repair generation accepts a later boot of the same machine identity. The old boot is never accepted. Every grant rechecks the preconditions and exact hold equality, and is retained in `machine_reboot_collection_grants`. Scope is `linux_reboot_collection`, at most 2 minutes, bound to the authority hash (command plus repair generation), the node, the current generation and the operation. |
| `CompleteRebootCollection` (`/v1/nodes/recovery/collection/complete`) | Original node certificate | Validates the full receipt against the command and graph, and requires a retained grant for the exact generation the receipt names. In one transaction it rechecks the preconditions and the exact holds, then releases each once: machine `disk_released_at` and `released_at` with `reboot_storage_release_receipt`, every bound checkpoint reservation, and a `machine_reboot_collection_copy_releases` row per bound copy (usage and observability exclude these exactly like `checkpoint_resume_copy_releases`, so the release does not depend on that fence-guarded table). Each release statement must affect exactly one row. Replaying the identical receipt is a no-op. Any other receipt refuses. |

Migration `0063_reboot_storage_collection.sql` adds the collection, repair, grant and copy-release tables, all append-only (only a single result write is allowed). It also adds the immutable storage-release receipt column, which can be set only while a typed collection is pending. Suspended machines, whose compute was released before the fence, are accepted only when the immutable fence binding recorded `compute_released`.

### Helper executor (`hostruntime.CollectRegisteredRoot`, `node-agent reboot-collect`)

- **Scope.** The executor collects only the selected owners' `fleet/<owner>/**` and their `fleet/<route>.json` files. A selected node outside that tree (for example `persistent-network` pool records) refuses, as does any graph edge that crosses the selection. Those resources stay held. They are not half-collected.
- **Preconditions on the node.** Before any intent, the executor checks four things:
  - It holds the registry `LOCK_EX` that retirement and preparation also take, and the root's registry entry has a `root.json` equal to the registered root.
  - Its own retirement intent and receipt for exactly `RetirementOperationID` are present and hash-match the command.
  - No other collection of the machine exists, and the registry holds no unknown entries.
  - A pinned full-hash inventory equals the command graph. Inside that pin, a descriptor-relative walk builds the exact plan: every file must be a registered node (inode, owner, mode, one link, size, inventory hash), every special object a registered runtime-context object, and every directory protected. The inventory's metadata revalidation then proves nothing changed since hashing.
- **Old runtime absence.** The current boot must differ from the old boot. A `/proc` scan refuses if any process runs as a selected runtime UID, or if any process root, cwd, executable, open descriptor or mapped file refers to a planned inode. It never signals anything.
- **Journal.** Records sit next to the retirement journal (`<op>.collect-intent.json`, `.collect-quarantined.json`, `.collect-result.json`). They use the same O_TMPFILE → fsync → link → directory-fsync writer. Retirement treats these names as opaque.
- **Quarantine, then delete.** Under the root `LOCK_EX`:
  1. `renameat2(RENAME_NOREPLACE)` moves each owner directory and route into `<root>/.reboot-collect-<op>/`.
  2. The fleet, quarantine and root directories are fsynced.
  3. The executor walks the entire quarantine, rehashes each regular file against the plan, then publishes the quarantined marker. A replay with a marker rehashes every survivor before beginning deletion.
  4. Deletion runs children-first through held directory descriptors. Every unlink rechecks the planned identity, and regular files also recheck their link count and the metadata observed while hashing, including change time. Each emptied directory is fsynced before it is removed.
  5. The quarantine directory is removed and the root fsynced. The receipt is written last.

  A foreign, replaced, symlinked or hard-linked object stops the run and stays in place. Before the marker, an unexplained absence refuses. After the marker, absence is the collection's own progress.
- **Crash safety.** Every durable boundary replays from the journal alone, without the original inventory. A pre-marker replay re-proves the quarantine. A replay with a receipt present returns that receipt unchanged. An expired grant stops at the next boundary, and only an exact repair grant continues. While a quarantine exists, the root deliberately refuses inventory, so no fresh registration can be made from a half-collected root.

### Validation

- Unit: contract binding, scope and cross-reference refusal, exact receipt inventory, repair authority, journal names.
- Linux root (`TestRebootCollection*`):
  - Exact removal with an unrelated peer preserved byte-for-byte and still inventoriable, plus receipt replay.
  - Nine pre-intent refusals: tampered disk, foreign file, hard link, symlinked owner, missing retirement receipt, wrong grant scope, old boot still current, runtime-UID process, mapped disk.
  - Six post-intent tamper cases.
  - An expired grant followed by a repair after a second reboot.
  - Process death (`os.Exit`, no deferred cleanup) at 24 durable boundaries, each converging to one exact receipt.
- PostgreSQL (`TestRebootCollection*`):
  - Admission preconditions.
  - Exact once-only release of machine, checkpoint and resume-copy holds, with exact usage deltas.
  - Forged and unauthenticated receipts.
  - Replay and second-receipt refusal.
  - Immutable history.
  - Repair generations across a second boot.
  - Busy, changed-storage and hold-drift refusal.
  - Sequential collection of two owners on one root.

### Project collection status

A current project member, including a viewer, can check a collection
without creating a request or acknowledging storage loss again.

```sh
shapebox user reboot-collect-status --origin "$ORIGIN" --state-dir "$STATE" \
  --ca-file "$CA" --project "$PROJECT" --machine "$MACHINE" --operation "$OPERATION"
```

Use the operation ID from collection admission. The command makes a fresh
`GET /v1/projects/{project}/machines/{machine}/reboot-collect/{operation}`.
It returns only `project_id`, `machine_id`, `operation_id` and `status`.

- `running` means the control plane has no committed completion. A helper
  may have finished locally or stopped. Do not infer liveness or retry
  permission.
- `succeeded` means the operation and collection record agree on completion
  and the operation receipt references this command and result. The machine
  remains fenced. Only the original node can recover its full receipt with
  `node-agent reboot-collect-receipt`.
- Treat an error as unconfirmed. Verify the identifiers and project
  membership before repeating the read. The query never issues a repair.

See the [local verification](reports/reboot-collection-status-2026-12-14.md)
for coverage and remaining installed checks.

### Remaining gaps

- No installed acceptance (design step 4): a fresh isolated VM reboot, then register, retire, collect, and check zero owned debt.
- Owners with `persistent-network` records (`restricted_ipv4_egress`), or with cross-owner references, are refused. Releasing pool records needs its own typed step.
- After any collection, retiring another owner on the same root needs a new graph. The existing retirement executor requires every prior retirement intent to match the current graph, so retire every owner on a root before collecting any of them.
- Measure the [hashing budget](reports/reboot-collection-hashing-budget-2026-12-14.md) on installed hardware. A large root can exceed the grant before any deletion. The [Linux fixture](reports/reboot-collection-status-2026-12-14.md#quarantine-content-checks) uses small files.
- Power-loss (unsynced page cache) and fsync-error injection are not covered. Only abrupt process death on a live kernel is.

## Version 2 collections bound to typed disposal receipts (source level)

A version 2 checkpoint collection (`checkpoint-collections/<id>.{intent,completed}.json` with `resume_disposals`, and the store's `.collection-intent.json`/`.collected.json` with a `retired` version 2 ownership) is accepted by the reboot inventory and by the control plane only when every reference is bound by digest to the exact typed disposal receipt that produced it. No wire or on-disk format changed: the references already carry the receipt digest, and both sides recompute it from the receipt they authenticate themselves.

- **Shared binder.** `hostruntime.BindResumeDisposalReceipts` (and the collection wrappers) requires, in ownership order, one receipt per retired attempt: a self-valid receipt, of this checkpoint and owner profile, disposing exactly ownership attempt *i*, whose `StoreDisposal()` equals reference *i*. Refusals are typed (`missing`, `extra`, `duplicated`, `invalid_receipt`, `foreign`, `stale`, `substituted`, `invalid_references`).
- **Reboot inventory.** The receipts are the owner's inventoried `persistent-checkpoints/<attempt>.resume-disposed.json`, already bound to their retirement, plan and disposal intent. The `retired` version 2 ownership is accepted only as the ownership of such a completed collection, and its attempts must still be exact retirement receipts. The collection receipt gains `command_parent` edges to the disposal receipts. Version 1 collections are unchanged.
- **Store snapshot.** `checkpoint.ValidateCollectionSnapshot` now also requires the durable intent to carry exactly the receipt's references, as the live store already does.
- **Control plane.** At registration, `validateRebootOwnership` re-binds every version 2 collected checkpoint to its typed rows (`checkpoint_resume_disposals.result`, never intent rows; a transition predecessor disposal is refused) and requires the graph to hold the completed collection record and each disposal receipt in the owner's directory with the raw digest of the control plane's own record. The typed collection plan (`rebootCollectionHolds`) excludes a resume copy as released only when its disposal row's result is the exact typed receipt of that row's command, whose retirement is the retirement row's receipt pinned to the checkpoint's manifest.

## Cleaned ordinary owners: registration and storage-only collection (source level)

Accepting an ordinary source cleanup (`CompleteOrdinaryResumeCleanup`) deletes the machine and releases its machine and checkpoint reservations, but the owner directory on the node keeps the protected history the cleanup executor wrote. Without a rule for it, such a root could never be registered, which also blocked every peer machine on the root. Migration `0067_reboot_cleaned_owner_collection.sql` and the rules below close that gap. Report: [reboot-ordinary-cleanup-family-2026-11-18](reports/reboot-ordinary-cleanup-family-2026-11-18.md).

- **Registration (`validateRebootOwnership` → `rebootCleanedOwner`).** A graph owner without a live reservation is accepted only as a *cleaned owner*:
  - the machine is `deleted`/`deleted` on the registration's node, its reservation fully released and never reboot-receipted, every checkpoint `retired` with its hold released, it was never reboot-fenced and never reboot-collected, and it has an incarnation on the old generation;
  - it has exactly one ordinary cleanup, whose result the control plane accepted, naming this owner as start and disk owner, this node, project, machine and old generation, and the machine's current operation is the failed resume;
  - the graph registers `fleet/<owner>/ordinary-resume-cleanups/<cleanup>.completed.json` as the owner's `result` node whose raw digest equals the control plane's own accepted record.

  Anything else refuses: an unknown owner, a released machine without an accepted cleanup, a pending cleanup, a substituted receipt, another node or generation. A *live* owner whose graph holds any cleanup record is refused too (its cleanup is not accepted). The closure lists cleaned owners apart from reservations (`RebootOwnershipClosure.Cleaned`), and `validateRebootClosureProgress` requires them unchanged. A cleaned owner has no reservation, so it can never be reboot-retired.
- **Host inventory (`reboot_inventory_ordinary_cleanup_linux.go`).** `ordinary-resume-cleanups` is now a supported family. An owner holding it is accepted only as the exact closure of one completed cleanup of its single failed ordinary resume: the receipt; the plan and its 3n shards by digest; execution records in executor order (`ordinaryCleanupProgressStep`), the latest producing the receipt; the source chain rebuilt from the retained records with the executor's own rule (`ordinaryCleanupChainFrom`) and the plan totals (`ordinaryCleanupPlanChainFrom`); every store collection the cleanup performed (`checkpoint.ValidateOrdinaryTerminalCollectionSnapshot` for the terminal checkpoint, `checkpoint.ValidateCollectionSnapshot` for accepted predecessors), with retained provenance and the failed claimant's untouched `resume_claimed` ownership; the absence of every shard tree and of any entry in `persistent-disks`, `checkpoint-captures` and `ordinary-resume-quarantine`; and the failed-copy disposal's preserved objects bound to the objects the cleanup plan pinned before removing them. Staged, foreign, orphan, nested, second-cleanup and later-execution records refuse. Every record is an owner-private node, so typed collection removes them with the owner.
- **Collection (version 2 `RebootCollectionCommand`).** `AdmitRebootCollection` on a cleaned owner of a fresh confirmed registration creates version 2 authority: `CleanedOwner` binds the cleanup operation, the typed result digest and the raw record digest (checked against the graph by `ValidFor`), there is no retirement and the reservation set is empty. The row names `cleanup_operation_id` instead of `retirement_operation_id` (exactly one, enforced by a check constraint; an insert trigger requires an accepted cleanup of that machine, released and never fenced). Every grant and the completion recheck the cleaned preconditions and the exact binding. Completion records the receipt and releases nothing. On the node, `CollectRegisteredRoot` refuses if any retirement journal names the machine or its owner; when no registry entry exists yet it creates the same root fence a retirement would, inside the pinned inventory and before its intent (an interrupted empty entry is recovered as retirement does). The quarantine, deletion and receipt steps are the existing ones.
- **Order with peers.** Either order works: collecting the cleaned owner first leaves the peer retirable from a fresh registration; retiring the peer first leaves the cleaned owner collectable on the same registry. A registration that still shows a collected cleaned owner refuses.

## Transition history: refused, cross-generation (source level)

A root that holds any checkpoint execution-environment transition history is refused at registration, on both sides, for every family and phase. The root, and with it every peer machine on it, stays held and unregistered. Report: [reboot-inventory-transition-group-2026-11-19](reports/reboot-inventory-transition-group-2026-11-19.md).

- **Why no phase can be bound.**
  - A transition resumes a checkpoint captured on a source node generation into a target generation. `ResumeTransitionProof.ValidFor` requires that the target differs from the source.
  - Transition admission records the attempt as a `machine_incarnations` row on the target generation, after the source's incarnations.
  - Everything in this contract is single-generation:
    - a registration binds exactly one `OldGeneration`;
    - the inventory requires every suspend of an owner to name it;
    - `validateRebootOwnership` requires every incarnation of every graph owner to be on it, and never lets a held owner be omitted.
  - So a transition-admitted machine is unregistrable under either generation, at whatever phase the transition reached. That includes the control-plane-settled collected transition whose successor is suspended, and an attempt admitted but never delivered, which leaves no transition record on the host at all. A cleaned (deleted, released) transition owner is no longer held, so this rule does not apply to it; its root is refused by the host instead (the retained `checkpoint-transition-deletions` family), and `rebootCleanedOwner` accepts only an ordinary cleanup.
  - Binding transition history needs a reviewed multi-generation reboot contract: the registration, fence, graph and retirement would bind a source/target generation pair. That is a design change, not a binding exercise. Proposal (not implemented): [design/multi-generation-reboot-contract.md](design/multi-generation-reboot-contract.md).
- **Host inventory.** `RecoveryRefusalTransitionHistory` (`transition_history_cross_generation`) names the offending path for each of these, before any owner record is bound (families during the walk; phases and metadata right after it, lexicographically first, reading only the metadata's `version` header):
  - every `checkpoint-transition-*` family;
  - the 10 `.transition-*` phases in `persistent-checkpoints`;
  - the store's version 3 transition ownership and transition collection metadata (`<id>.ownership.json`, `<id>.collection-intent.json`, `<id>.collected.json`) in `checkpoint-artifacts`.

  A source-scan guard parses the runtime and store sources and requires every string literal or constant concatenation containing `.transition-` to be exactly a refused phase, so a phase name assembled at run time from a `.transition-` fragment cannot appear unclassified. A cross-family corpus test checks precision in every supported history group: exact transition records get the typed reason, near misses (case, id shape, unknown phase, wrong family, nesting, symlinks, other versions or names) keep their pre-existing refusal. A transition record under a name without `.transition-` stays refused by the existing validators, only untyped.
- **Control plane.** No new rule. `TestRebootRegistrationRefusesTransitionAdmittedOwner` drives `RegisterRebootRoot` with the incarnation row transition admission writes; `TestTransitionAdmissionIncarnationIsCrossGeneration` pins, on the real admission transaction, that admission writes exactly that row on the target generation. The registration is refused, with nothing written, for:
  - the source generation and the target generation;
  - the full graph, and a graph that omits the transitioned owner.

  Removing the emulated admission rows makes the identical registration succeed. Registration binding and the collection plan already refuse a transition predecessor disposal in place of a resume disposal receipt (`rebootTypedResumeDisposals`), and that is unchanged.
