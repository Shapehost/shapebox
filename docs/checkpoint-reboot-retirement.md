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
| `AdmitRebootCollection` (`POST /v1/projects/{p}/machines/{m}/reboot-collect`, `vmctl reboot-collect --acknowledge-storage-loss`) | Project writer | Needs the current, unsuperseded, **completed** retirement receipt for that machine, a registration confirmed within 30 s, and `storage_loss_acknowledged`. Its selected-owner subgraph (owner profiles, nodes, edges, runtime contexts and fleet identity) must be byte-identical to the retired graph's. The machine must be `reboot_fenced`/`reboot_retired`, with no operation in flight and no unfinished retirement, checkpoint, ordinary-recovery, stop, delete, exec-retirement or file-transfer authority. Snapshots, cold recoveries, and unreleased snapshot or publication restore references refuse. The command binds the exact unreleased holds: machine disk, every checkpoint reservation and every additional resume copy. Only one collection can exist per machine and per retirement. |
| `AdmitRebootCollectionRepair` (`POST /v1/recovery/collections/repair`, `vmctl reboot-collect-repair`) | Administrator | Appends only the next generation (1–16), with a 10-minute window, for the same immutable command. Replaying a generation returns it. A skipped generation, or any generation after completion, refuses. |
| `AuthorizeRebootCollection` (`/v1/nodes/recovery/collection/authorize`) | Original node certificate | The node sends its fresh helper generation. Generation 0 requires the registration's exact current generation, inside the registration window. A repair generation accepts a later boot of the same machine identity. The old boot is never accepted. Every grant rechecks the preconditions and exact hold equality, and is retained in `machine_reboot_collection_grants`. Scope is `linux_reboot_collection`, at most 2 minutes, bound to the authority hash (command plus repair generation), the node, the current generation and the operation. |
| `CompleteRebootCollection` (`/v1/nodes/recovery/collection/complete`) | Original node certificate | Validates the full receipt against the command and graph. In one transaction it rechecks the preconditions and the exact holds, then releases each once: machine `disk_released_at` and `released_at` with `reboot_storage_release_receipt`, every bound checkpoint reservation, and a `machine_reboot_collection_copy_releases` row per bound copy (usage and observability exclude these exactly like `checkpoint_resume_copy_releases`, so the release does not depend on that fence-guarded table). Each release statement must affect exactly one row. Replaying the identical receipt is a no-op. Any other receipt refuses. |

Migration `0062_reboot_storage_collection.sql` adds the collection, repair, grant and copy-release tables, all append-only (only a single result write is allowed). It also adds the immutable storage-release receipt column, which can be set only while a typed collection is pending. Suspended machines, whose compute was released before the fence, are accepted only when the immutable fence binding recorded `compute_released`.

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
  3. The executor proves that the whole quarantine tree equals the plan, then publishes the quarantined marker.
  4. Deletion runs children-first through held directory descriptors. Every unlink rechecks the planned identity, and files also recheck their link count. Each emptied directory is fsynced before it is removed.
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

### Remaining gaps

- No installed acceptance (design step 4): a fresh isolated VM reboot, then register, retire, collect, and check zero owned debt.
- Owners with `persistent-network` records (`restricted_ipv4_egress`), or with cross-owner references, are refused. Releasing pool records needs its own typed step.
- After any collection, retiring another owner on the same root needs a new graph. The existing retirement executor requires every prior retirement intent to match the current graph, so retire every owner on a root before collecting any of them.
- Lost delivery after CP completion is read through `node-agent reboot-collect-receipt`. There is no project-facing status read yet.
- The quarantine re-proof checks identity, ownership, link count, size and mtime, not a second full content hash. Content is hashed once, under the inventory pin, and that pin's metadata revalidation runs before the intent.
- Power-loss (unsynced page cache) and fsync-error injection are not covered. Only abrupt process death on a live kernel is.
