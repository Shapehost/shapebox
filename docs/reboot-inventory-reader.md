# Read-only retained-root inventory: initial implementation

Status: implementation and focused verification in progress. This is the next foundation after the [retirement contract](checkpoint-reboot-retirement.md), not authorization, reboot fencing, executor recovery, collection or quota release. Existing quarantines remain held.

`InspectRecoveryInventory` accepts the registered root descriptor, original fleet profile/limits and host generation, authenticated node identity and original CP owner/project/machine claims. The API checks consistency, not authentication of those supplied claims. No ordinary fleet/manager is opened. The Linux reader opens the protected ancestor chain without symlinks, acquires nonblocking shared locks on existing directory FDs, enumerates relative to held FDs, and hashes regular files. It neither creates files nor repairs journals. A second enumeration/hash pass under retained locks and named-root identity checks rejects observed changes. Unsupported platforms refuse.

Limits: 16,384 total directory entries (including directories), 128 GiB total bytes hashed per pass, 1 MiB per metadata file and 8 MiB aggregate metadata. The final graph must additionally satisfy its existing node, edge, owner and canonical byte limits. Cancellation is checked during traversal and payload reads. Inputs exceeding any limit are refused, never truncated. Files must have a single link; nonregular objects, symlinks, mount-device changes and writable foreign namespaces refuse. A leftover Unix API socket therefore remains unsupported in this first increment.

## Coverage and refusal boundaries

| Family | Initial behavior |
| --- | --- |
| `runtime-base-profile.json` | Exact typed workspace/base-profile binding, represented as nonselected root context in the graph. |
| `fleet/<operation>.json`, `fleet/<owner>/` | Every route is decoded; canonical owner and restart/resume aliases resolve explicit CP owner claims, exact base profile and derived runtime identity. Directory identities are bound. |
| `persistent` | Ordinary starting/running, completed stop and stop-intent records; exact command/profile/status phase checks. Unfinished stop and unsupported phases refuse. |
| `persistent-ownership` | Prepared/launched and optional containment records; exact old boot, helper/runtime provenance and observed retained file/directory identities. Missing launched proof refuses. |
| `persistent-lineage` | Complete five-phase ordinary restart, exact predecessor/successor/command/generation and source disk-seal identities. Typed retired predecessor must be absent; incomplete phases refuse. Cold-origin restart refuses. |
| `persistent-checkpoints` | Complete no-NIC suspend and warm-resume intent/result pairs with matching route, manifest and exact prepared/launched runtime identities. Since CKP-102, a completed pre-claim abort (`<resume>.abort-intent.json` with its `.aborted.json`) is accepted as a closed, non-resumable record (see [Completed abort closure](#completed-abort-closure-ckp-102)). Cold recovery records (`.cold-*`) and the reserved `.damage-fenced.json` refuse with typed reasons naming CKP-10 Q6. Recovered exit, cold origins, incomplete phases and additional stop/exit histories currently refuse. |
| `checkpoint-artifacts` | Manifest, ownership, original publication provenance and all four published payloads verified against retained bytes and observed directory/file inodes. Ownership is validated directly from the held snapshot using the existing pure validator; no nested store lock is acquired. |
| `guest-exec` | Root-owned 0700 directory and 0600 permanent intent/result/expired records; exact exec/hash/start-operation binding to an authenticated owner route and prepared runtime. Intent-only remains unknown; interrupted expiry may retain both result and tombstone. No expiration, replay or output removal occurs. Since 2026-11-26 (CKP-06) also the windowed writer's form: version 2 intents (request window ≥ the live reader's floor), the exact retirement version the writer sets (1 only on a completed version 2 result, 0 on every other result and tombstone) and `<exec>.terminal.json` equal to the entry `preserveExecTerminal` derives; see the family audit below. |
| `exec-retirement` | Added 2026-11-26 (CKP-06). The committed retention fence only: `state.json` with its receipt, valid as `readExecRetirement` validates it, naming this owner, the registering node and the old generation, with no record of a retired entry left. A pending successor, a command without receipt or an empty directory refuses `unfinished_exec_retirement`. |
| `guest-files` | Added 2026-11-27 (CKP-06). Root-owned 0700 directory and 0600 permanent `<id>.{intent,result,expired}.json` records, each the canonical encoding the writer wrote; intents bound to a start route of this owner with a prepared runtime of the old boot. Accepted only when closed: a completed or rejected result, or the exact expiry tombstone `fileExpire` derives (beside it the result `fileExpire` had not yet removed, valid, unknown or empty). An intent alone, an unknown outcome without a tombstone and a record left empty by an interrupted write refuse `unfinished_guest_file`; see [Guest file journal adapter](#guest-file-journal-adapter-ckp-06). |
| `persistent-recovery` | Added 2026-11-26 (CKP-06). Operator dead-owner recovery: `<start>.intent.json`, `<start>.receipt.json` and the `persistent/<start>.stopped.json` they publish, accepted only as that closed triple derived from the retained start and prepared records. An intent without receipt, or a receipt without its stopped record, refuses `unfinished_dead_owner_recovery`. |
| `checkpoint-captures` | Present complete known payloads must match the corresponding published manifest; unknown files refuse. |
| `persistent-disks` | Exact prepared root/data disk identities, sizes and ownership; work-directory firecracker/jailer pins (root-owned 0555), jailed executable identity, kernel and optional initrd pins (runtime-owned 0600); warm immutable memory/state backing payloads. Other files and unsupported object kinds refuse. |
| `persistent-shutdown` | Added 2026-11-23 (this table omitted it; every authorized stop writes it, so every such root was refused). Root-owned 0700 directory; `<start>.{intent,request,fallback}.json` accepted only as the exact closure of a completed authorized stop: `persistent/<start>.stopped.json` carries the final evidence and each record equals the phase derived from it. Unfinished, substituted or unbound records refuse with typed reasons. See [reboot-inventory-shutdown-deletions-2026-11-23.md](reports/reboot-inventory-shutdown-deletions-2026-11-23.md). |
| `persistent-deletions` | Still refused, since 2026-11-23 with the typed reason `deleted_owner_history`: only a completed delete writes it, and the control plane has no registration class for a deleted, released owner (same report). |
| `checkpoint-cold-recovery`, `checkpoint-cold-launch-recovery`, `checkpoint-cold-contained-recovery`, `checkpoint-cold-disposal` | Refused with the typed reason `cold_recovery_history_ckp10_q6`, as are the source-side `.cold-*` records. Registering them means deciding whether a disk pair derived from a pre-reboot checkpoint may keep booting a fresh owner after the reboot: CKP-10 open question Q6 ([design](design/checkpoint-damaged-recovery.md) §6). The control plane also refuses a machine with cold recovery rows. The reserved CKP-10 damage fence `persistent-checkpoints/<resume>.damage-fenced.json` (no writer yet) is refused with the typed reason `damage_fence_ckp10_q6`. Both are refused by name before any owner record is bound, so no other validator's failure can mask the typed reason. |
| `checkpoint-deletions` | Refused with the typed reason `checkpoint_cleanup_history`. Only a completed checkpoint delete writes it, and after an abort it is the only writer of an integrity-marked collection receipt. The control plane completes the delete by deleting the machine and releasing its holds, so the owner is a deleted owner with checkpoint history: it has no registration class or storage-only collection variant (decision B of [reboot-deleted-owner-registration.md](reboot-deleted-owner-registration.md)). CKP-102 remainder. |
| Other collections and cleanup journals | Explicit refusal pending semantic adapters; never silently omitted or represented as successful recovery. The family audit below gives each one's current verdict and reason. |
| Qualification, network pool/rebind, export/import/restore and paired-snapshot families | Explicit refusal, including otherwise empty unsupported directories. These need separate complete adapters before the real retained lab roots are eligible. Since 2026-11-26 each refuses with a typed reason naming its blocker (family audit below). |

## Family audit (CKP-06, 2026-11-26)

Every durable record family a helper or node writes under the registered root or an owner directory, with the reader's verdict on `codex/network-retention-integration` after this change. `TestRebootInventoryFamilyAuditCoversWriters` scans the runtime sources for every directory literal joined to a workspace, target or source directory (and every `checkpointDirectory`/`Mkdirat` name), resolves a family joined by a string constant (such as `fleetRetiredRouteFamily`) to its literal, and fails on one the audit does not classify. Since #756 (CKP-06 A0) it also matches a `.json` record file joined to a workspace, because the walk meets such a file at the same depth as a family directory. `TestRebootInventoryRefusesUnadaptedFamiliesByName` places each refused family as an empty directory, or as a `{}` record for a file family, and requires its exact reason and path. Line references are to `internal/hostruntime` at this revision.

**Verdicts.** *Accepted*: an adapter binds the family's exact writer output. *Typed*: refused with a reason naming the blocking decision or finding. *Generic*: refused as `unsupported_family` (owner) or `unsupported_root_context` (root). Walk order: root child (`reboot_inventory_linux.go:91-95`, table `reboot_inventory.go:199`), then owner family by name: transition (`:107-108`), `persistent-deletions` (`:110-111`), #675's `checkpoint-deletions` (`:113-114`) and cold families (`:116-117`), typed table (`:119-120`, table `reboot_inventory.go:180`), otherwise generic (`:122`). Accepted families are listed in `inventorySupportedFamily` (`reboot_inventory_linux.go:474`). After the walk, #675's `refuseColdRecoveryHistory` (`reboot_inventory_checkpoint_abort_linux.go:281`) refuses the source-side `.cold-*` and `.damage-fenced.json` phases by name before any owner is bound.

### Owner directory families (`fleet/<owner>/…`)

| Family | Records | Writer | Introduced | Verdict | Evidence |
| --- | --- | --- | --- | --- | --- |
| `persistent` | `<op>.{intent,started,stop-intent,stopped}.json` | `persistent.go`, `persistent_linux.go` | first runtime | Accepted | `reboot_inventory_linux.go:516` |
| `persistent-ownership` | `<op>.{prepared,launched,containment}.json` | `persistent_ownership.go` | first runtime | Accepted | `:549` |
| `persistent-lineage` | five restart phases | `persistent_restart.go` | ordinary restart | Accepted (cold origin refused) | `:570` |
| `persistent-checkpoints` | suspend/resume pairs, exits, resume-retirement and ordinary-resume phases | `persistent_checkpoint*.go` | #108 | Accepted for the listed phases, and since #675 (CKP-102) the completed pre-claim abort pair (`.abort-intent`/`.aborted`) as a closed, non-resumable record; the source-side `.cold-*` phases typed `cold_recovery_history_ckp10_q6` and the reserved `.damage-fenced.json` typed `damage_fence_ckp10_q6` (#675, CKP-10 Q6); other phases generic `unsupported checkpoint phase` (`:664`) | `:591`, `reboot_inventory_checkpoint_abort_linux.go:73`, `:122`, `:281`, `reboot_inventory_resume_retirement_linux.go:60`, `reboot_inventory_ordinary_resume_linux.go:72` |
| `checkpoint-artifacts`, `checkpoint-captures` | manifest, ownership, provenance, payloads | checkpoint store | #108 | Accepted | `reboot_inventory_linux.go` checkpoint loop |
| `persistent-disks` | runtime tree, jail, disks, pins | `persistent_linux.go` | first runtime | Accepted | runtime loop of `validateOwner` |
| `persistent-network-released` | `<op>.json` tenant network tombstones | `tenant_network_retention_linux.go` | #635 | Accepted (#635) | `reboot_inventory_network_linux.go:200` |
| `persistent-shutdown` | `<start>.{intent,request,fallback}.json` | `persistent_shutdown.go` | #64 | Accepted as the closure of a completed authorized stop (#598) | `reboot_inventory_shutdown_linux.go:64` |
| `persistent-recovery` | `<start>.{intent,receipt}.json` | `persistent_recovery.go` (`recoverStopped`) | #63 | **Accepted (this change)** as the closed triple with `persistent/<start>.stopped.json` | `reboot_inventory_persistent_recovery_linux.go:37` |
| `persistent-deletions` | `<op>.{intent,receipt}.json` | `persistent_delete.go` | #34 | Typed `deleted_owner_history`: CKP-99 deleted-owner class, CKP-38 accounting decision | `reboot_inventory_linux.go:110` |
| `persistent-restarts` | none | no writer in this tree; live readers require it empty | pre-lineage | Typed `restart_ownership_history` | `reboot_inventory.go:186` |
| `guest-exec` | `<exec>.{intent,result,expired}.json`, and since the retention fence `<exec>.terminal.json` | `guest_exec.go`, `guest_exec_retirement.go` (`preserveExecTerminal`) | #44; windowed form #137 (`3819e7b4`) | Accepted; **windowed version 2 form accepted by this change** (it was refused as `guest exec intent binding` / `record name or bound`) | `reboot_inventory_exec_linux.go:13`, `:116` |
| `exec-retirement` | `state.json` (`state.pending.json` transient) | `guest_exec_retirement.go` (`RetireExec`) | #137 (`3819e7b4`) | **Accepted (this change)** when committed with receipt; unfinished typed `unfinished_exec_retirement` | `reboot_inventory_exec_retirement_linux.go:37` |
| `guest-exec-jobs` | job start intents | `guest_exec_job.go` | #434 | Accepted | `reboot_inventory_exec_linux.go:140` |
| `guest-files` | `<id>.{intent,result,expired}.json` | `guest_file.go` (`PersistentManager.File`, `fileExpire`) | #51 | **Accepted (2026-11-27)** when closed; unfinished typed `unfinished_guest_file`, tamper `guest_file_record` / `guest_file_binding` (it was typed `guest_file_history`) | `reboot_inventory_guest_files_linux.go:65`, `:119`; call `reboot_inventory_linux.go:1128` |
| `checkpoint-network` | restricted-network rebind journal | `checkpoint_network_journal.go`, `checkpoint_network_linux.go` | `f051e280` | Typed `restricted_checkpoint_network_history`: needs composition with the tenant pool records; #635 keeps checkpoint-form owners `owner_fenced` for the same unresolved conflict (CKP-06 remainder) | `reboot_inventory.go:180` |
| `publication-import-allocation` | `NN.{kind}.json` allocation journal | `publication_import_allocation_linux.go` | #75 | Typed `snapshot_publication_history` (also refused at the root) | `reboot_inventory.go:180` |
| `restore.json`, `restore-prepared.json`, `publication-import.json`, `publication-import-prepared.json`, `publication-import-disks.json` (files in the owner directory) | snapshot restore and publication import markers, import disk pair | `persistent_snapshot_restore.go:232`, `:237`; `publication_import.go:185`, `:191`, `:299`, `:303`; `publication_import_allocation_linux.go:437` | #65, #74, #75 | **Typed `snapshot_publication_history` (#756, CKP-06 A0)**. They were generic `unsupported_family`, because the audit scanned only directories. Their adapter is slice R1 of the [remaining-families design](design/reboot-inventory-remaining-families.md). That design names only the two `-prepared` files. The file scan found the other three | `reboot_inventory.go:190` |
| `checkpoint-collections`, `checkpoint-cleanup-files` | completed collection pairs and cleanup plans | `checkpoint_collect*.go` | `8d5fec82`; disposal binding #427 | Accepted (completed pairs only) | `reboot_inventory_collections_linux.go:17` |
| `checkpoint-deletions` | checkpoint cleanup `intent`/`completed` | `checkpoint_cleanup_manager.go` | #108 | Typed `checkpoint_cleanup_history` (#675; CKP-102 remainder: checkpoint-deleted owner class, decision B of the deleted-owner design) | `reboot_inventory_linux.go:113` |
| `checkpoint-cold-recovery`, `checkpoint-cold-disposal`, `checkpoint-cold-launch-recovery`, `checkpoint-cold-contained-recovery` | cold allocation, disposal, launch and contained records | `checkpoint_cold_*.go` | #116, #117, #118, #122 | Typed `cold_recovery_history_ckp10_q6` (#675; blocked on CKP-10 Q6) | `reboot_inventory_linux.go:116`, `reboot_inventory_checkpoint_abort_linux.go:266` |
| `checkpoint-resume-retirements`, `checkpoint-resume-quarantine`, `checkpoint-resume-disposals` | resume retirement group | `checkpoint_resume_retirement_linux.go`, disposal | #211 (composed by #381) | Accepted (#413) | `reboot_inventory_resume_retirement_linux.go:98` |
| `checkpoint-resume-retirement-refusals` | CKP-103 refusal tombstone | `checkpoint_resume_retirement_refusal_linux.go` | #674 | Accepted (#674) | `reboot_inventory_resume_retirement_linux.go:437` |
| `ordinary-resume-recovery`, `ordinary-resume-disposals`, `ordinary-resume-quarantine` | ordinary recovery group | `ordinary_resume_*_linux.go` | #303 and successors | Accepted (#424) | `reboot_inventory_ordinary_resume_linux.go:134` |
| `ordinary-resume-cleanups` | ordinary cleanup journal | `ordinary_resume_cleanup_journal_linux.go` | #311 | Accepted for cleaned owners (#437) | `reboot_inventory_ordinary_cleanup_linux.go:85` |
| `retired-routes` | retired fleet route copies | `fleet_route_retired.go` | #653 | Accepted | `reboot_inventory_retired_routes_linux.go:41` |
| `checkpoint-transition-*` (9 families, 10 phases) | transition records | `checkpoint_transition_*` | transition group | Typed `transition_history_cross_generation`: multi-generation reboot contract | `reboot_inventory_linux.go:107`, `reboot_inventory_transition_linux.go:50` |

### Registered-root children and outside-root state

| Location | Writer | Introduced | Verdict | Evidence |
| --- | --- | --- | --- | --- |
| `runtime-base-profile.json`, `fleet/<op>.json` | fleet | first runtime | Accepted | `reboot_inventory_linux.go:91` |
| `persistent-network/` (ordinary and qualification pool claims) | `network_pool_linux.go` | restricted network | Accepted (released qualification claims, retained ordinary claims) | `reboot_inventory_network_linux.go:14`, `reboot_inventory_qualification_pool_linux.go:14` |
| `qualification/{operations,runs}` | `qualification_lane.go`, history retention | #243, #557 | Accepted (closed version 2 pairs, lone receipts) | `reboot_inventory_qualification_linux.go:13` |
| `qualification-provenance/` | `qualification_provenance_files.go`, `qualification_provenance_binding.go`, retention prune | #243, #557 | **Accepted (#756, CKP-06 P1)** as unbound root context: see [Qualification provenance](#qualification-provenance-ckp-06-p1-2026-11-27). It was typed `qualification_provenance_history` | `reboot_inventory_qualification_provenance_linux.go:29` |
| `paired-snapshots/`, `snapshot-exports/`, `snapshot-restores/`, `publication-import-aborts/`, `publication-import-allocation/` | `persistent_snapshot_*.go`, `publication_import_*` | #65, #69, #74, #75 | Typed `snapshot_publication_history`: fleet-wide paired snapshot and publication state with no reboot registration class (CKP-06 remainder) | `reboot_inventory.go:199` |
| `operations/`, `runs/` (legacy single-manager smoke journal) | `journal.go`, `fence.go` | pre-fleet | Generic `unsupported_root_context` | `reboot_inventory_linux.go:95` |
| Tenant network pool retention: pruned pool records, owner tombstones in `fleet/<owner>/persistent-network-released/<op>.json` | `tenant_network_retention_linux.go` | #635 | Accepted by #635's own adapter (released tombstones bound to the owner's stopped allocation) | `reboot_inventory_network_linux.go:200` |
| CKP-12 console tail `/var/lib/agents-cloud-helper/console/<owner>/<runtime>.log` | `console_tail_linux.go:61` | #663 | Outside the registered root by design; never inventoried, never removed by a teardown | `console_tail_linux.go:41` |
| CKP-22 host-stack baseline `<data dir>/service-agent/` | `serviceinstall/host_stack.go` | #664 | Outside the registered root (installer data dir, beside `workspace/`); r4 teardown binds it | `internal/m3teardown/m5_plan.go:102` |

### Qualification provenance (CKP-06 P1, 2026-11-27)

Every node that renews qualification writes `<challenge>.capture.json` into `<root>/qualification-provenance/` about every 14.5 minutes. After control-plane acceptance it also writes `<challenge>.accepted.json`. Until #756 the inventory refused every such root as `qualification_provenance_history`. The adapter (`validateQualificationProvenance`) accepts the directory as **nonselected, unbound root context**, and only in the exact forms its writers and its prune leave:

- The directory is root-owned 0700, with no subdirectory or special object. It may be empty, because the writer creates it before its first record. It holds at most 256 captures and 512 entries, the writer's own ceiling.
- Each record is `<id>.capture.json` (at most 64 KiB) or `<id>.accepted.json` (at most 4 KiB), with `<id>` an operation ID. Each is single-link, root-owned and 0600. Its bytes are the canonical `json.Marshal` of the decoded value, so an escaped, case-folded, reordered, indented or extended encoding refuses.
- A capture is `Valid()`. It is named for its receipt's challenge and names this root's own inode as `Root` workspace, because the writer writes only while its root pin matches. It holds no process identity.
- An acceptance has version 1, is `Valid()`, names its challenge and this node, and is `ValidFor` its capture when the capture is present. An acceptance without its capture is accepted, because the prune removes the capture first. The grant signature is not verified as authority, as in the retention scan (`readQualificationAcceptanceData`).
- An empty record (a writer's poisoned record) or one that is not complete JSON refuses `unfinished_qualification_provenance`. Any other name, object or record refuses `qualification_provenance_record`.

The graph gets one `qualification-provenance` node per record. The node has no owner. `RecoveryGraph.Valid` refuses any edge to or from one, and refuses the kind outside the directory. So the graph states "these bytes were present". It never states that "helper PID P ran binary H", and the paragraph on PID-to-binary linkage below stays true. The adapter reads only the held snapshot. It never calls the writers, the prune or the lane journal, and it authorizes nothing. A capture from an earlier boot is accepted as observed. Whether one may serve as a transition source after the reboot is for the multi-generation contract. A control plane that predates the kind refuses the graph through `RecoveryGraphNode.valid()`. That is the same fail-closed outcome as before. No field, graph version or wire format changes.

Tests (`reboot_inventory_qualification_provenance_linux_test.go`) drive the real `captureQualification`, `AcceptQualificationProvenance` and `pruneQualificationProvenance` against an inventory fixture root. They cover the steady state, an empty directory, an orphan acceptance and a completed prune. They also check that the rest of the graph is unchanged by the directory and that inspection leaves every byte in place. 32 tamper cases cover names, objects, modes, owners, alternative encodings, foreign root, challenge and node bindings, sizes and the ceiling, and the unfinished cases cover poisoned and torn records. A graph-rule test covers the node kind's owner, mode, size, path and edge rules.

### Why the two new adapters are safe now

Both families are terminal and closed, their exact writer output is checked byte for byte from the captured snapshot, and neither touches an undecided question (CKP-10 Q6 cold recovery, Q8 digest trust, CKP-38 deleted-owner accounting):

- The exec retention fence only removes acknowledged, expired private output and keeps a replay floor. A committed receipt means every entry of the batch was removed; the inventory proves none remains and records the fence as observed. The CP rows it settles (`machine_execs`, `exec_helper_retirements`) are fenced by migration 0047 triggers.
- Dead-owner recovery is a local root operator action with no control-plane row. Its receipt is the stop proof of an owner the CP still reserves, so the owner registers like any stopped runtime; its disks and runtime tree are bound exactly as for an ordinary stop.

Positive tests use the real writers (`PersistentManager.Exec`, including a windowed exec whose transport fails, `RetireExec`, `recoverStopped`); tamper tests cover each binding (including every terminal field and a retirement-marked unknown result), unfinished states, unknown names, hard links and symlinks (`reboot_inventory_exec_retirement_linux_test.go`, `reboot_inventory_persistent_recovery_linux_test.go`). The single-generation binding of the fence (`NodeGenerationSHA256` equal to the old generation) refuses a fence committed under an earlier generation; that refusal is fail-closed and is the multi-generation contract's to lift.

### CP fence coverage (CKP-07)

Every CP table behind a family above is fenced or classified: the 0047 triggers cover `machine_execs`, `exec_helper_retirements`, `machine_files` (guest files), `machine_checkpoint_cold_recoveries`, `machine_deletions` and the publication tables; 0062 covers the 0048–0059 history tables (including `checkpoint_resume_retirements`, which 0075 alters for CKP-103 refusals); `machine_exec_jobs` (0066) and `checkpoint_transition_cancellations` (0068) carry their own triggers; `checkpoint_resume_failures` (0074, CKP-12) is exempt with its reason in `migrations/reboot_fence_completeness_integration_test.go`. Dead-owner recovery, the console tail and the host-stack baseline have no machine-scoped CP state. No migration is needed; the next free number is 0077 (0076 is `node_certificate_issuer`).

The observed retained lab root includes qualification, persistent-network and guest-exec families, and sustained-cycle history includes collected and exited checkpoints. Consequently this initial reader **cannot inventory that quarantine successfully**. A synthetic ordinary/warm filesystem test does not change that boundary. Subsequent increments must cover those real families and interrupted cold/launch states before an old quarantine can be considered for retirement.

The pure `checkpoint.Ownership.ValidFor` method checks an already-read record against its manifest. It performs no filesystem access or authorization. Calling the locking checkpoint-store reader while the inventory walker held shared directory locks caused a disposable test deadlock; the corrected reader validates the bytes it already owns without dropping exclusion or raising timeouts.

Focused tests use actual protected temporary directories, real inode identities and file bytes, multiple owners/projects, completed restart records, and warm checkpoint payload/backing files. They do not start a VMM, touch a quarantine, infer executor death, or release CP reservations. Linux-root execution evidence and final source-review status must be recorded separately from compilation and native structural tests.

The `d004b33` Linux-root fixture run passed after the nested-lock correction, but review found that its synthetic layout omitted real runtime staging binaries/kernel/initrd and publication provenance. The follow-up fixture creates those exact pinned files and uses the actual checkpoint publisher to generate provenance, with missing/corrupted artifact and substituted-provenance rejection cases. Execution and review of that follow-up are recorded below; the earlier pass alone does not qualify the corrected layout.

### Guest file journal adapter (CKP-06)

Added 2026-11-27. `inspectGuestFiles` (`reboot_inventory_guest_files_linux.go`) reads the held snapshot only; it never calls the live `fileInventory`, which expires results and writes tombstones. It follows the earlier forwarding-drain verifier (`internal/serviceinstall/forwarding_files_linux.go`, [report](reports/forwarding-guest-files-drain-2026-11-15.md)) but binds each intent to a start route of this owner with a prepared runtime of the old boot instead of a stopped record, so a root whose runtime was running at the reboot is covered.

- **Records.** The directory is the writer's root-owned 0700 directory with no nested directory. Every file is `<id>.intent.json`, `<id>.result.json` or `<id>.expired.json`, root-owned 0600, single-link, at most 65,536 bytes, at most 1,024 file IDs, and the canonical JSON encoding of its type (so exactly what `writeExclusive` wrote; unknown fields, reformatting and partial bytes refuse `guest_file_record`).
- **Intent.** Version 1, the file ID of its name, a command digest, UTC times, and a retention window the writer can produce (`RetainUntil` after `StartedAt` by at most command lifetime + result lifetime + 5 s). The intent records only the command hash, so the action, name and payload are not reconstructed.
- **Result.** It names its intent's file ID and command hash (`guest_file_binding` otherwise). A completed result has the shape `guestfile.Result.ValidateFor` requires of a put receipt (no bytes) or a get payload (exact size and hash; empty content uses the empty-content hash), with guest timestamps ordered only against each other. A rejected or unknown result carries no content, one of `ValidateFor`'s error codes, and the writer's own UTC host completion time, not before the intent.
- **Tombstone.** Byte for byte the result `fileExpire` derives from the intent (`rejected`/`result_expired`, the intent's start, completion at `RetainUntil`, no content). The result beside it is the window before `fileExpire` removes it; it is accepted if valid, unknown or empty, and refused if partial.
- **Closed.** A completed or rejected result, or a tombstone. An intent alone (the crash window before the result), an unknown outcome without a tombstone (`transport_lost`, `intent_without_result`, a guest-reported unknown) and a record an interrupted `writeExclusive` truncated to zero bytes refuse `unfinished_guest_file`: the outcome is not known. The control plane already refuses reboot registration while a `machine_files` row is `pending` or `unknown` (`internal/machines/reboot_ownership.go:180`), so the two sides agree. Expiry closes the journal entry whatever the outcome was; the control plane row stays the authority on it.
- **Nothing is re-run.** The records become graph nodes only (`intent` and `result` kinds, edges intent → start route and result/tombstone → intent; no wire or graph-schema change). Private get bytes are hashed, not copied. The live writer never sends a file ID its journal holds: a replay returns the stored result, or records `intent_without_result` for an intent alone, without sending (the positive test replays every accepted command through `PersistentManager.File` after the inventory and checks the send count and the unchanged graph). The CP `machine_files` row is fenced by the 0047 `reboot_fence_files` trigger.

Tests (`reboot_inventory_guest_files_linux_test.go`): the positive fixture comes from the real writer (`PersistentManager.File` for a put, a get and a capability-rejected operation; `writeExclusive` and the live `fileInventory` expiry for an old put), plus the empty directory and the three tombstone-window forms. Unfinished cases come from the writer too (an intent left by removing the result, the writer's `intent_without_result` replay, a lost transport, and truncated intent, result and tombstone). 53 tamper cases cover every intent, result and tombstone field, canonical encoding (including the alternative encodings `decode` accepts for the same value: escaped, case-folded, duplicate and reordered keys, an escaped value, a trailing newline), names, bounds, modes, owners, nested directories, hard links and symlinks. `TestRebootInventoryRefusesGuestFileOfNeverLaunchedAlias` binds a writer intent to the warm resume alias of a claimed attempt that never launched and was retired by the real executors (a route of this owner with no prepared runtime): it refuses `guest_file_binding`, and the same records naming the owner's own start are accepted. 29 author mutants of the adapter: 27 killed. The review re-checked the two survivors with 14 mutants on the lab host: dropping the prepared check is now killed by the never-launched alias test; dropping the route-owner check survives and is equivalent, because `prepared` holds only records whose route is this owner's (`reboot_inventory_linux.go`, prepared provenance). The other 12 (canonical encoding, exact tombstone, unknown without tombstone, retention window, completion before intent, nested directory, directory mode, get hash, missing intent, empty result without tombstone, result file ID, error codes) are each killed by their own cases.

## Exact-revision verification

Revision `eebf833` received a completed source review with no remaining blocking findings for this bounded read-only increment. Its static Linux ARM64 test binary SHA-256 is `ad278762e481c43c7fb636b85f3d0da1ba74a41529d4e505284637bae4828b34`.

Root executed that binary in owned isolated local Linux-root containers. Ordinary inventory, completed restart and their negative cases passed. The first warm test failed with `ENOSPC` because the container's `/root` tmpfs was only 128 MiB; the actual checkpoint publisher materializes the memory payload. That failed run remains separate evidence. With `/root` increased to 1,100 MiB and the container memory limit set to 1,536 MiB, the **same binary** passed the focused warm test in **1.26 s**. All nine preexisting containers were preserved and both owned test containers were removed. Native structural race tests passed in 1.589 s; Linux ARM64 vet and diff checks passed.

Private verification records are retained under `agents-cloud-reboot-inventory-eebf833-3c8577727662` and `agents-cloud-reboot-inventory-eebf833-warm-aa3ba87f5776` in the coordinator's local evidence directory. These results qualify the documented temporary-filesystem adapters only. No VMM was launched, existing quarantine was inventoried, authenticated registration was issued, or reservation was released. Unsupported live sockets and the qualification/network/collection/cold families continue to prevent use against the retained lab roots. Complete inventory, execution fencing, recovery authority, typed retirement/collection and installed reboot acceptance remain separate pending work.

## Guest-exec adapter verification

The guest-exec increment additionally enforces 1,024 permanent execution identities per owner and 65,536 bytes per record, within the existing whole-root metadata limits. Private result payloads are decoded only for bounded shape/binding validation; graph nodes retain inode metadata and a content digest, never command/output bytes. An intent hash is not reconstructed authorization: CP/source claims and future authority remain required. Unknown outcomes and expired tombstones are preserved as observed, without inventing a successful execution or exit.

Commit `d885858daa090a78efc7bdb7836ad7702fea8d37` passed exact-revision source review with no blocking findings. Linux ARM64 compilation and vet passed; native structural tests passed in 0.447 s. The coordinator then ran the protected-filesystem binary as root through the existing Colima guest Docker CLI: `TestRebootInventoryGuestExecRetainedOutcomes`, `TestRebootInventoryGuestExecRejectsCorruption`, and `TestRebootInventoryReadsRealProtectedOldBootFiles` all passed. All nine preexisting containers were preserved and the owned test container was removed. Private evidence is retained in `agents-cloud-reboot-guest-exec-d885858-colima-750cd6f56e65/result.json` and `linux-root.log`; the result records the exact source commit and exit code zero. Fixtures cover intent-only, completed, unknown, expired and interrupted-expiry records, unchanged replay, and orphan/binding/shape/permission/size/namespace corruption. Existing unsupported qualification, network, collection, cold/import and transfer families still refuse. No quarantine inventory or release is claimed.

## Closed qualification journal adapter

The qualification increment adds nonselected graph context for the exact `qualification`, `qualification/operations` and `qualification/runs` directories. Their root-owned mode-0700 identities, UID/GID and ancestry are part of the graph hash; aliasing a fleet, owner, pool, file or registered-root inode refuses. Qualification files carry content hashes and inode metadata without copying their evidence payloads into the graph or assigning them to a tenant owner.

Only completed version-2 intent/receipt pairs are supported, bounded by the production journal's 2,048 records and 65,536 bytes per file inside the existing whole-root bounds. Validation uses the already captured bytes and locks. It derives the exact lane profile from the registered fleet profile and substitutes only that profile digest and the captured qualification workspace device/inode into the retained host generation. Boot, machine identity, helper digest, delegated cgroup identity, artifacts, runtime shape, resource envelope and filesystem identity must remain exact. Pair operation ID, generation, profile and start time must agree, completion must follow start, readiness must remain false, and cleanup must be verified. A failed terminal receipt remains failed evidence; it does not become qualification success or a release proof.

The runs directory must be empty. Version-1 journals, fences, incomplete pairs, empty ambiguous operations, unknown records and descendants refuse. Qualification `ac-qualification-*` pool claims still refuse in the shared network adapter pending explicit receipt-to-pool provenance composition; this increment therefore does not make the existing retained lab quarantine eligible. Cold, collection, transfer and unsupported interrupted families remain separate gates.

Tests create the journals through the actual `run` serializer with a disposable runner and fixed host observer, then inspect the protected filesystem without executing a VMM. They cover terminal success and failure, unchanged replay, graph-bound directory replacement, pair corruption, coherent foreign generation replacement, active/unknown paths and unsupported versions. Native structural race tests passed in 1.466 s, and Linux ARM64 compilation and vet passed. No quarantine is mutated, registration authorized, process retired or hold released.


The coordinator executed the exact `105827e541ec3bac265409a6879ae1c9fbec91e1` Linux ARM64 binary (`aa12259b8f8faeb7af160ced97f56ec112d1a71437482a236a674a1f2980a91f`) as root in an isolated owned container. All five selected suites passed with no skips: `TestRebootInventoryReadsRealProtectedOldBootFiles`, `TestRebootInventoryRetainedOrdinaryNetwork`, `TestRebootInventoryQualificationCompletedProductionJournals`, `TestRebootInventoryQualificationRejectsUnsafeOrIncomplete`, and `TestRecoveryQualificationDirectoryBinding`. The evidence records exit zero, preservation of the original containers, and removal of the owned test container. Private records are retained under `agents-cloud-reboot-qualification-105827e-p939md39/result.json` and `linux-root.log`; these records were independently inspected before this documentation update. This proves the temporary-filesystem adapter and existing ordinary/network regressions only; exact source review is recorded separately, and no retained lab root or runtime recovery was exercised.

## Released qualification network-pool context

The next composition increment recognizes only the ordinary canonical intent/active/released triple for `ac-qualification-<operation-id>`. The qualification operation ID, v2 scope and exact lane profile determine that namespace under the recorded runner semantics; timestamps are additional consistency checks, never identity authority. All phases must agree, the active claim must carry the expected policy digests/host ifindex, and the released record must exactly equal it. Staged, unreleased, orphaned, malformed or tenant-route-colliding qualification claims refuse. A successful restricted-network qualification must have its complete pool history; a failed run can have no claim if it stopped before allocation.

The opaque pool owner hash must match a fully validated retained prepared ownership record from the same old boot: `SHA256(boot:helper-PID:start-ticks)`. The graph binds the claim records to that prepared record and to the exact qualification receipt as nonselected `qualification-network` context. Multiple retained prepared records for the same helper are valid; a deterministic path supplies the explicit dependency, and the complete graph retains all other records. A different or absent historical helper identity refuses.

The historical formats do **not** bind helper PID/start ticks to the binary digest in a single receipt. The retained process identity and qualification receipt's `HostGeneration.HelperSHA256` remain separate observed facts; this reader does not assert their linkage. This closed, already-released context authorizes no execution, cleanup, process termination or release of a reservation. A future authority path needing PID-to-binary proof must obtain an appropriate typed binding or refuse; it cannot infer that proof from time proximity, this graph kind, or a released pool record. Incomplete qualification journals and unrelated collection/cold/transfer families retain their existing refusal boundaries.

Native structural races passed in 1.694 s and context-specific races in 1.692 s; Linux ARM64 compilation and vet passed. Its protected-filesystem tests cover successful and failed closed runs, canonical release equality, independent provenance edges, unchanged replay, missing history, foreign helper/boot/namespace, tenant collision, time inconsistency, phase/permission corruption and unknown fields. No existing quarantine has been read or changed by these tests.


The coordinator executed exact source `97e8128cc6eb0eff43b61b693151a537ac600e3e`, binary SHA-256 `00066100cd8639e6d5fc6fa8a47a7fa36dbe718c50179fbbeb18a299adf3310d`, in an owned isolated Linux-root container. Eight selected suites passed without skips: protected ordinary inventory, ordinary networking, completed qualification journals, qualification corruption, released qualification pool context, unbound pool-history negatives, qualification directory binding and nonselected pool context. The private `agents-cloud-reboot-qualification-pool-97e8128-ckf1xviz/result.json` and `linux-root.log` were independently inspected: exit zero, original containers preserved, owned container removed. These results do not establish PID-to-binary linkage or authorize retirement; source review is recorded separately.


### Retiring qualification history

Qualification history retention (docs/qualification-history-retention.md) removes a settled operation in a fixed order: the journal intent, then the pool intent and active records, then the released record, then the receipt, with a directory fsync after each step. The reader accepts exactly the states that order can leave. A **lone receipt** (no intent) passes the same generation, profile, start and terminal bindings as a pair, with the receipt's own fields standing in for the intent's. Its pool history may be complete, a part of it that still holds the released record (every remaining record equal to the released claim, or to its base for the intent), or absent. The helper-identity binding still applies to any record left. A pair still requires complete history, and a lone receipt never accepts a set without its released record. Lone receipts are accepted only in `qualification/operations`, the one journal the prune edits; the live `scanJournal` accepts them in that lane journal only too. A root `operations/` directory (the legacy smoke journal) is an `unsupported_root_context` refusal.

## Completed historical collection adapter

The collection increment accepts complete `checkpoint-collections/<checkpoint>.intent.json` / `.completed.json` pairs only after matching their full typed target suspend, consumed resume, successor suspend and exact durable `resume-exited` proof to the retained owner lineage. It preserves every fleet route and prepared/launched identity. Missing published payloads, capture files and a consumed runtime tree are accepted only for that exact completed chain; the original owner's runtime and every uncollected/current checkpoint retain their existing full checks. Incomplete collections, empty interrupted collection directories, unbound cleanup plans, partial removals and unknown phases refuse.

The pure `checkpoint.ValidateCollectionSnapshot` compares captured store collection intent/receipt, retained retired ownership and original publication provenance without opening, locking, syncing or mutating the store. The original publication inode plan must agree with the collection plan and manifest. The host reader separately proves the exact old paths absent under its held root snapshot. It also validates both durable cleanup-file plans: exact path hash, manifest artifact hashes/sizes, expected modes, unique same-device historical object identities, and the backing directory's exact prepared jail identity. A completed receipt cannot excuse a surviving foreign/current file, missing current payload or altered ownership.

Collected metadata remains represented in the graph, including its exact target manifest and dependencies on both cleanup plans and the consumed runtime exit. The adapter does not replay collection, infer kernel process death, acknowledge CP completion, or release any hold. Recovered/cold/aborted exits and incomplete/interrupted collection states still need separate explicit adapters; completed historical collection is not a substitute for those gates.

Validation is pending exact Linux-root execution and source review. The protected fixture uses the real checkpoint publisher, ownership transitions, collector and exact-inode cleanup planner, retaining an intact successor while collecting only its consumed predecessor. Corruption cases restore the exact original inode/bytes between checks and revalidate the full positive inventory, avoiding negative tests that pass because an earlier case left unrelated damage.

The first Linux collection fixture run at `a18b080` failed before inventory: its reused warm fixture had manually serialized ownership without the store's canonical trailing newline, so the live store correctly refused `RecordResumeExit`. The failed evidence remains under `agents-cloud-reboot-collections-a18b080-0_76pejs`; ordinary and warm inventory suites passed separately. The corrected fixture creates ownership through the real source-exit, claim-resume and running transitions and labels each store boundary.

Review also identified a historical group mismatch: the installed helper writes root-owned files with GID61002, while a separate root inventory process may run with GID0. Snapshot collection validation now binds every historical file group to the captured owner-directory group and matching publication/collection provenance. Ordinary pool directory/files bind to the captured fleet/helper directory group; the orchestrator-created ancestor root may have a different group. Mixed/substituted groups refuse; live collector checks still use its own process UID/GID unchanged. Tests exercise historical GID61002 while the inspector remains GID0. Corrected Linux execution is recorded below; final source review remains separately recorded.


The corrected `6ff618c0cdc695a631643f56687550d77eedb9cb` binary (`38d93b66be3be3a62ce64d22cfd36b49feb97de21ebf0beb2ad445651abda336`) passed all four selected Linux-root suites with no skips: completed collection/plans (6.05 s), real protected ordinary inventory (0.01 s), warm checkpoint closure (1.38 s), and ordinary networking including historical service GID (0.01 s). The inspected `agents-cloud-reboot-collections-6ff618c-g7xsedtf/result.json` records exit zero, original containers preserved and owned test container removed; `linux-root.log` contains the individual checks. Native focused checkpoint/hostruntime race tests passed in 2.382 s / 2.153 s, and Linux vet passed. The failed `a18b080` run remains distinct evidence. These results validate disposable filesystem histories, including GID61002 under a GID0 inspector; they do not establish actual-quarantine completeness or execution/release authority.


A subsequent review distinguished the actual creator roles: the orchestrator can create the retained runtime root as root:GID0, while the helper creates `fleet` and `persistent-network` as root:GID61002. The snapshot reader therefore binds pool ownership to the captured fleet/helper group, not to the ancestor's independently captured group. Updated Linux fixtures keep root GID0 and child fleet/pool/store GID61002. The previous corrected run used uniform group ownership and is not acceptance evidence for this additional adjustment; exact rerun and source review are recorded below.


Final source `ca71fbdb6d8b9fbd2f080791849003770dda50b0` passed exact review with no blocking findings. Its affected Linux-root suites passed with the corrected mixed ownership layout: completed collection/plans in 6.14 s and ordinary networking in 0.01 s. Binary SHA-256 `6364435b645b17cc57eeaef469e7c98c666b52be2b80e73e63b14a7fb683b884` and exit zero are recorded in the independently inspected `agents-cloud-reboot-collections-ca71fbd-99oy87du/result.json`; the original containers were preserved and the owned test removed. The earlier ordinary/warm regression passes remain scoped to their unchanged code, the intermediate uniform-GID pass remains separately described, and the initial canonical-fixture failure is retained. Actual-quarantine completeness is still unproven, especially deeper retained socket/object inventory absent from the shallow metadata sample.

## Completed abort closure (CKP-102)

A warm resume refused before its claim is fenced by the abort executor
(`abortCheckpointReceipt`). That covers both refusal classes: `incompatible_preclaim`
and the accepted D1 integrity refusal `execution_artifact_corrupt_preclaim`
([checkpoint-integrity-recovery.md](checkpoint-integrity-recovery.md)). The executor
leaves `persistent-checkpoints/<resume>.abort-intent.json`, its receipt
`<resume>.aborted.json` and, usually, the warm alias route `fleet/<resume>.json` that
Resume reserved before verification refused. Until CKP-102 the inventory refused the
abort records as `unsupported checkpoint phase`, so a root holding one such owner
could not be registered after a reboot.

`reboot_inventory_checkpoint_abort_linux.go` accepts the pair only as the closure the
executor wrote. It checks from the captured bytes every condition the executor
proved:

- Both records validate as `readCheckpointProjection` validates them. The receipt is
  the receipt of that intent (`ValidFor`), and the owner holds at most one abort.
- The abort names this owner, project, machine, node, old generation and old boot. It
  also names an exact retained suspended checkpoint whose source exit is the abort's.
- An alias route, when present, is exactly the warm route of the source. The abort
  operation itself is not routed.
- The aborted resume never claimed or launched. No resume intent, ownership, status,
  shutdown, lineage, guest-exec or runtime storage exists for it.
- The checkpoint is still the unclaimed `source_exited` revision 1 ownership the abort
  fenced, with no retired attempts. It was neither collected nor cleaned.
- For an integrity abort, the five published objects equal the retained publication
  provenance, and root, data and manifest equal the manifest. Memory and state hash
  to the evidence's observed digests, and the evidence names the provenance by hash
  and the provenance's memory and state inodes and sizes
  (`checkpoint.ValidateDiskRecoverySnapshot`, the pure form of
  `verifyDiskRecoveryLocked`). A capture copy, when present, must equal the manifest.

The result is a closed, non-resumable record of that owner. The fence is never removed
or reinterpreted: `checkpointResumeFence` keeps refusing the fenced resume, and Resume
refuses every other warm attempt of the owner while an abort exists. No byte is
adopted, repaired or removed. The damaged payloads enter the graph as observed `artifact`
nodes, each with a `command_parent` edge to the abort receipt. The records are `intent`
and `result` nodes. No graph kind, field or wire shape is added, so a REV_S3 control
plane reads the same graph shape.

On the control plane nothing changes. Registration binds machine checkpoints only by
their suspend receipt and the graph manifest, so an `aborted` checkpoint registers.
Retirement admission still refuses the machine: `aborted` is outside the busy sets'
allowed states. `TestRebootRegistrationAcceptsAbortedCheckpointButNeverRetires` pins
this. The root becomes registrable and its other owners can be retired. The aborted
owner stays held until a human decides CKP-10 Q6 (cold recovery from an old-boot
checkpoint) or the tenant deletes the checkpoint. Warm resume stays refused (the CP
resumes only `suspended` or `resume_retryable` checkpoints). The CP's
`ColdRecoverCheckpoint` admission checks the node's current generation, not the
checkpoint's boot, so after the reboot it can admit a cold recovery of that machine;
the helper then refuses it before writing anything (`ColdCompatibilityMatches`
requires the checkpoint's host boot, `checkpoint_cold_manager.go`), and the operation
never completes. Nothing is booted or reused. A typed CP refusal of old-boot cold
admission belongs to the Q6 decision (slice S6b), found by the #675 review.

Only one writer produces an integrity-marked collection receipt: `CollectDamaged`,
called only by the checkpoint delete (`CleanupCheckpoint`), which the control plane
completes by deleting the machine. That owner stays refused as
`checkpoint_cleanup_history` until a deleted-owner registration class exists. The strict
`ValidateCollectionSnapshot`, the historical collection adapter and the ordinary
cleanup binder keep refusing integrity-marked receipts, because none of their writers
can produce one. A pure reader for that receipt (`ValidateDamagedCollectionSnapshot`)
was drafted and removed in the #675 review: it had no caller, and what it must bind
depends on how the deleted-owner class binds the receipt (decision B of
[reboot-deleted-owner-registration.md](reboot-deleted-owner-registration.md)). It is
recoverable from commit `01f6f17d` for that review.

Still refused: cold recovery records, the damage fence (Q6) and checkpoint deletions.
None of these depends on CKP-10 Q8 (whether a content match authenticates a disk
pair). The inventory authenticates nothing for booting; it records the observed bytes
bound to the evidence the executor accepted.

Verification is in `reboot_inventory_checkpoint_abort_linux_test.go`. It runs the real
publisher, a same-inode one-byte corruption of memory or state, the real refusal probe
and abort executor, then the inventory, with and without the alias route. It asserts
that every object under the root keeps its inode, metadata, ctime and content, and that
the fence and strict verification still refuse. The negatives cover tampered,
substituted and consistently forged records, an aborted receipt without its intent, an
intent without its receipt, a second abort, forged evidence, bytes changed or repaired
after the abort, a store claim after the abort, launch records, runtime storage,
foreign routes, unknown names, symlinks and hard links. Each cold and fence name, and
`checkpoint-deletions`, is checked for its typed reason.
