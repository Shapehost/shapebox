# Damaged checkpoint recovery and operator disposal (design, CKP-10)

Status: **Accepted, in progress.** Slices S0, S1 and S2 are built (§7.3). Every §6 question
has an owner decision (2026-12-04 through 2026-12-27). A **HUMAN** mark below
names a point that one of those answers now settles. Q2 removes slice S7 for beta.

Base: `codex/network-retention-integration` at `3a9bf087`.
Unpinned citations name current lines (re-mapped with `scripts/ci/doc_citations.py`); a citation written `path:N` at `<commit>` keeps that commit.

Finding: [CKP-10](../security/findings-register.md#ckp-10), "Damaged checkpoints beyond
same-inode corruption have no recovery path" (medium). Source:
`docs/reports/m5-checkpoint-integrity-recovery-2026-11-15.md:21` and `:53`.

## Summary

Today exactly one damage class can be recovered: the memory or state file has a different
digest, but it is still the original published inode, the root and data disks are intact,
and the problem is found by a resume before it claims the checkpoint. That path runs a
signed diagnosis, then an explicit abort, then a disk-only cold boot, then a typed damaged
collection ([checkpoint-integrity-recovery.md](../checkpoint-integrity-recovery.md)).

Everything else fails closed and stays held forever. That includes missing files,
substituted inodes, changed metadata, read errors, damaged disks, checkpoints without
publication provenance ("legacy"), any checkpoint after a host reboot, and damage found
anywhere other than a pre-claim resume. Nothing is deleted, but the tenant's machine is
stuck: every action is unavailable, and its compute, disk and checkpoint reservations are
never released.

This design proposes:

1. **One read-only diagnosis** (§2.1). Under the lifecycle lock it classifies every
   publication object and the source owner's retained disk pair. It produces a typed,
   signed diagnosis that authorizes nothing by itself.
2. **Per-class recovery** (§3). The tenant's main recovery is a **cold restart from an
   authenticated disk pair**. The disks are authenticated by content: their SHA-256 must
   equal the CP-pinned manifest's root and data digests. They can come from the source
   owner's retained disks, which are a separate copy, or from the checkpoint copy. If no
   authentic disk pair exists, the machine enters a tenant-visible **checkpoint lost**
   state. From there the tenant can delete it (Q2: no reset in beta).
   **Re-capture** is rejected for every class: the RAM it would capture died when the
   source exited.
3. **Two disposal paths for the held bytes** (§3.3).
   - Typed damaged collection, which extends the existing integrity collection to the
     disk, missing and read-error classes and to delete, historical collection and
     transition discovery.
   - A new **operator disposal** for the classes that look like tampering (substituted
     inode, invalid provenance) and for legacy checkpoints. It is a plan and then an
     apply, bound to a digest, with a durable receipt.

   A durable receipt decides every outcome, and nothing is removed while any live
   attempt, transition, recovery or qualification refers to the checkpoint.
4. **Reboot parity** (§3.4). The reboot inventory accepts a typed damaged member and an
   integrity-marked collection receipt instead of refusing the whole owner. Old-boot cold
   recovery is a separate, later slice that needs a human security review.

## 1. Inventory of held classes

### 1.1 Where damage is detected today

The store has two verifiers:

- `verifyLocked` (`internal/checkpoint/store.go:390-488`) is the ordinary, strict one.
  Its callers are `Verify` (`checkpoint/store.go:519`), `ClaimResume`
  (`internal/checkpoint/ownership.go:278`), `Retire` (`ownership.go:406`) and `Collect`
  without integrity evidence (`internal/checkpoint/collection.go:273-274`). It refuses an export hold with
  `ErrBusy` and reports storage errors without assigning a damage class. Since
  [CKP-110](../security/findings-register.md#ckp-110) it also refuses a checkpoint whose
  `.provenance.json` is missing, invalid or does not name the directory and object identities
  it reads. A missing record is refused too (owner decision 2026-12-04, §6 Q9): a deleted
  record cannot be told apart from a legacy one, so D6 is held like D7.
- `inspectDiskRecoveryLocked` (`internal/checkpoint/integrity.go:126-212`) is the
  integrity inspector. It returns evidence only for the same-inode memory or state case,
  and `ErrRecoveryRequired` for every other problem: "never infers corruption from failed
  I/O or changed metadata" (`integrity.go:214`).

A resume refusal probe first runs the integrity inspector. If that fails, it falls back to
strict `Verify` through `checkpointPreclaimProof`, which then fails as well
(`internal/hostruntime/checkpoint_abort_manager.go:121-136`, `:66-77`). In that case no
refusal observation is produced. The node only sends refusal evidence after it has seen an
actual failed helper inspection (`internal/nodeclient/checkpoint_refusal_probe.go:20-22`,
`:70-76`). Without an observation, the CP cannot admit an abort
(`internal/machines/checkpoint_prelaunch.go:216`).

Integrity authority reaches cleanup **only through an abort**
(`internal/hostruntime/checkpoint_integrity.go:7-15`). The cleanup executor therefore uses
the strict `Retire`/`Collect` for every checkpoint that has no abort
(`internal/hostruntime/checkpoint_cleanup_manager.go:372-397`).

### 1.2 Damage classes

The class names (D1–D9) are new and used only in this design.

| Class | Trigger (code evidence) | Recovered today? |
|---|---|---|
| **D1** same-inode memory/state digest mismatch | Memory or state digest differs, while the original inode, size, mode, owner, link count and mtime are stable (`integrity.go:159-200`, `ValidFor` `:30-43`) | **Yes**, but only at a pre-claim resume. A delete, historical collection, transition or reboot that finds it is held (D8). |
| **D2** disk or manifest digest mismatch | Root, data or manifest bytes differ from the manifest (`integrity.go:201-203`; `checkpoint/store.go:472-474`) | No |
| **D3** missing or extra entry | The directory does not have exactly five entries, or has an unknown name (`integrity.go:145-157`; `checkpoint/store.go:430-439`) | No |
| **D4** substituted inode or directory, or changed metadata | The directory identity differs from provenance (`integrity.go:141-144`: a replaced directory is a substitution signal, not a missing entry). Or a file's stat differs from provenance: device, inode, size, mode, UID/GID or link count (`integrity.go:165-169`). Or mtime/size changed during the read, or the name now points to another inode (`:178-184`) | No |
| **D5** read failure | `openStoreFile` or `io.CopyBuffer` returns an error such as EIO (`integrity.go:160-163`, `:175-177`; `checkpoint/store.go:458-471`). It cannot be told apart from a transient fault | No |
| **D6** legacy, no publication provenance | `.provenance.json` is absent (`integrity.go:129-135`). Provenance is published only from store `40888a01` on, and is never backfilled (`integrity.go:260-261`). Since [CKP-110](../security/findings-register.md#ckp-110) (owner decision 2026-12-04) every strict store path refuses it, intact bytes or not: a legacy checkpoint needs recovery | No |
| **D7** invalid provenance record | `.provenance.json` exists but does not validate or bind the pin (`integrity.go:95-97`) | No |
| **D8** discovery outside a pre-claim resume | (a) Checkpoint delete: strict `Retire`/`Collect`, because there is no abort (`checkpoint_cleanup_manager.go:372-397`). (b) Historical collection: strict `Collect`. (c) Transition cleanup: strict `RetireTransition`/`CollectTransition` (`internal/checkpoint/ownership_transition_lifecycle.go:135`, `internal/checkpoint/collection_transition.go:153`) or strict `Retire`/`Collect` for an ordinary pin, and the drain post-condition refuses an integrity-marked receipt (`internal/hostruntime/checkpoint_transition_drain.go:157-160`). (d) After a reboot, see D9. In (b) and (c) the checkpoint is **superseded**: a successor already resumed from it, so its ownership is `resume_exited` or `retired`, not `source_exited` (`Retire` accepts `source_exited` or `resume_exited`, `internal/checkpoint/ownership.go:414-423`) | No, for any of D1–D7 |
| **D9** old boot | Any checkpoint after a host reboot, intact or not. `ClaimResume` requires `current == m.Compatibility`, which includes `HostBootID` (`ownership.go:280`). The refusal probe requires the same host, boot and architecture (`internal/hostruntime/checkpoint_prelaunch.go:92-94`, `:103`). The reboot inventory refuses missing provenance, missing files, differing provenance and content mismatch (`internal/hostruntime/reboot_inventory_linux.go:1092`, `:1098`, `:1105`, `:1262-1266`), and refuses an integrity-marked collection receipt (`internal/checkpoint/collection_snapshot.go:14`, `:31`, used by `internal/hostruntime/reboot_inventory_collections_linux.go:94`; `internal/hostruntime/reboot_inventory_ordinary_cleanup_linux.go:424`). For an owner that completed the accepted D1 recovery, the abort records `<resume>.abort-intent.json`/`.aborted.json` refuse first, as `unsupported checkpoint phase` (`reboot_inventory_linux.go:711`; [reboot-inventory-reader.md](../reboot-inventory-reader.md) rows `persistent-checkpoints` and "Cold recovery"), so the receipt refusal is the second of at least two ([CKP-102](../security/findings-register.md#ckp-102)) | Intact: reboot retirement plus collection with `--acknowledge-storage-loss` ([checkpoint-reboot-retirement.md](../checkpoint-reboot-retirement.md) §Commands, `AdmitRebootCollection`). Damaged: no. The whole owner's registration is refused |

**Out of scope, with pointers.**

- Uncertain launch: [CKP-25](../security/findings-register.md#ckp-25),
  [checkpoint-cold-launch-recovery.md](../checkpoint-cold-launch-recovery.md) and
  [checkpoint-cold-contained-recovery.md](../checkpoint-cold-contained-recovery.md).
- Damage after a claim: dead-resume and ordinary-resume recovery.
- Retired-attempt quarantine copies: [CKP-20](../security/findings-register.md#ckp-20).

This design must not weaken any of them.

### 1.3 What a held case retains

| Layer | Retained (evidence) |
|---|---|
| Host files | The checkpoint directory `checkpoint-artifacts/<id>/` with its five objects, `.ownership.json` and `.provenance.json` (when present). The byte copy in `checkpoint-captures/<id>/`, which Publish copies from and only cleanup removes (`internal/hostruntime/checkpoint_backend_linux.go:144-156`; `internal/hostruntime/checkpoint_cleanup_files_linux.go:206-208`). The source owner's writable disks under `persistent-disks/<start-op>/`, whose device and inode are sealed in the persistent ownership record (`internal/hostruntime/persistent_ownership.go:58-59`; checked at capture, `checkpoint_backend_linux.go:212`). The node's durable resume intent. Quarantine copies of retired attempts, if any (CKP-20) |
| CP rows | `machine_checkpoints` row in state `resuming` (or `cleaning`/`collecting` for D8). `checkpoint_resume_attempts` row without a receipt. `machine_reservations` with compute and disk unreleased, which `checkpointPrelaunchCurrent` requires (`internal/machines/checkpoint_prelaunch.go:39-45`). `machine_checkpoint_reservations` with the three-copy budget. Retry-copy holds, if any. The latest `checkpoint_resume_failures` cause (30-day retention, `internal/machines/checkpoint_resume_failure.go:15-24`) |
| Reservations | None is released. Expiry never releases ([checkpoint-cold-recovery.md](../checkpoint-cold-recovery.md) §Remaining gates) |

### 1.4 What the tenant and the operator see today

- **Tenant.** The machine shows desired `running` and observed `resuming`, which the CP
  only allows while it waits (`internal/machines/checkpoint_prelaunch.go:35`). The web UI
  falls through to "Waiting for a current running observation or confirmed clean stop.
  Lifecycle actions are unavailable while state is pending or uncertain."
  (`internal/httpapi/assets.go:114`). Delete is refused: `DeleteCheckpointMachine` accepts
  only `stopped`, `suspended`, `resume_refused`, `recovery_required` or a cold row, and
  refuses a checkpoint that is `resuming`, `cleaning` or `collecting`
  (`internal/machines/checkpoint_cleanup.go:103-107`, `:138`). For D8(a), the tenant asked
  for a delete and sees it never finish.
- **Operator.** The node journal and the CP hold the typed CKP-12 cause, for example
  stage `manager_store`, class `recovery_required`. It is "diagnostic evidence only … not
  shown to tenants" (`internal/hostruntime/failure_cause.go:20-35`;
  `internal/machines/checkpoint_resume_failure.go:26-31`). It names a stage and a class,
  not which object is damaged or why. No operator action exists.

## 2. Shared mechanisms

### 2.1 Read-only damage diagnosis

**`CheckpointDamageProbe` v1** (new) mirrors `CheckpointResumeRefusalProbe`
(`internal/hostruntime/checkpoint_prelaunch.go:18-24`):

- a CP-persisted challenge with a 30-second window and a domain-separated hash;
- a new read-only grant scope, `linux_checkpoint_damage_probe`, bound to the node, the
  generation and the checkpoint pin;
- the probe names its **trigger**: `resume_preclaim`, `cleanup`, `historical_collect`,
  `transition_drain` or `reboot_inventory`.

Under the helper lifecycle lock, with the same lock order as claim, the helper produces
**`CheckpointDamageDiagnosis` v1**:

- **Per object.** For each of the five publication objects, plus `.provenance.json` and
  `.ownership.json`, one `ObjectObservation`:
  - `{name, state, expected, observed, errno}`, where `state` is one of `intact`,
    `digest_mismatch`, `missing`, `substituted`, `metadata_changed`, `unreadable`
    or `foreign`;
  - `expected` comes from provenance when present, and otherwise from the manifest
    (size and digest only);
  - `observed` is `{device, inode, size, mode, uid, gid, links, mtime}` plus a content
    digest after a complete bounded read with stable stats before and after, as
    `integrity.go:164-184` already does.
- **Directory.** The directory identity, and any extra names (bounded, at most 16, with
  names hashed rather than echoed).
- **Source disk pair.** For the source owner's `root.ext4` and `data.ext4`: device and
  inode compared with the sealed `RootDisk`/`DataDisk` of the persistent ownership; a
  regular file with one link and the owner UID and mode; and a full SHA-256 compared with
  `manifest.Artifacts.Root`/`.Data`. Status is `matches`, `differs`, `missing` or
  `unreadable`.
- **Capture copy.** The same observation for `checkpoint-captures/<id>/`, recorded only.
  It never serves as a recovery source, because no provenance binds its inodes.
- **Context.** The ownership phase and revision, the source exit, the current
  compatibility and `ObservedAt`.
- **Class.** `Class`, derived deterministically from the observations by one function, in
  this priority order: D7 > D4 > D6 > D3 > D5 > D2 > D1. Tampering signals win.

The probe is admitted like the refusal probe (route binding, busy set, other-alias
exclusion), except that the probed checkpoint's own publication metadata need not read
([CKP-117](../security/findings-register.md#ckp-117), §7.3).

The diagnosis can never authorize a claim, a launch, a removal or a release. It may run
again: it is not single-use, and each run gets a new challenge. **A D5 is diagnosed at
least twice** (3 diagnoses at least 10 minutes apart, **HUMAN**, decided as Q4e on 2026-12-06,
configurable). It is classed as persistent only if every diagnosis reports `unreadable` for
the same object and the same errno class. Until then the machine stays held.

The CP stores each accepted diagnosis in `checkpoint_damage_diagnoses`, bounded at 64 KiB
like the prelaunch DTOs (`internal/hostruntime/checkpoint_prelaunch.go:14`). A diagnosis must match the
current checkpoint pin, node and generation. It changes no hold.

### 2.2 Damage fence (the abort equivalent)

**`CheckpointDamageFenceCommand` v1** (new) embeds the latest accepted diagnosis and a
fresh operation ID. The executor:

1. re-runs the diagnosis under the lifecycle lock;
2. requires the same class and the same per-object observations, except `ObservedAt`;
3. for the triggers `resume_preclaim`, `cleanup` and `reboot_inventory` of a checkpoint
   that is the machine's **current** checkpoint: requires ownership `source_exited`
   revision 1 (or `resume_retryable` with no current `Resume`), no resume claim, and no
   launch marker (`checkpointUnlaunchedAbsent`, as in `checkpoint_abort_manager.go:55`).
   For `historical_collect` and `transition_drain`, where the checkpoint is superseded:
   requires the CP-accepted successor receipt the collection already binds, and exactly
   the ownership phase the strict collector expects (`resume_exited` or `retired`). Such
   a fence is marked `superseded` and authorizes collection or disposal only, never a
   Resume or a cold restart;
4. publishes `persistent-checkpoints/<resume-op>.damage-fenced.json`.

From then on, every Resume, cold recovery, transition admission and qualification that
names this checkpoint refuses.

The fence is a new file name in `persistent-checkpoints/`. A REV_S3 helper's projection
reader refuses unknown names (`internal/hostruntime/checkpoint_projection.go:545-546`), so
a downgraded helper fails closed instead of ignoring the fence. The CP moves the row to
state `damage_fenced` and the machine to observed `checkpoint_damaged` (§4.2).

For triggers other than `resume_preclaim`, the fence also binds the triggering operation,
and the existing cleanup or collect command then carries the fence instead of an abort
(§3.3).

### 2.3 Authentic disk pair

A disk pair is **authentic** only when both disks meet all of these conditions:

- the disk is a regular file with link count 1, the expected owner and mode, and
  `size == manifest.Artifacts.<disk>.Bytes`;
- its full SHA-256, read under a pinned FD with stable stats before and after, equals the
  manifest's digest;
- the manifest itself equals the CP-pinned `ManifestSHA256`.

Two candidates exist, tried in this order:

1. **The source owner's retained pair.** Its identity must also equal the sealed
   ownership identity. It is preferred because it is an independent object from the
   damaged checkpoint directory.
2. **The checkpoint copy's root and data.** Only for D1, D2 (when only memory, state or
   the manifest file differs), D3 (when root and data are present and intact) and D5
   (when root and data are readable). With provenance, the identity must also equal the
   provenance inode. Without it (D6), content alone authenticates.

The existing cold recovery pins and hashes both sources before creating the first
target (`internal/hostruntime/checkpoint_cold_linux.go:53`). It reflinks each pinned
file (`:267`) after rechecking the empty allocation. It verifies the copy against the
allocated inode and manifest (`:279`, `:206-224`). It reopens live directories and
verifies the pair again before launch (`:126`, `:170-192`). A second file with identical content cannot replace an allocated
disk. S3 still needs its separate damage fence admission before using these checks.

This is the same trust root the existing cold recovery uses, a signed manifest digest, but
applied to a named candidate instead of only the checkpoint copy. A content match proves
the bytes are exactly the crash-consistent disks captured at suspend. It proves nothing
about the RAM, which is lost in every class.

## 3. Recovery per class

### 3.1 The options

| Option | Meaning | Used for |
|---|---|---|
| Cold restart from the last good disk | The existing cold recovery ([checkpoint-cold-recovery.md](../checkpoint-cold-recovery.md)), driven by the damage fence instead of an abort, and sourced from the authentic pair of §2.3. A fresh owner, assignment and workspace; generation + 1; RAM and processes lost; crash-consistent disks; the tenant gives an explicit acknowledgment The option offered first whenever an authentic pair exists and the fenced checkpoint is the machine's current checkpoint. It is never started automatically, and never offered for a superseded checkpoint (D8(b), D8(c)), where it would roll the machine back to older disks |
| Re-capture | A fresh checkpoint of the original runtime | **Rejected for every class.** Every held class is found after the source exit (ownership `source_exited`), so the RAM it would capture no longer exists. After a cold restart the tenant can suspend the new incarnation normally, but only once lifecycle parity for v6 cold-recovered machines lands ([checkpoint-cold-recovery.md](../checkpoint-cold-recovery.md): "CP rejects subsequent Start and Suspend") |
| Checkpoint lost with machine reset | Tenant-visible `checkpoint_lost`. The tenant either deletes the machine, or resets it to fresh template disks with an explicit acknowledgment that disk data is lost (**HUMAN**, decided as Q2: reset is not offered in beta) | Only when no authentic pair exists |
| Operator disposal | A platform operator removes held bytes that no typed tenant path can prove, using a plan and an apply (§5) | Tamper-signal classes and legacy checkpoints, after the tenant's choice |

### 3.2 Choice per class

Each class has two independent answers: what happens to the tenant's **machine**, and how
the held **bytes and holds** are released.

| Class | Machine | Bytes and holds | Why |
|---|---|---|---|
| D1, found at a pre-claim resume | Unchanged: existing abort and cold recovery | Unchanged: `CollectDamaged` | Already accepted. Kept byte-for-byte |
| D1, found by a checkpoint delete (D8(a)) | Cold restart from the checkpoint pair, via the damage fence, only if the tenant chooses it instead of finishing the delete | Typed damaged collection (§3.3) carrying the fence instead of an abort | Same evidence as today, but reachable from delete. The checkpoint is still the machine's current state |
| Any class found by historical collection or transition (D8(b), D8(c)) | **None.** The machine already runs on, or was suspended from, a successor; the damaged checkpoint is superseded. Cold restart from it is refused | As the member's class (typed, or operator for D4, D6 and D7) with a `superseded` fence | Restarting from a superseded checkpoint would resurrect older disks next to the successor's state |
| D2 disk or manifest mismatch | **Cold restart from the source owner's pair** if it `matches`. Otherwise **checkpoint lost** | Typed damaged collection, removing only provenance-bound inodes | The source pair is a separate, sealed object. A content match proves it is exactly the captured disk, so no disk data is lost. A damaged checkpoint disk with a good source disk is the most likely real-world case (bit rot in one copy) |
| D3 missing or extra entry | Cold restart from the first authentic pair (§2.3). Otherwise checkpoint lost | Typed damaged collection for provenance-bound survivors. An extra entry (`foreign`) is never removed by the typed path: the checkpoint escalates to operator disposal for that name only | Missing bytes cannot be harmful, and content proves what survives. A foreign name is unexplained and needs a human |
| D4 substituted inode or changed metadata | Cold restart **only from the source owner's pair** (never from the checkpoint directory). Otherwise checkpoint lost | **Operator disposal**, with the plan bound to the currently observed inodes. Plus a security event (**HUMAN**: incident process) | A changed identity under the store's `0700` directory means something other than the store wrote there. The tenant's data path does not depend on that directory, but deleting it should be a human decision, after any forensic hold |
| D5 persistent read failure | Cold restart from an authentic pair, once D5 is persistent (§2.1). Otherwise held | Typed damaged collection. An unreadable object is removed only by name and inode under a durable intent, never by its content | A media error cannot be resolved by retrying forever. Deleting an unreadable file is safe if its identity is bound, but its content can never be verified, so the receipt marks it `unverified_removed` |
| D6 legacy, no provenance | Cold restart from an authentic pair (content authenticates). Otherwise checkpoint lost | **Operator disposal** | The typed collector relies on publication inodes to prove what it removes, and provenance is never backfilled (`integrity.go:260-261`). An operator-attested plan of the current inodes is the only honest substitute. These checkpoints predate `40888a01` and are expected only on lab roots |
| D7 invalid provenance | As D4 | As D4 | A corrupt provenance record is either media damage or tampering, and cannot be told apart. Treat it as the stronger signal |
| D9 old boot, intact | Interim: unchanged (reboot retirement plus collection, storage lost). Later slice S6b: **cold restart from the authentic pair on the new boot**. The pair is authenticated by content. The old-boot fence comes from reboot retirement | Reboot storage collection (0063) | The disks survive a reboot, so throwing them away is unnecessary data loss. Relaxing the same-boot rule is a security decision (**HUMAN**) and must fit the [multi-generation contract](multi-generation-reboot-contract.md) |
| D9 old boot, damaged member (D1–D7) | As the member's class, after reboot retirement | The reboot inventory accepts a typed `damaged_checkpoint` node bound to a fresh diagnosis (S6a), plus the D1 integrity receipt. Collection then proceeds per class (typed, or operator for D4, D6 and D7) | Today one damaged checkpoint blocks registration of its whole owner, including the tenant's intact data disk |

### 3.3 Typed damaged collection (extension of the existing path)

`collectWithIntegrityAndDisposals` (`internal/checkpoint/collection.go:247`) gets a second
evidence form, **`DamageEvidence`**. The current `Integrity *DiskRecoveryEvidence` v1
stays unchanged: `sameIntegrity`, the receipt bytes and `ValidFor` are untouched.
`DamageEvidence` binds the diagnosis hash, the fence hash and, per object, the identity
that may be removed:

- A provenance-bound object is removed only when its identity matches provenance.
- A `missing` object is accepted as absent only under the already-durable collection
  intent. This is the rule from the quarantine disposal: "Missing recorded objects are
  accepted only under that exact already-durable disposal intent"
  ([checkpoint-quarantine-disposal-design.md](../checkpoint-quarantine-disposal-design.md)
  §Durable mutation).
- An `unreadable` object is removed by its identity only, and the receipt marks it.
- `foreign` and `substituted` objects are never removed here. Their presence refuses
  typed collection and routes the checkpoint to operator disposal.

The receipt is a **distinct integrity-marked collection receipt**, as for D1. It never
claims the original hashes still match (`checkpoint-integrity-recovery.md`, "must not
claim all original execution hashes still match").

`CheckpointCleanupCommand` and `CheckpointCollectCommand` get an optional `DamageFence`
binding, used where `Abort` supplies integrity today (`checkpoint_integrity.go:7-15`).
Scope rule: as today, damage authority covers exactly the checkpoint named by the fence.
Every other graph member keeps strict verification
(`docs/reports/m5-checkpoint-integrity-recovery-2026-11-15.md:10`).

Typed damaged collection is admitted only when the §5.1 item 4 busy set is empty, and
never while a cold restart that names this checkpoint, or a disk pair inside it, lacks its
receipt. It is reached only from a tenant action (§4.1) or from the existing collect or
cleanup command that the fence binds; nothing in this design starts it on expiry,
timeout or retry exhaustion.

Holds are released by the existing receipt paths only: cleanup, collection, cold
disposal, and the resume-disposal and copy-release accounting. There is no new release
path for typed collection.

### 3.4 Reboot inventory parity (D9)

- **S6a.** `ValidateCollectionSnapshot` (`internal/checkpoint/collection_snapshot.go:14`,
  `:31`) and the ordinary-cleanup binder
  (`reboot_inventory_ordinary_cleanup_linux.go:424`) accept an integrity-marked or
  damage-marked receipt, but only when it equals the receipt the CP accepted. A damaged
  un-collected member becomes a typed `damaged_checkpoint` graph node, bound to a fresh
  diagnosis taken under the registration's helper session. Its bytes are excluded from
  any typed release unless the per-class path proves them. Every other refusal reason at
  `reboot_inventory_linux.go:1092-1105` stays.
- S6a alone does not make an integrity-recovered owner registrable. Its abort records,
  and any damage fence, are refused as `unsupported checkpoint phase`
  (`reboot_inventory_linux.go:711`), and the cold-recovered target's
  `checkpoint-cold-recovery` family is not in `inventorySupportedFamily`
  (`reboot_inventory_linux.go:506-526`). S6a therefore also needs typed inventory
  adapters for the abort and fence closures, or it waits for the cold-recovery adapters
  that [reboot-inventory-reader.md](../reboot-inventory-reader.md) lists as pending
  ([CKP-07](../security/findings-register.md#ckp-07),
  [CKP-102](../security/findings-register.md#ckp-102)).
- **S6b**, old-boot cold recovery. This needs its own execution authorization and
  disk-retention contract, as `checkpoint-reboot-retirement.md` §Commands already
  requires ("A planned future cold recovery would need its own execution authorization
  and disk-retention contract"). It is not designed in detail here. See the §6 questions.

## 4. Tenant and operator surface

### 4.1 Actions

| Actor | Action (proposed name) | Precondition |
|---|---|---|
| Node (automatic) | `refusal-probe` failure → `damage-probe` → `damage-observed` | An actual failed helper inspection, as today |
| Project writer | `checkpoint-damage-fence` (`shapebox checkpoint-damage-fence`) | Accepted diagnosis; machine `resuming` or a stuck D8 operation |
| Project writer | `checkpoint-cold-recover --source=owner-disks\|checkpoint-disks --acknowledge-process-loss` | Fence complete and not `superseded`; the fenced checkpoint is the machine's current checkpoint; the diagnosis shows the named source is authentic |
| Project writer | `checkpoint-delete` | Fence complete. Runs the typed damaged collection, or stops at `awaiting_operator_disposal` for D4, D6 and D7 |
| Project writer | `checkpoint-reset --acknowledge-disk-loss` (**HUMAN**, decided as Q2: not in beta) | `checkpoint_lost` |
| Platform operator | `checkpoint-damage-dispose plan` / `apply` (§5) | §5.1 |

### 4.2 States

These are additive values of `machines.observed_state`. Today the CHECK constraint is
extended per migration, for example `migrations/0037_checkpoint_prelaunch.sql:3`.

- `checkpoint_damaged`: fenced. The UI shows a class-level reason and the cold-recover
  and delete actions.
- `checkpoint_lost`: no authentic pair exists. Delete, and optionally reset, are offered.
- `awaiting_operator_disposal`: the tenant has deleted or recovered, but the bytes wait
  for an operator. The machine is billed as **HUMAN** Q7 decided on 2026-12-05 (it is not charged
  to the tenant's quota once the tenant's own data path is closed. The operator's hold is
  charged to a platform account instead. This needs the accounting split in S5).
  Machine delete stays refused while a checkpoint hold remains, as today
  (`internal/machines/deletion.go:102-108`), so no
  `machine_deletions` receipt can complete before the operator's disposal receipt. That
  keeps either answer to [CKP-38](../security/findings-register.md#ckp-38) (still pending,
  [reboot-deleted-owner-registration.md](../reboot-deleted-owner-registration.md) §4)
  truthful: a deletion receipt never stands for storage that an operator still holds.
  The S5 accounting split must keep this true: moving the charge to a platform account
  must not release the `machine_checkpoint_reservations` row that this check reads.

A REV_S3 web UI and CLI show unknown states through the default branch with no actions
(`internal/httpapi/assets.go:114`), which fails closed.

### 4.3 Tenant notification

- A `machine.checkpoint_damaged` operation event in the tenant's project.
- Its class-level reason is one of `artifact_damaged`, `artifact_missing`,
  `artifact_unreadable`, `legacy_checkpoint`, `integrity_suspect` or
  `old_boot_checkpoint`. It never carries host paths, inode numbers, errno text or the
  CKP-12 message.
- It says whether disk data is preserved (an authentic pair exists) or lost.
- When an operator applies a disposal that touches the tenant's checkpoint, a second
  event `machine.checkpoint_disposed` carries the receipt hash and time.

**HUMAN** decided (Q1, 2026-12-05) that data loss is always visible to the tenant,
with the class-level reason and the disposal receipt hash.

## 5. Safety rules for the new destructive operator action

Operator disposal is the only new action that deletes bytes no typed tenant path can
prove. It follows the product's grant and receipt pattern: CP admission, a signed
short-lived grant, a helper executor, and a durable receipt before any release. It does
not follow the lab purge scripts. Its plan and apply shape matches the reviewed M5 purge
and teardown tools (plan hash → receipt hash).

### 5.1 Preconditions (all rechecked at plan, at grant and under the helper lock at apply)

1. The actor is a platform administrator (the existing `admin()` check,
   `internal/machines/checkpoint_transition_preparation.go:41`) with a bounded reason
   text. They hold no membership of the tenant project for this action: it is an
   operator path, and it shows up in the cross-node and cross-project matrix as such.
2. The checkpoint row is `damage_fenced` with an accepted fence receipt, and its class is
   D4, D6 or D7, or it is a D3 with a `foreign` name. An operator plan cannot target an
   intact, D1, D2 or D5 checkpoint: those have typed tenant paths.
3. The tenant's machine has left the checkpoint. Either a cold recovery receipt exists
   whose source pair is **not** inside the disposal set, or a tenant delete has been
   admitted and reached `awaiting_operator_disposal`, or the fence is `superseded`
   (D8(b), D8(c)) and the successor's resume receipt is accepted. An operator never
   removes the last authentic disk pair of a machine the tenant has not released.
4. **No live reference** to this checkpoint, its owner or its disks:
   - no `checkpoint_resume_attempts` without a receipt;
   - no pending cold recovery, launch recovery or contained recovery row;
   - no transition row in a non-terminal state;
   - no qualification run or lane bound to the owner generation;
   - no ordinary-resume recovery or repair;
   - no unreleased snapshot-restore or publication-restore reference (the CKP-49 lesson);
   - no file transfer;
   - no reboot registration, retirement or collection in flight.

   These are the same busy sets the reboot collection uses (`rebootCollectionBusy`, `internal/machines/reboot_collection.go:154`), plus
   the damage-specific ones.
5. The node is current and qualified, and its helper session matches. There is no
   maintenance mode that forbids mutation.

### 5.2 Two steps: plan, then apply, bound to a digest

**Plan** (read-only; scope `linux_checkpoint_damage_dispose_plan`):

- The helper inventories, under the lifecycle lock, exactly the objects the diagnosis
  named: device, inode, size, mode, UID/GID, links, mtime and ctime, plus the content
  digest, or `unreadable` with an errno class.
- It returns `CheckpointOperatorDisposalPlan` v1: the objects to remove, the objects
  explicitly retained (manifest copy, ownership journal, receipts, and the source pair if
  it is still a candidate), the CP holds it would release, and `PlanSHA256`
  (domain-separated).
- The plan expires after a short window (15 minutes, **HUMAN**, decided as Q4c, configurable). The CP stores
  it immutably.

**Approve** (**HUMAN**, decided as Q3: required for D4 and D7): a second platform administrator,
different from the planner, approves the exact `PlanSHA256`. With a one-person rule, the
planner's own apply is the approval.

**Apply** (scope `linux_checkpoint_damage_dispose`, at most 30 s as the other mutation
grants):

1. The command names `PlanSHA256`.
2. The helper re-inventories and requires byte-identical observations. Any change refuses
   and needs a new plan.
3. It publishes and fsyncs an immutable disposal intent binding the plan before the first
   unlink.
4. It removes leaves before parents, by pinned parent FD and identity, never recursively
   and never by pattern. It writes a tombstone per removal.
5. Replay after a crash uses the intent and tombstones, never inference from absence. This
   is the rule from [checkpoint-quarantine-disposal-design.md](../checkpoint-quarantine-disposal-design.md).
6. It publishes the receipt after the parent fsync.

A lost response is handled by exactly one lookup in the same delivery (the CKP-100
pattern, `internal/nodeclient/lost_response.go`). The CP checks the grant at the
receipt's `CompletedAt`.

### 5.3 Audit evidence

The CP keeps immutable rows: diagnosis, fence command and receipt, plan, approvals
(actor, time, reason), every grant issued (at most 16 per disposal, as in the resume
disposal), and the receipt. All of them stay queryable by operators for the retention
period (**HUMAN**, decided as Q4d: at least 1 year and for the life of the machine row).

The receipt binds:

- the plan hash;
- per object, the prior identity and digest (or `unverified_removed`), plus its tombstone;
- the retained set;
- the released hold IDs and amounts;
- the completion time.

The evidence contains hashes and identities only. It contains no tenant bytes, no paths
outside the owner root, no grant secrets and no CKP-12 messages.

### 5.4 Never deleted automatically

- Nothing is removed on expiry, timeout, retry exhaustion, reboot or a missing receipt.
  Diagnosis and fencing never remove anything.
- The source owner's disk pair and the checkpoint copy's root and data stay until the
  tenant has chosen cold restart, delete or reset. An authentic pair is never deleted
  while the machine could still use it.
- The operator path never removes anything not named in an applied plan. That includes
  names, inodes or objects that appeared after the plan.
- Other checkpoints, owners, attempts and quarantine copies are not removed (CKP-20 keeps
  its own path), and neither are the manifest, ownership journal, provenance,
  `.damage-fenced.json` and every receipt. These records are the history successors are
  authenticated against.
- D4 and D7 bytes are moved to a root-only forensic hold instead of being unlinked, if
  the human owner sets a forensic retention (§6 Q4). They are unlinked only by a second
  plan and apply after that period.

### 5.5 Rollback limits

- Diagnosis, fence and plan are free to abandon. A fence is permanent for that resume
  attempt, as an abort is today, but it removes nothing.
- A cold restart cannot be undone into a warm resume. The original checkpoint stays
  retained and charged until its collection or disposal.
- An unlink cannot be rolled back. The apply is the point of no return, and a partial
  apply can only continue forward under the same intent.
- CP rows are never rewritten. A wrong release is corrected by a new compensating
  record, never by editing a receipt.
- A downgrade to REV_S3 after a fence or intent is written makes the helper's projection
  refuse (§2.2). Recovery then needs the newer helper.

## 6. Questions for the human owner

Q3, Q5, Q6, Q8 and Q10 are **security-design decisions**: they set who may destroy evidence,
what a tamper signal triggers, and which bytes may boot a tenant's machine. Q1, Q2, Q4
and Q7 are product, retention and accounting decisions.

**Decisions.** Q1, Q2, Q4(a)–(d) and Q7 were decided on 2026-12-05 as recommended
([decisions brief](../decisions-brief.md) S4, batch A, which also covers
[CKP-101](../security/findings-register.md#ckp-101)), and Q6 the same day (brief S5,
batch C). Q3, Q5 and Q8 were decided on 2026-12-06 ("Accept all three (Recommended)",
brief S5), and Q4(e) the same day ("3 diagnoses, 10 min apart (Recommended)"). Q9 was
decided on 2026-12-04. The owner decided Q10 on 2026-12-27. Each answer follows its question below. The Q4
periods are control-plane configuration with the decided values as defaults
([checkpoint damage](../operator/checkpoint-damage.md#configuration)).

1. **Tenant visibility of data loss.** Should the tenant always see `checkpoint_damaged`
   and `checkpoint_lost` with a class-level reason (proposed), or a generic
   `recovery_required` without a reason? Should a tenant be told when an operator
   disposes of their checkpoint bytes (proposed: yes, with the receipt hash)?
   **Decided 2026-12-05: as proposed.** The tenant sees the class-level reason (§4.3)
   and the disposal receipt hash. S1 holds the class-to-reason mapping
   (`checkpoint.DamageTenantReason`) for S2.
2. **Reset.** Should `checkpoint-reset` (fresh template disks, disk data lost) be offered
   at all, or is delete the only exit from `checkpoint_lost`?
   **Decided 2026-12-05: no reset in beta.** Delete is the only exit from
   `checkpoint_lost`; slice S7 is not built for beta and can be added later. No reset
   route exists.
3. **Two-person rule.** Does operator disposal need a second, distinct platform
   administrator to approve the exact plan hash (proposed: yes for D4 and D7, no for D6
   legacy), or is one person enough for every class?
   **Decided 2026-12-06: as proposed.** A second, distinct platform administrator must
   confirm the destructive D4 and D7 actions; D6 needs one. Slice S5 builds it.
4. **Retention periods.**
   - (a) Minimum time a fenced damaged checkpoint is kept before typed collection or
     disposal may run (proposed: none for typed, 7 days for operator).
   - (b) Forensic hold for D4 and D7 bytes (proposed: 30 days, then a second
     plan and apply).
   - (c) Plan expiry (proposed: 15 minutes).
   - (d) Retention of diagnoses, plans and receipts (proposed: for the life of the
     machine row, and at least 1 year).
   - (e) D5 persistence (proposed: 3 diagnoses at least 10 minutes apart).

   **Decided: (a)–(d) on 2026-12-05 and (e) on 2026-12-06, all as proposed.** S1 makes
   them configuration (`checkpoint_damage`) with these defaults and bounds, applies (e)
   (`checkpoint.DamageD5Persistent`) and records at most one diagnosis per checkpoint
   per (e)'s spacing. (a)–(c) act in S5; (d) holds because nothing deletes a diagnosis.
5. **Security process.** Should D4 or D7 (a substituted inode or directory, or invalid
   provenance) open a security incident and put the node into maintenance mode until
   reviewed? Until that review, may the tenant still cold-restart from the source owner's
   pair (proposed: yes, because the source pair is authenticated by content and is outside
   the suspect directory), or must the tenant wait for the security process?
   **Decided 2026-12-06: as proposed.** A D4 or D7 opens a security incident and puts the
   node into maintenance mode; a cold restart from the source owner's pair stays allowed
   (`checkpoint.DamageRecoverySource` offers only that pair for D4 and D7). S2 records the
   incident and cordons the node when a D4 or D7 fence completes (§7.3); S5 adds the
   operator's review and disposal.
6. **Old-boot cold recovery (S6b).** May an authentic disk pair from a pre-reboot
   checkpoint boot a fresh owner on the new boot? This relaxes the same-boot binding of
   cold recovery. It needs a security review against the
   [multi-generation contract](multi-generation-reboot-contract.md) §9.
   **Decided 2026-12-05: no old-boot recovery** until the reboot contract review. S6b
   waits; the reason `old_boot_checkpoint` is reserved and produced by nothing.
7. **Quota while awaiting an operator.** Is a checkpoint in
   `awaiting_operator_disposal` charged to the tenant's quota or to a platform account?
   **Decided 2026-12-05: a platform account**, so tenants do not pay for an operator
   queue. No billing exists; the charge is the project quota
   (`internal/machines/store.go` `usageWhere`, which counts unreleased
   `machine_checkpoint_reservations`). The state `awaiting_operator_disposal` does not
   exist before S2, so the attribution (charged to a platform account instead of the
   project's quota, with the reservation row left unreleased, §4.2) is S5's accounting
   split, built with the operator disposal that first reaches that state; S5 designs
   how the platform account is represented.
8. **Source owner pair as a recovery source.** Is a content match against the manifest
   (§2.3) sufficient authentication for the source owner's disks, given that their only
   other binding is the sealed inode identity from launch time? The alternative is to
   require an additional disk-seal digest at source exit, which needs a new on-disk
   record and so applies only to new checkpoints. The same question covers the
   checkpoint-copy candidate without provenance (D6 legacy, §2.3 item 2): content alone
   then authenticates it. That neither adopts nor backfills provenance, which
   [checkpoint-integrity-recovery.md](../checkpoint-integrity-recovery.md) forbids, but it
   does let a pre-`40888a01` checkpoint copy boot a fresh owner.
   **Decided 2026-12-06: as proposed.** A content match is enough for existing
   checkpoints, both the source owner's pair and a D6 checkpoint copy; a disk-seal digest
   recorded at source exit is a later slice for new checkpoints (a new on-disk record).

9. **Strict paths and provenance identity** (S0 finding, security). Should a resume claim, a
   retirement and the strict verifier refuse a checkpoint whose provenance exists but whose
   directory or object identity differs from it (a content-identical substitution)? Should they
   also refuse one whose provenance exists but is invalid? Today they accept both, because the
   bytes match the CP-pinned manifest. Refusing would move these cases into the diagnosis path. It
   would not affect legacy checkpoints, which have no provenance.
   **Implemented** as proposed by [CKP-110](../security/findings-register.md#ckp-110): both cases
   are refused (`ErrRecoveryRequired`, nothing written) and stay held for S1's diagnosis. A
   legitimately published checkpoint passes as before, because its record names the inodes the
   store published and nothing in the store rewrites them.
   **Owner decision (2026-12-04): refuse a missing record outright.** The review of #923 found
   that deleting the record of a new checkpoint made it look legacy, so the strict paths fell back
   to the content-only check and the tamper signal was lost. Every strict path now refuses a
   checkpoint without a record (`ErrRecoveryRequired`, nothing written, never backfilled). The
   store cannot tell a deleted record from a legacy checkpoint published before `40888a01`, so
   legacy checkpoints are held too and need recovery: S1's diagnosis classes them D6, and their
   paths are those of §3.2 (cold restart from an authentic pair, or operator disposal). For the
   same reason Q8's content-only authentication of a D6 checkpoint copy would also cover a new
   checkpoint whose record was deleted; the diagnosis cannot tell them apart either.
10. **Damaged ownership journal** (S0 finding). How should Shapebox handle damage to `.ownership.json`?
    **Decided 2026-12-27.** Use a separate operator-only hold outside D7 with no automated disposal. Preserve existing records and storage holds. This decision authorizes no deletion or release.

## 7. Rollout

### 7.1 Migrations

One migration, at the **next free number at implementation time**. That number is `0075`
at this base, but CKP-20 and CKP-22 PRs in flight may claim it; the implementer must
re-check `migrations/` immediately before merge, as #437 and #601 did. It adds:

- `checkpoint_damage_diagnoses`: append-only, bounded JSON, keyed by challenge;
- `checkpoint_damage_fences`: one per resume attempt or triggering operation, with
  command and receipt;
- `checkpoint_operator_disposals`, `checkpoint_operator_disposal_approvals`,
  `checkpoint_operator_disposal_grants` and `checkpoint_operator_disposal_receipts`;
- additive values for `machines.observed_state` (`checkpoint_damaged`, `checkpoint_lost`,
  `awaiting_operator_disposal`) and `machine_checkpoints.state` (`damage_fenced`);
- update-guard triggers that keep receipts and plans immutable, matching
  0049, 0063 and 0067.

The S6a reboot changes and the reset (S7) may need a second migration. Each slice states
its own.

### 7.2 Wire and on-disk compatibility (REV_S3)

- Every new DTO is a new type. `DiskRecoveryEvidence` v1,
  `CheckpointResumeRefusalResult`, `CheckpointAbortCommand` and `CollectionReceipt` v1
  bytes stay unchanged.
- New fields on existing commands (`DamageFence` on cleanup and collect) are optional and
  `omitempty`. A REV_S3 strict decoder refuses them, so an old helper refuses the command
  and the case stays held. That is fail-closed and needs no special path. This is pinned
  with `internal/revs3frozen` tests, as the renewal-smoke design did.
- New node routes on a REV_S3 CP get 404 (logged `unsupported`) or 403 `invalid_origin`
  (logged `not_recorded` with status 403), and the node drops the report, the CKP-12
  pattern (`internal/nodeclient/checkpoint_resume_failure.go:82-104`). Nothing advances.
- The new on-disk fence and intent names make a REV_S3 projection refuse
  (`checkpoint_projection.go:545-546`), which is fail-closed on downgrade. The projection
  reads every name in `persistent-checkpoints/` (`:259`), and no existing suffix matches
  `.damage-fenced.json`. This holds only for records in that directory, so the operator
  disposal intent, tombstones and receipt must also live there under new suffixes. Any
  record placed elsewhere must show its own REV_S3 refusal in S5's tests. A REV_S3 reboot
  inventory refuses them too (`reboot_inventory_linux.go:711`).
- The new observed states are unknown strings to REV_S3 UIs and CLIs, which offer no
  actions for them (§4.2).

### 7.3 Slices

Each slice is its own PR with an independent review. Steps S3 and later need the §6
decisions they depend on.

| Slice | Content | Depends on (§6) |
|---|---|---|
| S0 | Test-only damage injector on a real store (per class: flip byte, unlink, replace inode, chmod/chown, link, EIO via a device-mapper or FUSE error target on lab root, delete provenance, corrupt provenance), plus the class-derivation function and DTOs that refuse everything new | none |
| S1 | Read-only diagnosis: helper probe, node delivery, CP record, operator read. No state change | none |
| S2 | Damage fence (host and CP), states `checkpoint_damaged` and `checkpoint_lost`, tenant event | Q1 |
| S3 | Cold restart from an authentic pair (source owner pair, then checkpoint pair), driven by the fence | Q8 |
| S4 | Typed damaged collection for D1 (D8 triggers), D2, D3 and D5, through cleanup and collect, plus transition-drain acceptance | Q4a, Q4e |
| S5 | Operator disposal: plan, approve and apply, forensic hold, accounting split | Q3, Q4, Q5, Q7 |
| S6a | Reboot inventory: accept integrity-marked or damage-marked receipts and the typed `damaged_checkpoint` node | none beyond S4/S5 |
| S6b | Old-boot cold recovery | Q6 (security review) |
| S7 | `checkpoint-reset` | Q2: **not built for beta** (delete is the only exit) |

**S0 status (C7 of the [M5 exit-gate audit](../reports/m5-exit-gate-audit-2026-11-30.md)).** S0 is built
at `65500b6f` + this PR, with no migration and no wire change:
- `internal/checkpoint/damage.go` holds the `DamageDiagnosis` v1 DTOs. They refuse everything else:
  strict canonical decoding, no unknown fields, and a class that must equal the derived one.
  `DeriveDamageClass` is the one class function (D7 > D4 > D6 > D3 > D5 > D2 > D1).
- `internal/checkpoint/damage_corpus_test.go` is the test-only injector on a real store, with its
  held corpus:
  - 28 kinds (27 damaged, plus the intact control): byte flips, unlinks, an extra entry, a substituted inode (root, memory,
    state, manifest) and directory, chmod, truncate, hard link, chown and chgrp (root only), and a deleted or corrupt
    provenance record;
  - each kind names the observations S1's reader must report and the class they derive.

Not built: the D5 injector. It needs a device-mapper or FUSE error target on a lab root (audit C4).
The corpus found two gaps in §1.2, now Q9 and Q10:
- The strict store paths (`Verify`, `ClaimResume`, `Retire`) checked content, names, mode, owner and
  link count, but not publication provenance. A content-identical substituted inode or directory,
  and a missing or invalid `.provenance.json` over intact bytes, were therefore **accepted**, not
  held. That covered D4 by substitution, D6 and D7 when the bytes are intact. Fixed by
  [CKP-110](../security/findings-register.md#ckp-110) (Q9): `verifyLocked` and
  `PrepareUnlaunchedRetirement` refuse unless a record exists, is valid and names the exact
  directory and object identities whose bytes they hash. A missing record (D6, legacy or
  deleted) is refused too (owner decision 2026-12-04) and never backfilled; the intact control
  is the only kind the strict paths accept.
- The class function gives no class to a damaged `.ownership.json`. It returns `unclassified`,
  which stays held with no path.

**S1 status (2026-12-06).** S1 is built by [#988](https://github.com/Shapehost/shapebox/pull/988), with migration `0093` and two new node routes and
one new helper route:
- **Reader.** `checkpoint.Reader.DiagnoseDamage` (`internal/checkpoint/damage_reader.go`)
  observes the seven objects and the directory under the store lock, opening every name
  without following links. It reads, never writes, never backfills provenance. Two notes on
  §2.1: a name that is not a regular file (a symbolic link, a FIFO, a directory) is
  `substituted` with its identity and no digest, which the S0 DTO now allows; and without a
  usable provenance record the reader cannot see an identity-preserving substitution, so the
  corpus kind `corrupt-provenance-and-replace-state` reports only the provenance (D7 either
  way). Every corpus kind is diagnosed with exactly its named states and class.
- **Source pair.** The helper observes the source start's retained `root.ext4` and
  `data.ext4` against the identities its prepared ownership sealed, the runtime owner, mode,
  size and full digest (§2.3), and reports `matches`, `differs`, `missing` or `unreadable`. The probe also checks the prepared boot and jail identity and reopens both matching names while the hashed files remain pinned.
- **Probe and record.** The trigger is `resume_preclaim` only: after the helper answers a
  refusal probe with no observation, the node asks for a damage probe (scope
  `linux_checkpoint_damage_probe`, bound like the refusal probe's grant), the helper
  diagnoses under the lifecycle lock, and the control plane records the diagnosis once in
  the append-only `checkpoint_damage_diagnoses` (no UPDATE, DELETE or TRUNCATE), at most one
  per checkpoint per D5 spacing and 64 per checkpoint. The other triggers bind other
  commands and come with S2 and S4. The diagnosis changes no checkpoint, machine or hold.
- **Operator read.** `GET /v1/recovery/checkpoint-damage/{machine}`, platform
  administrators only ([checkpoint damage](../operator/checkpoint-damage.md)). It adds, per
  checkpoint, the Q4e persistence, the §2.3 recovery source and the Q1 tenant notice that S2
  will show.
- **Decisions as code.** The Q4 periods are configuration (`checkpoint_damage`) with the
  decided defaults; the class-to-reason mapping, the recovery source (with Q5 and Q8) and the
  D5 rule are pure functions in `internal/checkpoint/damage_policy.go` for S2 and S5.

**S1 admission fix ([CKP-117](../security/findings-register.md#ckp-117), 2026-12-07).** On
the helper's fleet path S1 admitted the damage probe through the refusal probe's
admission, whose projection reads every capture's ownership metadata strictly. A
missing or corrupt manifest, an extra entry or a damaged ownership journal of the probed
checkpoint therefore refused before the diagnosis, and the node logged
`helper_unavailable` (fail-closed, no diagnosis); S1's tests called the manager directly.
The damage probe now has its own admission (`checkpointDamageProbeManager`). It keeps
the route binding, the borrowed manager, the busy set and the other-alias exclusion. Its
projection (`readCheckpointDamageProjection`) differs in one rule: when exactly the
probed capture's metadata does not read, at the probe's suspend operation and manifest
pin, and no resume or transition record names that capture, the projection records it
as damaged, keeps its full hold and goes on; every other record and capture is read as
before, and the probe must name a capture the owner published. Store reads run under
`checkpoint.ReadOnlyContext`: no orphan sweep, and any store mutation refuses. Tests go
through `PersistentFleet.ProbeCheckpointDamage` for every class, including a flipped and
a missing manifest, a foreign entry, a missing directory and a damaged ownership journal
(Q10, `unclassified`). S2 builds its fence on this admission.

**S2 status (2026-12-07).** S2 is built with migration `0096` (after CKP-105's `0094` and
`0095`, whose checkpoint states it keeps), three new node routes, one tenant route and two helper
routes; operator guide: [checkpoint damage](../operator/checkpoint-damage.md).
- **Fence (§2.2).** `CheckpointDamageFenceCommand` v1 embeds the latest accepted diagnosis
  (`internal/hostruntime/checkpoint_damage_fence.go`). A project writer requests it
  (`POST …/machines/{m}/checkpoint-damage-fence`); the node delivers it from its own queue
  (`damage-fence-next`, `-authorize`, `-complete`; scope `linux_checkpoint_damage_fence`,
  30 s). The helper re-runs the diagnosis under the lifecycle lock and requires the same
  observations except `ObservedAt`, proves the resume pre-claim (no resume, abort or cold
  record, no launch marker, no deletion, ownership `source_exited` revision 1, read from
  the re-run diagnosis when the projection tolerated the capture's metadata) and the
  checkpoint's own boot (Q6), then publishes `<resume>.damage-fenced.json`. A lost
  response is recovered by one lookup. Only the `resume_preclaim` trigger is fenced: it
  is the only trigger with a diagnosis; the D8 triggers (delete, historical collection,
  transition) come with S4, so [CKP-101](../security/findings-register.md#ckp-101) stays
  open.
- **Pre-claim ownership.** Before offering or admitting a fence, the control
  plane checks that the latest diagnosis reports intact ownership in
  `source_exited` revision 1. It repeats that check before granting execution.
  A different phase or revision can remain diagnostic evidence. The D5
  persistence count restarts when the trigger or ownership changes.
  The receipt verifier checks the same pre-claim condition on the repeated
  diagnosis. The helper still reads the actual journal under lock. This
  grants no recovery or disposal path for damaged ownership records.
- **Admission review (CKP-117).** The fence and its lookup use the tolerant damage
  admission; the caller guard lists them. They need it: a D2 manifest, a D3 missing entry
  or foreign name and a D4 substituted directory cannot pass the strict projection, so a
  strict fence could never fence them. They write only the fence receipt, never the
  store, and the re-run diagnosis reads under `checkpoint.ReadOnlyContext`. The rule that
  any transition record refuses the admission is now its own function with a test
  (`checkpointDamageProjectionAdmits`, the rv991 gap).
- **Closing the owner.** Any fence refuses, on that owner: the strict projection
  (`readCheckpointProjectionBound`: abort, cold recovery, cleanup, retirement, ordinary
  recovery), the resume claim, `checkpointResumeFence`, `checkpointPreclaimProof` and the
  transition launch fence. The fenced resume route is settled (`checkpointRoutePending`).
  A REV_S3 or S1 projection and the reboot inventory refuse the unknown name.
- **States (§4.2).** On completion the CP cancels the resume, releases its compute,
  keeps every disk and checkpoint hold, and shows `checkpoint_damaged` (an authentic pair
  exists, §2.3) or `checkpoint_lost`. A D5 is fenced only once persistent (Q4e). The
  `machine.checkpoint_damaged` event, the fence operation and the machine list carry the
  class-level reason and `disk_data_preserved` only (Q1). The web UI renders every state;
  there is no reset route (Q2).
- **Delete and Q7.** A tenant delete of a fenced D4, D6, D7 or foreign-name D3 moves the
  machine to `awaiting_operator_disposal`; its checkpoint-bound holds are then charged to
  the platform account: the project quota (`projectQuotaUsage`) leaves them out, node and
  fleet accounting still count them, and every row stays unreleased (§4.2), so machine
  delete still refuses. A delete of a typed class waits for S4. The operator read lists
  each fence with its `quota_attribution`.
- **Incident (Q5).** A completed D4 or D7 fence is a security incident: the CP records a
  `checkpoint.damage.incident` system audit event and cordons the node when it was
  active (maintenance transition of source `checkpoint_damage`, by the requester); an
  administrator lifts it through the capacity configuration after review. S3 must admit
  the cold restart from the source pair on that cordoned node.
- **Periods as floors.** The decided Q4 values are now floors (a plan expiry a ceiling):
  configuration may lengthen, never weaken them (rv988).
- **Large disks (rv988).** A diagnosis must answer inside its 30 s window, which cannot
  hash a disk of tens of GiB. Chosen: bounded incremental hashing
  (`internal/checkpoint/damage_hash.go`), not a longer window. Each call hashes until five
  seconds before its deadline and keeps the partial SHA-256 state in helper memory, bound
  to the file's full identity including ctime (which user space cannot set) and saved
  only for files whose ctime is at least one second old; the next probe resumes. Why: a
  longer window would hold the owner's lifecycle lock and the node's delivery lock for
  minutes per attempt, block other deliveries on the node, and need a new probe window in
  the wire format and migration `0093`'s constraint; incremental hashing keeps every
  window, lock and wire format of S1 and costs only more attempts for a large disk. The
  bytes a cold restart boots are re-hashed from their own pinned descriptor anyway
  (§2.3).

Not built in S2: cold restart (S3), typed damaged collection and the D8 triggers (S4),
operator disposal with the second administrator, forensic hold and the release of
platform-attributed holds (S5), and the D5 injector.

### 7.4 Test plan per slice

Every slice runs real PostgreSQL tests on the lab host and Linux-root store and executor
tests in the guarded lab-host Docker runner. Native macOS skips earn no credit.

**Fault matrix.** The rows are class × discovery trigger × boundary.

- **Classes:** D1–D7, plus intact as the control, and D9 for S6.
- **Triggers:** resume pre-claim, cleanup, historical collect, transition drain and
  reboot inventory.
- **Crash or race boundaries:**
  - before the fence;
  - after the fence before the CP receipt;
  - for cold restart: after the clone intent, and after the clone but before launch;
  - for collection and disposal: after the intent before the first unlink, between
    unlinks, after the last unlink before the receipt, after the receipt before CP
    completion, and a lost response (exactly one lookup);
  - grant expiry between receipt and response;
  - a concurrent ordinary Resume, cold recovery, delete, second diagnosis, and reboot
    registration;
  - damage that changes between plan and apply (refuse, new plan).

Every row asserts:

- no claim or launch from a damaged directory;
- no removal outside the bound set;
- holds released exactly once, and only at the terminal receipt;
- a replay equals the original receipt;
- REV_S3-shaped requests are refused.

S0 generates the corpus; each later slice states which rows it turns from "held" into
"recovered" and keeps the rest asserting "held".

**Cross-node and cross-project authz matrix.** Extend
`internal/httpapi/authz_node_matrix_integration_test.go` and `authz_matrix_integration_test.go`
with every new route. Requirements:

- Node B cannot probe, fence, plan or apply for node A's checkpoint, even with a valid
  certificate and a guessed operation ID.
- A project writer in project Y cannot act on project X.
- A project writer cannot reach operator plan, approve or apply.
- A platform administrator cannot approve their own plan when the two-person rule is on.
- A stale, expired or wrong-scope grant is refused at the helper.
- A node-supplied replay marker is refused (the CKP-100 rule).

The matrix must reach every new route through real records, not stubs (the #590 lesson).

**Mutation.** Each slice names its mutants, and an independent reviewer must see each one
killed by a named test. At least these:

- the class priority order;
- `matches` vs `differs` on the source pair;
- identity vs content in the authentic-pair check;
- fence presence in Resume, cold recovery and transition admission;
- the missing-object-only-under-intent rule;
- foreign-name refusal in typed collection;
- plan re-inventory equality;
- the approver ≠ planner check;
- the live-reference busy set (each member removed singly);
- exactly-once release;
- the receipt grant check at `CompletedAt`;
- the REV_S3 projection refusal on the new file names.

## 8. Relation to existing designs

- [checkpoint-integrity-recovery.md](../checkpoint-integrity-recovery.md): D1 at a
  pre-claim resume is kept byte-for-byte. This design widens the triggers and classes
  without a generic skip-verification switch, which that document forbids.
- [checkpoint-quarantine-disposal-design.md](../checkpoint-quarantine-disposal-design.md)
  and [checkpoint-cold-disposal.md](../checkpoint-cold-disposal.md): the same rules apply.
  The durable intent comes before the first unlink, removal is by identity, missing
  objects are accepted only under the intent, and only the terminal receipt releases
  anything.
- [checkpoint-reboot-retirement.md](../checkpoint-reboot-retirement.md) and
  [multi-generation-reboot-contract.md](multi-generation-reboot-contract.md): S6a only
  widens what the inventory accepts, bound to receipts. S6b is a new execution authority
  and waits for the security review.
- [reboot-deleted-owner-registration.md](../reboot-deleted-owner-registration.md)
  (CKP-99) and [CKP-20](../security/findings-register.md#ckp-20): separate paths. The
  operator disposal here does not cover retired-attempt quarantine copies. Under that
  design's decision B, a deleted owner with any checkpoint history, damaged or not,
  stays refused as `deleted_owner_history`; S6a does not change that. CKP-38 is
  addressed in §4.2.
- [multi-generation-reboot-contract.md](multi-generation-reboot-contract.md) §3: a cold
  restart from S3 is a cold recovery for that contract's Q4 (`generation_straddle_untyped`
  when it lands on a newer helper generation). It adds no new straddle class.

## 9. S3 verification before launch

The helper can check a proposed successor under the owner lock. It requires
one current suspend receipt and the matching completed fence on disk. It
compares the canonical source exit journal with the suspend receipt, repeats
the diagnosis on the same host boot and hashes both selected disks while
holding them open. A different pair requires a new decision. A damaged
journal stays on the separate operator hold without automated disposal.

The public check closes its descriptors before returning. Its result
cannot be used as a launch grant. An internal helper path keeps the
lifecycle lock and both descriptors through a bounded grant request
after the initial hashes. It rereads the completed fence, suspension
and ownership journal, checks the live directory and both disk names,
then verifies the grant against the current trusted key, node and
generation. A byte-identical replacement journal still fails identity
verification. The consumer receives a context bounded by grant expiry.

Only disposable fixture copies use this path today. A production
launcher still needs durable target allocation, verified copies and
a final authority check at launch. Long target preparation must not
extend the execution grant.

### Successor command and execution grant

The control plane derives a version 8 machine preimage from the saved
version 5 resume. It binds the old operation and hash, new assignment,
generation, disk owner, artifacts, template and reservation sizes. The
generic machine dispatcher continues to refuse this preimage. Only the
dedicated recovery command digest covers both that preimage and the
candidate with its completed fence. A retry or prior cold origin needs
separate lineage handling and remains refused by this constructor.

The recovery grant scope is `linux_checkpoint_damage_recovery`. Its
maximum lifetime is 30 seconds. Verify the operation and digest against
the trusted node and current generation. A grant issued before the
proposal cannot be used. The existing fence, resume and abort-based
recovery scopes remain separate. The control plane signs only after a locked eligibility check.
The production helper still needs the late grant exchange.

### Project writer request

The internal proposal checks the writer's project membership and
machine ownership. The writer names the machine, the fence operation
from the machine listing and one disk source, and acknowledges process
loss. The control plane checks the current operation and obtains the
receipt digest inside the transaction. No host receipt or manifest
digest is required from the tenant. A successful proposal does not
reserve compute, issue a grant or expose a restart action.

### Durable admission

The internal reservation transaction rechecks the proposal, reserves
compute and the additional source disk, and records the operation and
private command on the completed fence. The old assignment remains
suspended. The same project and key replay the same operation after
authorization. A conflicting request or deletion cannot replace it.
A lost commit response requires replay with the same key.

The command uses `shapebox/checkpoint-damage-recovery-command/v1`.
Generic dispatch cannot deliver this pending operation. Tenant submission
remains disabled until dedicated delivery, grant checks, host verification,
launch and crash recovery are available. Q10 stays an operator-only hold
with no automated disposal. Legacy lab summaries of cold recovery alone
cannot establish the full disk charge for a pending damage recovery.

### Node preparation

An authenticated node can discover its own pending recovery operation
IDs in pages of 32 in the internal store. Advance past the last ID in
each page even if an individual lookup fails, and restart on an empty
page. Each lookup checks the original writer, current assignment,
completed fence, same boot, incident cordon where applicable, capacity,
qualification and the numeric recovery capability. It verifies the
saved command and request under lock and returns the same identity
after commit. Compute and the extra disk are already charged.

Discovery and preparation grant no execution authority. No production
client advertises this capability. The node grant route repeats the locked
lookup and matches the supplied digest to the complete recovery command.
After acquiring the operation lock it checks the certificate, generation
and current inventory again. A failed commit returns no grant even if
the database actually committed.

The 30 second execution grant cannot cover an unbounded preparation
phase. The helper must preserve the owner lock and verified descriptors
through the handoff to launch. Schema 115 records the first committed
authorization time on the same immutable recovery request. A retry
rechecks eligibility and keeps that time even when the first response
was lost. No signature is stored. The timestamp alone proves neither
delivery nor execution. Installed verification, launch and crash
recovery remain open.

### Damage target allocation

The trial allocator requires an empty successor workspace and the two
verified source descriptors. It creates a separate
`checkpoint-damage-recovery` journal. An exclusive intent binds the
workspace, journal, operation, profile and command digest. The directory
receipt records each component leading to the new jail. Before cloning
each disk the allocator persists a creation intent, creates an empty
file exclusively, syncs the file and parent and records its inode.

After each grant recheck the allocator verifies the directory chain,
record contents and identities before using the target. An interruption
leaves the workspace intact. A new allocation refuses that workspace.
Reboot inventory refuses the journal under Q6. There is no implicit
adoption, rollback, cleanup or authorization to boot from an old host
session. The allocator writes `prepared.json` only after both verified copies
and the directory sync. It records the command, profile, boot, disk
seals and six earlier receipt identities, timestamps and digests.
Version 2 also records the source claim digest, device, inode and
modification and change times. A version 1 marker cannot establish
the original claim and remains held without modification.
A fresh reader checks the exact workspace and journal contents, verifies
each receipt against the command and live paths, hashes both disks
and walks the directories again. A missing marker or any launch record
prevents this prepared-only check from succeeding. The reader never
reconstructs evidence or grants execution authority.

Installed use still needs fleet assignment, live boot observation on
restart and a launch under fresh authority.

The read-only fleet planner checks the source owner and requires the
exact live warm resume alias. Diagnosis can also handle a retired or
absent alias. Those cases remain held for recovery pending a check of
retirement history. The proposed owner takes the next unused UID above
all live and reserved UIDs and the corresponding GID. It inherits the
manifest resources and network mode. No route or workspace is created.
The helper checks retired IDs and the root history budget before
recording the source claim. Admission must be repeated at launch.

### Source reservation after a damage fence

The internal Linux trial checks the proposed operation against retired
routes. Within the authorized disk check it opens the source journal
beneath the pinned fleet, verifies the exact current fence and capture,
then rechecks authority after the directory barrier. An exclusive
`<resume>.damage-recovery-claim.json` binds the recovery command and
proposed target. The reader permits one claim and one matching fence.
Refuse before writing if the record exceeds 64 KiB or the directory
would exceed 8,192 entries.

After interruption, account for active compute and an extra disk
budget after checking prior releases. A second request, even with the
same command, stops before signing. An orphaned claim blocks resume
and Q6 reboot inventory. A damaged ownership journal still requires
the separate Q10 operator hold. No automatic disposal is permitted.

The source callback already holds the owner lock. It tries the fleet
lock without waiting and returns busy on contention. It then reads the
routes again and keeps both locks through exclusive publication of the
claim. The trust provider must read a local snapshot without acquiring
either lock. The [fleet writers](../fleet-route-retention.md#11-writers-class-w)
honor reserved IDs and runtime identities when creating new routes.

### Capacity before a recovery claim

The source manager is already locked. Count its retained disk and
checkpoint copies directly from the pinned projection. Refuse an
unsettled alias or conflicting checkpoint work. Use ordinary fleet
accounting for the other owners, snapshots and exports. Add a disk and
compute allocation for the successor. If capture metadata is missing,
keep the additional source copy and compute hold. A damaged ownership
journal remains ineligible.

Check the tenant limits, qualification reserve, ancestor memory and
host capacity before writing. Recheck authority after the journal
barrier. Require two free fleet entries for the workspace and eventual
route. A future publisher must repeat the space check.

### Preparing a held workspace

Create the private workspace exclusively under the fleet lock after
the source claim is durable. Release the fleet lock before cloning.
Keep the source lock, original grant deadline and open source disks.
Recheck the claim bytes, inode and timestamps together with the named
directories and current authority during preparation. A replacement
claim with identical bytes still interrupts the operation.

An empty workspace or partial allocation remains held. A prepared pair
also stays outside the live routes. No retry adopts a workspace. Launch
still requires a distinct route, current capacity and fresh authority.
Never use a claim as authority to boot or release a predecessor.

### Checking preparation after a helper restart

The private [fleet lookup](../../internal/hostruntime/checkpoint_damage_lookup_linux.go)
checks the current source capture, fence, reservation, live warm
alias and retired route history while holding the source lifecycle
lock. The workspace must match the locked directory. Compare the
source claim with the identity recorded at preparation. Verify the
current boot and both target disks outside the fleet lock, then
reopen the fleet and repeat the source checks. Refuse any change of
the fleet, source, journal, target or claim identity.

This reports only whether the prepared pair passed inspection. The
caller receives no descriptors, grant or route. An older marker,
interrupted preparation or replaced claim stays held. A damaged
ownership journal remains in the separate operator-only hold.

### Startup evidence for a damage recovery

The [startup result](../../internal/hostruntime/checkpoint_damage_recovery.go)
binds the running observation and runtime identity to the dedicated
recovery command digest. Require the reserved operation, manifest
resources and network mode, same host boot, different guest boot and
explicit loss of process state. The start must follow or equal the
proposal time and precede or equal completion. The complete result
must fit the 64 KiB journal reader.

Before accepting the result locally, compare its runtime UID with
the reserved UID and its profile digest with the profile derived for
that workspace. A result cannot establish current liveness. Durable
acceptance still requires the source claim, launch evidence, exact
started record and the first committed authorization. No result alone
releases source disks or permits another launch.

### Historical receipt storage

[Schema 116](../../migrations/0116_checkpoint_damage_result.sql)
adds a nullable startup result and recording time to the fence. Existing
requests receive neither. Authorization must already exist before the
result update. Retain the first result and its recording time unchanged.
The [internal store](../../internal/machines/checkpoint_damage_result.go)
authenticates the node and checks the machine, project, operation,
complete command and startup times. A lost acknowledgement permits an
exact retry. A different receipt conflicts.

After storage, omit the operation from discovery and refuse preparation
and new grants, including a lookup waiting on the fence. The source
assignment remains suspended, the operation pending and all resources
charged. A separate reconciliation step must establish the successor
incarnation and runtime state. Submission and applied receipt lookup use separate node routes.

### Verifying the successor assignment

The [lineage reader](../../internal/machines/checkpoint_damage_lineage.go)
reconstructs the successor from the locked version 5 resume, fence,
private command and startup receipt. It checks the source assignment,
node generation, boot, operation request digest and both reservations.
It refuses a conflicting incarnation, command receipt or ordinary cold
recovery. The result is valid only inside that transaction.

The generic dispatcher excludes damage recovery operations even if
the assignment is pending without a command receipt. Its redacted
request event cannot reconstruct the private command. The private
transaction below is still disconnected from live delivery.

### Applying an accepted startup once

[Startup reconciliation](../../internal/machines/checkpoint_damage_apply.go)
serializes retries on the node. First application requires the held
lineage and an accepted qualification on the current Ready generation.
One transaction inserts the successor incarnation and command receipt,
advances the machine and running interval, records the startup observation
and completes the operation with a redacted event. The observation
uses the original completion time. The checkpoint remains fenced and
the project keeps both disk charges and the compute reservation.

After a lost acknowledgement, retry the same operation and recovery
digest. Compare the durable incarnation, command receipt, observation,
report hash and public outcome. A historical replay never advances
the running interval or refreshes liveness. A revoked node cannot gain
a new incarnation. Existing accepted history remains readable.

### Stopping an accepted successor

The [runtime binding](../../internal/machines/checkpoint_damage_runtime.go)
checks the private envelope and accepted startup history for desired
state, runtime observations and stop. Use the recovery digest throughout.
The machine preimage alone cannot identify the runtime. A new stop
requires the current assignment, epoch and generation. A cleaned failed
boot report cannot replace a successful startup. A terminal report must
preserve the guest boot, profile, UID and start time and cannot predate
the last applied running report.

Compute remains charged through the stopped observation. Completion
matches that observation before releasing compute. Retrying a completed
stop reads its existing receipt. Source, checkpoint and successor disk
charges remain with the project. A damaged ownership journal stays on
its separate operator-only hold with no automated disposal.

Production dispatch stays disabled pending helper launch, interruption
recovery, node reconciliation and dedicated cleanup.

The [node stop reader](../../internal/nodeclient/lifecycle_stop.go)
checks the local node identity, a separately supplied stop ID and the
accepted startup result before returning saved progress. It opens only
the requested entry beneath the pinned journal directory. A receipt
requires a matching stopped status, released compute and retained disk
reservations. A directory sync failure returns no proof. Reading never
invokes a helper or sends a report. The [private retry path](../../internal/nodeclient/checkpoint_damage_stop.go)
uses the saved status as its durable outgoing report. The stop ID is
the report key and the original stop time is the observation time.
Require an applied stopped receipt with the exact owner and disk holds
before sending completion. A lost response repeats both requests
unchanged. Only a durable completion suppresses further requests.
An intent alone cannot generate either request.

The pending queue omits completed stops. Restart must therefore also
recover the accepted startup and stop ID independently of that queue.
Live delivery and reporting of spontaneous exits remain disabled.

### Finding recovered owners after restart

The [startup acknowledgement](../../internal/machines/checkpoint_damage_result.go)
requires applied history and the digest of the full startup result.
Two different processes can report the same command. Their results
must remain distinguishable. The node checks that digest, the applied
observation, node, machine and disk holds before saving a record.

The [startup journal](../../internal/nodeclient/checkpoint_damage_startups.go)
is separate from completed checkpoint work that can be pruned. It
keeps the canonical result under its operation ID and result digest.
A synced staging file is linked without replacement. Unpublished names
are ignored for ownership and counted against the 1024 entry and 8 MiB
limits. The writer reserves room for both names. A conflicting result,
malformed entry or failed directory sync blocks use of the inventory.

The lifecycle retry sweep rotates through up to 32 entries per pass,
even with no ordinary assignments. It asks for desired state and
requires the exact assignment and current operation before replaying
a saved stop. It supplies no helper authority. The caller must bound
the pass and separately handle missing proof. Initial boot scheduling and admission capacity checks remain open.

### Rechecking prepared disks during authorization

The [private preparation handoff](../../internal/hostruntime/checkpoint_damage_lookup_linux.go)
holds the source lifecycle lock and takes the target workspace lock
without waiting. Rehash both disks before requesting a fresh grant.
Keep their descriptors, parent directories, allocation records and
prepared marker pinned across the request. Release the fleet lock before
waiting for the signer. Check both reboot fences, host compatibility,
the original source exit, reservation and claim, live trust and grant
deadline again before passing the descriptors to the consumer.

The [capacity check](../../internal/hostruntime/checkpoint_damage_capacity_linux.go)
counts the prepared disk pair once. The projection preserves any separate
source compute hold when capture metadata is missing. Recheck peer
usage and host capacity after the wait. The check reserves no route.

This callback is valid only for the unchanged prepared layout. A launch
needs separate checks for the additional files, a durable interruption
record and a route that accounts for the held workspace. No descriptor
or grant remains usable through this interface after the callback.

### Recording the launch attempt

Before handing over the disks, the [preparation guard](../../internal/hostruntime/checkpoint_damage_prepared_linux.go)
exclusively creates and syncs `launch.json` and syncs its directory.
The record binds the prepared marker, recovery operation and command
digest, profile, boot and grant interval. It contains no signing material.
Only the publishing call can continue, using its in-memory file identity,
change time and digest. Recheck authorization after publication.
An empty, replaced or fully written record on reopen blocks another
attempt. Preserve the workspace for operator review even if the caller
never reached process creation.

The consumer still requires the prepared layout. Starting a contained
process needs separate checks for staged files and ownership records,
including the case where containment was recorded but spawn failed.
The launch record proves neither startup nor permission to dispose.

### Ownership immediately before a contained spawn

For a boot with containment and a final authorization callback, the
[ownership guard](../../internal/hostruntime/checkpoint_damage_spawn_linux.go)
checks three records against the current session. The unspawned record
binds the helper, command and boot. Prepared ownership binds the disk
pair and runtime resources. The containment attestation binds the
prepared digest and cgroup. Check the exact directory contents before
and after authorization. A replacement with identical bytes also fails.

Under the workspace lock, consume only this attempt's transient
unspawned marker through the pinned directory. Require successful
unlink, directory sync and confirmed absence. An interruption leaves
the launch hold in force. Never infer permission to retry from absence
or drain a contained attempt through ordinary transition settlement.
A damaged journal remains an operator-only hold.

The private boot path combines containment and authorization. Its
staged target stays outside ordinary routing. Live recovery delivery
and transfer to the runtime manager remain open.

### Staged files for a contained recovery

The [stage guard](../../internal/hostruntime/checkpoint_damage_stage_linux.go)
opens the prepared directory chain before copying. Create Firecracker,
jailer, the kernel and any initrd exclusively below those descriptors.
Capture the writer's file identity after sync and keep a matching
read-only descriptor through launch. No writable duplicate survives
to prevent execution. Cancellation leaves incomplete copies held.

Before authorization, verify each staged digest under the launch
deadline and require the exact directory contents. Check the names,
file identities, timestamps, modes, link counts and owners again around
spawn commit. The prepared ownership record must match the pinned work
and jail directories and both disk identities and sizes. Recovery seals
remain responsible for disk contents. This does not admit a staged
workspace into ordinary fleet scans or grant authority to restart it.

### Accounting for the staged target

While the ownership guard is active, the [private fleet check](../../internal/hostruntime/checkpoint_damage_lookup_linux.go)
can inspect the one reserved target with staged files. It requires the
original workspace, launch record, claim, command, profile, boot and
disk pins. The authorization expires when the callback returns even if
a caller strips cancellation from a derived context. Ordinary readers
still refuse a held directory containing persistent ownership.

Recheck the route slot, history budget, peer usage, source exit, both
reboot fences and live grant. The reservation already charges the disk
pair. Keep any separate source compute hold when the manifest is
missing. This check creates neither a route nor a manager. The lifecycle
lock and durable result still need to transfer to the runtime owner
before enabling recovery delivery.

### Holding a contained startup through shutdown

The [private launcher](../../internal/hostruntime/checkpoint_damage_boot_linux.go)
checks the profile before requesting a grant and checks physical XFS,
memory and inode headroom before boot. The [fleet attempt](../../internal/hostruntime/checkpoint_damage_attempt_linux.go)
duplicates the locked workspace descriptor and checks the exclusive
flock on that duplicate through procfs. A second open of the same
directory does not suffice. Register the attempt under the source
activity before calling the constructor. Keep the child even if the
constructor also reports an error.

A successful spawn must consume the transient marker. Match the guest
observation, distinct guest boot, process, cgroup and executable to
this launch and the reserved profile. Verify the original allocation,
preparation, launch and ownership records across receipt publication.
The block probe may have written to the disks by now. Their initial
content hashes apply before spawn.

Check the grant and stamp completion once before writing
`completed.json`. A later request cancellation cannot invalidate that
stamp. File sync failure can leave an empty record. A directory sync
failure can leave a complete record alongside a fenced child. Treat
either outcome as held. Even a valid receipt proves historical startup
only. Never infer a live owner or restart authority from it.

On a failed launch, fence only the owned child. Shutdown waits for
the source activity and retries uncertain termination before releasing
locks. Keep all locks if any child remains uncertain. Preserve the
workspaces, network claims, cgroups and journals. Ordinary manager
transfer, route publication, restart reconciliation and installed
qualification still precede live delivery.

### Matching startup history to a held child

The pre-spawn intent is `launch.json`. After the completion file and
directory sync succeed, create a fresh `persistent` directory and
project the startup into the manager's intent and started records.
Both use the same start time and dedicated recovery command digest.
Never fill gaps in a partially written history.

The target's `bound.json` pins both records, the workspace and journal
directories, the preparation and launch records, the three ownership
records and the completed result. Check the original grant interval
against the recorded events. Recheck the pins after publication,
including the identity of files whose contents have not changed.
A failed check leaves the target held and fences the owned child.

A complete target record can survive a failed sync. Publication still
requires a separate source record identifying that exact target record,
a current source claim and a fresh observation of the owned child.
A restarted helper must never infer ownership from history alone.

### Source confirmation of a held startup

Write `checkpoint-damage-witness.json` once under the original disk
owner. The record identifies the fleet, source, source journal and
target directories, the source claim and the target binding. It carries
the recovery command and result digests. Both lifecycle locks remain
held while the fleet checks the reservation, capacity, fence, route
history, retained disk identities and startup records before and after
the write. Disk content and timestamps can change during guest startup.

A missing claim alongside a surviving witness prevents allocation.
Even an empty witness prevents another grant. Reboot inventory reports
the damage hold. A complete record can remain when directory sync fails
or the child is fenced. Keep the records and both workspaces. A route
still requires evidence of a current live owner. Recovery after a helper
restart cannot backfill a missing witness or assume a child is alive.

### Observing the original held process

A retry of the [private launcher](../../internal/hostruntime/checkpoint_damage_boot_linux.go)
for a held operation can only observe the original attempt. It cannot
request a new grant. The helper keeps the successful source write's
file identity with the child. Failed sync, failed fencing and helper
replacement cannot supply that confirmation.

The [reader](../../internal/hostruntime/checkpoint_damage_replay_linux.go)
reserves the source activity so shutdown can cancel the lookup and
wait before fencing. It checks the source claim, exit, reservation,
route history and both workspaces around a fresh process observation.
The fleet mutex is released for checkpoint store waits and child API
calls. Check the process identity again after the last store read.

Return the original startup result only if the same child is running
and its evidence still matches. Guest boot, disk probe and network
probe data come from startup. The live checks cover the process,
Firecracker state and isolation. This does not publish a route,
reconstruct a lost process handle or authorize another launch.

### Accounting for the reserved successor

Count a held recovery target once across all source aliases. The
checkpoint projection already includes its disk budget. Add its CPU
and memory separately and keep the source's independent compute hold,
including any pending route. A reservation is one retained owner even
before it has a live route. Refuse collisions with live identities or
other reservations. Accounting cannot create a successor manager.

Only a verified claim and matching fence for a missing manifest can
select the [missing manifest check](../../internal/checkpoint/damage_reader.go).
Require the source exit, unchanged ownership and provenance, original
directory and four payload identities, with no manifest or extra names.
This checks metadata without hashing the large payloads. Keep the extra
source copy and compute hold. An unreadable or substituted ownership
journal leaves accounting unresolved and requires operator review.
The general checkpoint reader remains strict. Never retry a failed
strict read as a missing manifest.

### Private lookup by operation and command digest

The launcher freezes the command before starting the child. Only
after both startup records have synced and passed their final checks
does the held child receive that private copy. The [resolver](../../internal/hostruntime/checkpoint_damage_replay_linux.go)
takes the successor operation ID and recovery command digest. It
reserves the original source activity, checks that the same attempt
still owns the slot and verifies the command against both operation
IDs before probing the child. A new helper cannot recreate this route.

When the reservation records a missing manifest, repeat the store
hold check during the prepared handoff and around live observation.
A returned manifest, extra file or changed payload identity prevents
use even when the source exit still matches. This check grants no
execution authority.

Keep the target outside ordinary fleet routes. An ordinary start may
create an absent workspace. Recovery must preserve the original one.
Manager transfer, restart reconciliation and terminal stop remain open.

### Managing the confirmed process

Use the [dedicated runtime manager](../../internal/hostruntime/checkpoint_damage_replay_linux.go)
for the original helper's in-memory transfer. Supply the entire startup
result. A different process with the same command must fail before
inspection. Command lookup alone stays read only. Repeating the transfer
checks the live process again and keeps the same manager.

Keep the original attempt slot and locked workspace descriptor. Check
the process identity again after the source store wait. Under the fleet
mutex, reopen the target records and check the claim, witness, routes,
locks and cancellation before replacing the child handle. The returned
running status comes from the pinned result after matching a live
inspection. This step grants no stop or control-plane authority.

The [session wrapper](../../internal/hostruntime/checkpoint_damage_attempt_linux.go)
does not expose ordinary stop. On helper shutdown fence the owned
process only. Keep the manager and lock on uncertain exit. A successful
fence produces no terminal report. Authorized shutdown, restart
reconciliation and installed delivery remain open.

### Initial stop delivery for an accepted recovery

The [node delivery path](../../internal/nodeclient/checkpoint_damage_stop.go)
selects an accepted startup by operation under the lifecycle lock.
Check current desired state and assignment before requesting a stop
grant. Bind both stop IDs, the recovery digest, node and generation.
Only the helper can verify the signature against live trust and check
the managed process. The short retry sweep never invokes a helper.

Recovery stop records use version 2 and pin the full startup digest.
Ordinary stops stay on version 1. Preserve and refuse unbound recovery
records. Publish the initial intent by linking a synced file without
replacement. Recheck the intent before and after the helper call.
Only a matching stopped observation with cleanup and shutdown evidence
for that stop may replace it. A saved proof goes directly to reporting.
An intent alone needs a new grant for the same stop.

Startup delivery and installed qualification remain pending.

### Authorized shutdown of the managed successor

The [private shutdown path](../../internal/hostruntime/checkpoint_damage_shutdown_linux.go)
checks a dedicated stop grant against live trust, the recovery digest,
node generation and separate stop ID. Require the exact managed startup
and a fresh live observation. Check authority again before intent and
after its sync and the store wait. The source activity and both lifecycle
locks stay held while the original session runs guest shutdown outside
the fleet mutex.

Reserve four additional records in the pinned allocation journal.
Write intent before shutdown, request before guest delivery and fallback
before escalation when applicable. Bind each phase to the startup and
source witness. Use the same phase checks as reboot inventory. Require
successful runtime cleanup, retained disk sync, the original guest and
a stop time at or after startup completion before writing the terminal
status. Reopen all records and check the exact file identities and count.

From the first attempted intent write the manager refuses running
observations and further guest shutdown attempts. A successful same-helper
retry requires the original completion confirmation, matching stop ID,
fresh authorization and intact evidence. A failed sync, even with a
readable terminal file, stays on hold. Another helper cannot infer
success from those files. Preserve the source and both disk allocations.
Control-plane completion remains responsible for releasing compute.

### Dedicated helper transport

The node registers a [recovery stop client](../../internal/localhelper/runtime_checkpoint_damage_stop.go)
on the root helper socket. Send the full accepted startup, signed grant
and stop operation to `damage-stop`. The handler checks the local node,
original generation and current or retained verification key. It limits
the request context to the grant lifetime and passes the fleet a live
trust lookup. Reject historical mode or an unsupported manager. Never
fall back to ordinary stop or inspect.

Both endpoints require the startup digest and a matching terminal
observation with shutdown evidence for this stop. A lost reply leaves
the node intent pending. Registration alone does not dispatch work.
Helper restart reconciliation and installed proof remain open.

### Retrying saved stop evidence

The ordinary priority query excludes recovery operations before its
32-row limit. Their receipts have no ordinary command in the inbox.
A node configured for recovery stop checks its separate startup
inventory even when the ordinary inbox is empty. Limit the sweep to
ten seconds or a quarter of the remaining ordinary budget, whichever
is shorter. Advance its cursor past failures and continue ordinary
work. Preserve the existing time reserved for recovery probes.

Only an already saved proof can reach reporting through this sweep.
An intent alone stays pending. The sweep cannot request a guest stop,
adopt a helper journal or remove a record. A separate worker handles initial shutdown. An interrupted helper write
stays on hold.

### Dispatching a pending recovery stop

With lifecycle reconciliation enabled, the node queues an operation
and startup digest only after checking desired state and finding no
saved proof. Require canonical bytes for version 2 records. A second
status field could otherwise hide a saved terminal observation. Leave
ambiguous records untouched and refuse dispatch.

The queue holds up to 1024 owners and deduplicates by operation.
Every two seconds the [worker](../../internal/nodeclient/checkpoint_damage_stop.go)
tries the lifecycle lock and takes at most one entry. Remove that hint
before the attempt so another owner can progress. Reopen the accepted
startup and match its digest. Fetch fresh desired state and, if the
proof is still absent, a new stop grant. Bound the attempt to 140
seconds. After restart the lifecycle sweep rebuilds hints from durable
evidence. Only the original helper can confirm its managed session.

A fresh installation still needs an authorized disk boot before the
worker can retrieve a local result. Keep helper restart
and installed recovery on hold.

### Retrieving applied startup history

A node posts only `operation_id` and `result_sha256` to
`/v1/nodes/checkpoints/damage-startup-receipt`. The latter covers the
entire startup including the process identity. The [store](../../internal/machines/checkpoint_damage_result.go)
authenticates the node and checks ownership, the stored result and the
applied observation history. A pending operation has no receipt. An
exact lookup after shutdown returns the historical running receipt
without changing current state.

The [node](../../internal/nodeclient/checkpoint_damage_startups.go)
checks the local identity, full digest, assignment evidence and
retained charges before publishing the accepted startup. Missing or
conflicting responses leave the inventory unchanged. The lookup
cannot submit evidence, apply an assignment or launch a process.

### Delivering historical startup evidence

The [submission worker](../../internal/nodeclient/checkpoint_damage_submission.go)
reads canonical results from `damage-startup-outbox`. The outgoing
filename prefix distinguishes these files from accepted owners even
if the directories are swapped. Each directory has its own entry and
byte bounds. Preserve staged files and all published results. A
conflict between the two inventories blocks submission.

With lifecycle reconciliation enabled, try one unresolved owner every
30 seconds under a ten-second deadline. Rotate before sending. Post
the exact result to `/v1/nodes/checkpoints/damage-startup`. The store
authenticates the checkpoint owner and compares the stored machine and
project before taking the machine lock. It requires a matching recovery
command and prior authorization. Return the result digest only after
commit. An exact retry preserves the original recording time.

Storage leaves the source suspended and all charges held. Only a
separate applied receipt can populate the accepted inventory. Skip
already accepted results on subsequent sweeps. The worker can now retrieve
a live result as described below. Application scheduling,
restart recovery and installed proof remain open.

### Recovering a missing startup reply

The [control plane](../../internal/machines/checkpoint_damage_delivery.go)
returns one operation and recovery command digest after the supplied
cursor on `/v1/nodes/checkpoints/damage-startup-next`. Only the
authenticated node can see its authorized pending attempts without a
stored result. This lookup issues no command or grant. The
[node](../../internal/nodeclient/checkpoint_damage_submission.go)
advances past failed attempts and wraps on an empty page. It skips
matching outgoing or accepted inventory and refuses local conflicts.

The [root helper](../../internal/localhelper/runtime_checkpoint_damage_startup.go)
handles two requests. The read-only `damage-startup-lookup` returns the
original result only after live checks. The node verifies the local
node ID, operation and recovery command digest before posting the
complete result to `damage-startup-manage`. Require the same managed
status and digest before queuing evidence. A lost handoff reply can
repeat both checks against that manager. Neither request can launch
a process. A restarted helper, an interrupted shutdown or missing
ownership leaves the attempt held. A stored result still needs
separate control-plane application.

### Recovery command delivery and fresh grants

The authenticated `damage-recovery-next` route selects one operation
after the cursor. Return its ID alone if the writer lost access or
eligibility changed. The node advances past that ID and wraps on an
empty page. On success it receives the recovery command. The private
machine preimage stays in the control plane.

The [node callback](../../internal/nodeclient/checkpoint_damage_authority.go)
captures the original command digest, operation, node and generation.
A different challenge cannot reach the signer. Each matching challenge
requests a new grant from `damage-recovery-authorize` using the
checkpoint, operation, digest and fresh phase challenge. The [store](../../internal/machines/checkpoint_damage_delivery.go)
checks checkpoint ownership and its assigned recovery before repeating
the locked command and eligibility checks. The node checks the returned
scope, identifiers and time window. The helper must independently check
the signature and live generation before use. Production scheduling and
capability advertisement remain disabled pending fleet integration,
interruption recovery and dedicated cleanup.

### Private helper grant exchange

The [frame protocol](../../internal/localhelper/runtime_checkpoint_damage_exchange.go)
uses a four-byte big-endian length and one canonical JSON object per
frame. The helper accepts at most 4096 bytes for a reply. The node
allows the bounded startup result plus 1024 bytes for its envelope.
Both ends check the operation and full recovery command digest. A
challenge contains neither a grant nor a result.

An existing observation can return immediately. A prepared workspace
can request boot directly. A fresh preparation requires another grant
for boot with a strictly later issue time. The 30-second budget covers
the grant response write too. Each phase gets a new 128-bit random
nonce. The control plane signs the phase and nonce in `damage_challenge`.
The helper checks the exact challenge even on a new connection.
Neither a preparation grant nor an earlier boot grant can answer a
new boot request. The runtime must separately enforce its durable
owner journal. Lost replies require observation. A damaged ownership
journal stays on the separate operator-only hold.

The [helper transport](../../internal/localhelper/runtime_checkpoint_damage_transport.go)
requires a protected Unix socket, root peer and HTTP 101 upgrade
bound to the command digest. The request carries only the canonical
command. The helper observes generation, boot ID, profile and six
artifact pins before each grant request and verifies the returned
signature against local trust. The exchange expires after 15 minutes.
No recovery manager means refusal before upgrade. The command must
fit the 64 KiB transport limit. The durable claim and result must each
fit their own 64 KiB bound, including their envelopes. Verify those
bounds before launch and qualify interruption handling before rollout.

### Linux recovery dispatch

The [fleet dispatcher](../../internal/hostruntime/checkpoint_damage_dispatch_linux.go)
classifies state under the fleet lock. A held attempt permits observation
only. A matching reservation goes through the full prepared-workspace
inspection. An unreadable claim, conflicting operation, unexpected
workspace or failed inspection stops recovery. A new request must pass
the normal successor plan, then the owner-locked source and fence checks
before preparation. The dispatcher drops the fleet lock before requesting
a grant. It checks each signed phase in addition to the helper's nonce
check. An interrupted or uncertain attempt never falls back to a second
allocation. No path removes the original records.

For new admission and authorization, measure the encoded command plus
the compatibility copy and [reserve 8 KiB](../../internal/hostruntime/checkpoint_damage_budget.go)
of the 64 KiB journal limit for the remaining fields. Only fixed-width
CPU and microcode fingerprints may differ between compatibility records.
The envelope test includes maximal runtime integers, nanosecond UTC
timestamps, the largest shape and all thirteen network counters. Check
the actual claim before writing and validate the actual startup result
again after inspection. These checks preserve the historical command
digest and receipt lookup. Node scheduling and tenant access remain off.

### Node startup handoff

The [one-command dispatcher](../../internal/nodeclient/checkpoint_damage_dispatch.go)
uses a separate recovery lock. Shutdown waits for its work before
releasing the state directory. Disk verification and grant requests
leave lifecycle reconciliation free to dispatch stops. Check for stop
hints, conflicting results, node identity changes and capacity in both
journals before calling the helper and on both sides of grant issuance.
Count pending files and allow for the temporary and final names. Reserve
accepted journal space for outgoing results still awaiting confirmation.

An observed boot requires another lookup and management handoff. Compare
the complete result digest before queuing evidence. On a missing or
changed reply, preserve the original attempt for independent discovery.
On restart a matching local result suppresses further launch requests.
Storage alone does not confirm application. The dispatcher has no
production scheduler pending cleanup and control-plane application.

### Applying stored startup results and confirming shutdown

The private application sweep selects one pending recovery with a stored
result in the same project. Its two-second budget covers selection and
the existing locked application transaction. A read failure preserves
the cursor. A selected owner advances it even on an uncertain commit.
An empty page resets it so pending work can be retried. The cursor
cannot acknowledge a startup. Scheduling remains disabled.

For a current recovered runtime, reserve the pending stop ID for the
terminal report. Require the embedded shutdown for that stop and the
helper timestamp, including its serialized offset. Exact replays use
the stored receipt. First completion verifies the applied observation,
both operation transitions, receipt hashes and retained disks before
committing compute release. A stopped successor still owns its disks.
A damaged ownership journal stays on a separate operator-only hold.

### Restart and stop replay

For a completed recovery stop, the control plane locks the current
machine and operation and verifies the retained proof again before
signing. A renewed grant requires the original stop request, applied
startup and stop observations, runtime timestamps, matching disk charges
and a clear ownership journal history. Exact completion replay remains
a historical read.

The node rereads its local stop record after each network call. If the
proof changed during observation, withhold the completion request.
If it changed while completion was in flight, leave the local record
untouched even if the server returned success. The server may already
have released compute. Retain the disks and investigate the discrepancy.

### Retained disks after confirmed shutdown

The guest can write its root and data disks until the backend confirms
exit and cleanup. The same helper then records each disk's device, inode,
length, modification time and change time in memory during the first
stable scan. It compares both open descriptors with the metadata from
the start of that scan. It repeats the checks after reading the terminal
record and on each completed stop replay.

A mismatch keeps the attempt and locks in place. The helper cannot
return a confirmed stop from that attempt or adopt it in another process.
These metadata checks depend on filesystem timestamp resolution. They
cannot prove content equality or replace the independent inspection
required for disposal. Existing on-disk records retain their format.

## 10. S4 read-only inspection

The private Linux helper checks the durable fence and source exit before
and after inspection. It compares current compatibility and the source
disk pair with the fenced observations. Under the store lock, the reader
checks the original publication directory, all five names and identities,
provenance and ownership. It refuses export holds and collection records.
It returns the entire observation or an error, without sweeping the store.

D1 and D2 can yield evidence. D5 also needs a consecutive run of identical
accepted observations covering the policy intervals. A repeated read error
on a different inode cannot extend that run. An unreadable object supplies
no content digest. The helper rerun contributes no sample. A damaged
ownership journal anywhere in the supplied history keeps the separate
operator-only hold. All D3 cases remain held pending a durable protocol
for missing objects. D4, D6 and D7 cannot yield evidence here.

The caller still supplies the history. The control plane must bind its
complete accepted history to the request before use. Busy operations and
restart or resume receipts also need independent checks under §5.1.
No product caller invokes this helper. It creates no disposal authority,
collection intent or receipt and releases no holds.

### Checking retained diagnoses against a fence

The control plane reads by checkpoint ID alone, independently of the
operator report page. Each retained challenge, route, trigger, class and
diagnosis digest must agree with the stored observation. Every observation
must name the fenced resume. The newest must equal the command observation,
including its probe. The helper receipt cannot extend the series.

An empty history, more than 64 rows, non-increasing observation times,
a journal hold or a binding mismatch suppresses the fenced tenant notice
and prevents recovery admission and quota transfer. An administrator
cannot see an applied recovery as verified on that evidence. The checks
leave the stop path available. They rely on append-only retention and
cannot detect removal of an interior row outside those protections.

The reader returns full observations in chronological order, including
the original challenge for each diagnosis. Database validation alone
cannot authorize collection.

### Read-only inspection grants

The private Linux adapter requires a separate
`linux_checkpoint_damage_evidence` grant. The inspection digest covers
the receipt, the ordered hashes of all accepted observations, the
effective policy, the helper challenge and a window of at most 30 seconds.
Hashing each bounded observation separately keeps the digest input small
even with 64 observations. Delivery carries the full history alongside the grant.

The helper compares its independently trusted node, generation and
challenge and verifies the grant before inspection and again before
returning evidence. Expiry or cancellation discards the result. A
collection command cannot use this scope. The caller guard allows only
the private adapter into inspection and allows no product caller into
the adapter.

### One response per inspection

The helper selects the checkpoint and receipt digest locally and generates
a random 128-bit challenge for one synchronous exchange. A retry generates
another challenge even after cancellation or an invalid reply. A single
30-second deadline covers delivery and inspection. The response reader
closes on cancellation and reads at most one byte past the body limit.
The canonical JSON representation permits at most 64 individually bounded
observations, a fence receipt, a grant and framing. Duplicate fields,
additional fields and trailing data invalidate the response.

The private issuer authenticates the node certificate and checks the
locked assignment, boot, generation, reservations, accepted fence and
source exit. It loads the full history and effective policy itself. The
issuer and the store use the same test for publication identity and D5
persistence. Neither a valid signature nor a complete series proves the
files still match. The helper must inspect the original publication.

The PostgreSQL integration test passes the signed bytes to the helper's
challenge verifier through a callback. It checks project usage and the
machine hold after delivery. A failed commit returns no grant even if
the database applied it. The issuer also checks cancellation and expiry
after commit. The test uses synthetic object identities and cannot
establish the state of a real publication. No network route or live
scheduler invokes it. The private issuer handles only the original
suspended assignment before recovery or a deletion request. Later
assignments and historical triggers still need their own checks. No
grant here permits a launch, collection or quota change.

## 11. D8(a) diagnosis during a pending delete

An ordinary delete of a suspended machine can stall after its intent is
durable. The existing integrity exception requires a matching abort.
A direct delete has no such abort. Its separate diagnostic read must
never enter the cleanup executor, which can stop a session, write intent
or retire the publication.

The private control-plane lookup handles a single checkpoint on the
original disk owner before any resume. It authenticates the node and
matches the pending delete operation, original request event, suspension,
assignment, manifest pin and reservations. A completed cleanup receipt
cannot serve as a pending request.

The private helper checks the source route and rejects live and retired
aliases. Under the lifecycle lock it requires the original suspend intent
and receipt. It permits an absent delete directory or a matching pending
intent. An unreadable manifest or ownership journal keeps the accounting
hold. The reader can report damage on that specific publication while
the hold remains in place. It checks the source disk pair and the original
source exit. Journal damage produces the separate Q10 operator hold.
A cleanup observation cannot satisfy a preclaim source-exit check.

The control plane can privately issue one 30-second inspection grant.
Migration 117 retains the challenge, time window and digest of the exact
delete and suspension. The hold starts when issuance commits. A lost
reply or expiry leaves the hold intact. Ordinary delivery skips the
held delete. New cleanup grants and first completion are refused.
Existing completed receipts can still replay.

The same authenticated node can record one observation per challenge. The control
plane checks the assignment, reservations, pending operation and
original request again. An exact retry after an uncertain commit can
acknowledge the retained observation. A changed reply fails. Neither
the grant nor the observation permits deletion or quota release.

The private helper exchange holds the owner's workspace lock while
it writes and syncs `checkpoint-deletions/inspection.json` before
requesting the grant. This marker binds a fresh challenge to the
locally selected suspension and delete. The reply contains only the
signed execution grant in canonical JSON, at most 4 KiB. The helper
allows at most 30 seconds to fetch it. It reconstructs the inspection
from the local target, its own challenge and the signed time window,
then checks the signature and the full inspection digest. The grant's
expiry still bounds the read. The helper checks the retained hold before
and after the diagnostic read.
Cleanup checks the directory before exit recovery or session stop.
Even an unreadable marker blocks an older grant. A lost request can
leave a local hold without a matching control-plane row. Keep the owner
held in that case. No automatic release or replacement is defined.

The private exchange accepts the checkpoint ID, cleanup command digest
and challenge. A report adds the inspection digest, signed time window
and diagnosis. The control plane looks up the suspension and delete
from retained records and checks them again under lock before recording
or acknowledging a retry. The node cannot supply replacement commands.

Under the workspace lock the helper exclusively creates
`checkpoint-deletions/report-<challenge>.json` with the canonical report
and a checksum for accidental corruption. It syncs the file and directory,
reopens the chain and compares the saved bytes before returning. It
retains no executable grant. The node can retry the same bytes after
the helper releases the lock.

After restart the helper fetches status outside the lock. Only a pending
challenge matching the latest local report permits recovery for delivery.
The helper rechecks the marker and chain under lock. A missing report,
broken chain or mismatched status leaves the hold in place. Each local
predecessor must record D5 and the next grant must start at least ten
minutes after that observation. The database enforces policy against
recording time and refuses an expired first delivery. Older markers
without reports cannot start a continuation through this path.
The node keeps the TLS identity and restricts requests to the configured
HTTPS origin and three inspection paths. It refuses redirects and encoded
responses. It buffers at most one byte beyond the 4 KiB grant or 1 KiB
status limit and rejects an empty or oversized reply before forwarding
any bytes to the helper. Only the loopback integration fixture registers
handlers. Both
test nodes present verified client certificates. The store rechecks
enrollment for every request, including replay on an existing connection.
The fixture drops committed replies for issuance and recording separately.
Production delivery and installed restart and loss tests remain open.
Migration 118 keeps the original hold as sample one. Only a recorded
D5 read failure can admit a follow-up. The helper requires the original
marker and generates a new nonce under the owner lock. The signature
binds both the first and previous challenges. The issuer requires both
on a continuation request and derives the first from retained history.
The stored inspection digest stays unchanged for old observations.
The control plane checks the entire
chain for the same delete and suspension. It waits at least the configured
spacing after the previous recording, with a ten-minute floor. A pending
or expired grant without an observation cannot be replaced.

The administrator sees the recorded sample count. D5 persistence requires
the configured consecutive observations, at least three, with the same
objects, error numbers and ownership state. A changed error breaks the
run. A persistent finding, any other class or 64 samples stops issuance.
The finding never releases reservations or permits removal.

A private status lookup takes the checkpoint ID, cleanup command digest
and first marker challenge. It rechecks the authenticated node and
locked target, then returns only the first and latest challenge, state
and whether a D5 follow-up is due. A missing row or mismatched marker
fails closed. The reply never grants a read. The issuer independently
rechecks timing and chain position under lock. A lost executable reply
could conceal an unreported journal hold even after expiry.

Replacement of lost challenges, multiple checkpoints, historical
collection, transition drain and tenant recovery decisions remain open. Journal damage requires an operator-only hold regardless
of future inspection results.
