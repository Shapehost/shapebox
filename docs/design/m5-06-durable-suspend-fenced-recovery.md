# Durable suspend, then fenced recovery on a same-class host (design, M5-06)

Status: **Proposed.** This is a design only. This PR changes no code, migration, wire format or
on-disk format. Decisions that belong to the human owner are in §10, and every section that
depends on one is marked **HUMAN**.

Base: `codex/network-retention-integration` at `b70c904d` (#831 merged), re-checked at `4e7d8ff5`.
Every `path:line` citation is against `4e7d8ff5`.

Gap: the M5 exit gate asks for "fenced same-class host recovery. Ambiguous runtime ownership
blocks recovery; database epochs alone are not fencing" (`docs/implementation-tracker.md:496`).
The [M5 exit-gate audit](../reports/m5-exit-gate-audit-2026-11-30.md) calls this I6, the largest
open clause: "Nothing implements remote-durable checkpoint upload, a cross-host checkpoint resume
or a fencing integration, and no design exists"
(`docs/reports/m5-exit-gate-audit-2026-11-30.md:33`). I7 and I8 apply to it
(`docs/reports/m5-exit-gate-audit-2026-11-30.md:34-35`), and the audit's slice C1 asks for this
design (`docs/reports/m5-exit-gate-audit-2026-11-30.md:139`). Register row:
[CKP-08](../security/findings-register.md#ckp-08) (high). Tracker task: M5-06
(`docs/implementation-tracker.md:494`).

## Summary

Today a RAM checkpoint is a node-local object, by construction:

- the manifest admits only `durability: "local-only"` (`internal/checkpoint/manifest.go:127`), and
  the package says it makes "no cross-host or universal CPU compatibility claim"
  (`internal/checkpoint/manifest.go:1-2`);
- the helper restores only when the observed compatibility equals the manifest's **exactly**,
  host ID and host boot ID included (`internal/hostruntime/checkpoint_backend_linux.go:384-387`;
  the claim repeats it at `internal/checkpoint/ownership.go:267`);
- the CP resumes only on the machine's current node (`internal/machines/checkpoint_resume.go:132`);
- publications carry disks only, and "neither label establishes remote durability"
  (`internal/machines/publication.go:20`, `internal/snapshotexport/manifest.go:29-38`);
- the drill catalog records that "No BMC/STONITH fencing integration exists; fencing evidence is
  operator-supplied" (`internal/resiliencedrill/catalog.go:141`).

This design proposes four additions. None changes an existing record, and the local checkpoint
format is untouched.

1. **Durable checkpoint upload (§2).** After a suspend is complete, the source node exports the
   four committed artifacts (root, data, memory, state) through the helper, uploads them as
   immutable, read-back-verified objects under a per-checkpoint prefix, and publishes a
   **durable checkpoint manifest** (DCM) last. The CP pins the DCM digest and only then reports
   `durable`. This reuses the M4 engine's write-once, manifest-last pattern
   (`internal/snapshotpublication/engine.go:71-119`). The DCM reserves an encryption envelope
   for D-05, but v1 ships only `protection: none` behind an explicit operator acknowledgement
   (**HUMAN**, Q3).
2. **A same-class definition (§3).** The class is the manifest's compatibility tuple without the
   two host-instance fields (`HostID`, `HostBootID`), plus the template artifacts and resources it
   already binds. A target qualifies for a checkpoint only when (a) its helper's own observation
   has the same class digest, (b) the CKP-22 host-stack guard is clean, and (c) an administrator
   has recorded a passing cross-host canary for that class. The plan says cross-host resume is
   enabled "only for explicitly tested matching pools"
   (`firecracker-orchestrator-implementation-plan.md:308`).
3. **A fencing evidence model that is not a database epoch (§4).** CP authority closure, meaning
   every grant to the source is settled or expired and the source is revoked, is **necessary but
   never sufficient**. Before a cross-host restore the CP also needs one piece of execution
   evidence:
   - out-of-band power-off of a fence target bound in advance to the node's hardware identity;
   - an authenticated boot change (the basis the reboot fence already uses);
   - or, for a planned move, a relinquish receipt from the source helper, which makes the local
     copy unclaimable.

   Any contradiction (the old boot heartbeats after the fence, evidence older than a grant, an
   unbound fence target), or any unsettled execution authority on the source, refuses with a
   typed reason. An object-store lease is rejected as a fence, because it cannot stop a VMM. It
   is kept as an optional off-database single-use marker (**HUMAN**, Q8).
4. **A cross-host restore flow (§5).** It has these steps:
   - fence admission;
   - restore admission, which transfers the machine to the target in the same transaction;
   - a target pull that authenticates the DCM against the CP pin before writing anything;
   - an **imported checkpoint** on the target, with the original manifest bytes unmodified and a
     new import record and ownership version bound to the target boot;
   - claim and launch through the existing single-use and memory-pin rules.

   The source's local copy becomes `superseded` in the CP. It is collectable only through the
   relinquish receipt, reboot retirement or teardown.

Slices S0–S9 (§8) separate what one host can prove (S0–S5 and the same-host import of S6) from
what needs a second node (S7, S8). §9 is the LW18 plan. §10 Q1 asks whether a nested lab03 with
hypervisor power-off as the fence counts as a same-class host for M5 when no second physical host
exists. The recommendation is yes for M5 mechanism credit, with a recorded caveat, and LW18 stays
the independent-host proof.

## 1. Facts

### 1.1 What a checkpoint is bound to today

| Binding | Where | Consequence for cross-host |
| --- | --- | --- |
| Manifest version 1, `kind: execution`, `durability: local-only`, `snapshot_type: full`; decode is exact canonical JSON with unknown fields refused | `internal/checkpoint/manifest.go:127`, `:155-176` | The local manifest cannot carry durability or a target. Durable state must live beside it, not in it |
| `Compatibility`: architecture, host ID, host boot ID, kernel, CPU fingerprint, microcode fingerprint, Firecracker and jailer versions, device layout | `internal/checkpoint/manifest.go:61-73`; produced at `internal/hostruntime/checkpoint_backend_linux.go:80` | Host ID and boot ID differ on any other host, so exact equality always refuses |
| CPU fingerprint covers vendor, family, model, stepping, model name, **microcode** and sorted flags, per processor | `internal/hostruntime/generation_linux.go:37`, `:49` | Two hosts match only with identical CPU SKU, stepping, microcode and flags. A microcode update is a class change |
| `Source.AssignmentEpoch == 1`; resume generation is source + 1; resume node generation must equal the source's | `internal/checkpoint/manifest.go:120`; `internal/checkpoint/ownership.go:71-72` | The ownership record cannot express a different target node. A new ownership version is needed |
| Runtime identities bind `HostBootID == m.Compatibility.HostBootID` | `internal/checkpoint/ownership.go:65-66` | Same |
| `ClaimResume` consumes the checkpoint durably before launch and compares compatibility exactly | `internal/checkpoint/ownership.go:257-300` | Reuse the claim discipline; replace only the comparison and the identity rule |
| Collection needs ownership `retired`, which needs the resumed runtime's exit: the memory file stays pinned while it is mapped | `internal/checkpoint/collection.go:55`; `TestOwnershipSingleUseAndMemoryPin` (`internal/checkpoint/ownership_test.go:23`) | The target inherits this unchanged |
| The suspend result carries the source exit proof the CP accepts | `internal/hostruntime/persistent_checkpoint.go:104-110` | The CP already holds proof that the **suspending** runtime exited. Only later authority on the source is open |
| CP resume admission takes the node from `machines.node_id` and applies the CKP-22 guard first | `internal/machines/checkpoint_resume.go:15-25`, `:132` | Cross-host needs its own admission. Incarnations already record a node per incarnation (`internal/machines/checkpoint_resume.go:250`) |
| CKP-22 guard: the node compares the observed host stack with a sanctioned baseline on every heartbeat; the CP refuses resumes while it is changed or unverified | `internal/hoststack/hoststack.go:1-10`, `:80-88`; `internal/machines/host_stack.go:58-69` | Reused on the target unchanged |

### 1.2 What the M4 path already gives

- **Write-once objects and manifest last.** `Publish` uploads each chunk with `PutIfAbsent`,
  verifies it by exact read-back, publishes the canonical manifest only after both disks verify,
  and reads it back (`internal/snapshotpublication/engine.go:71-119`). The S3 adapter sends
  `If-None-Match: *` with no overwrite fallback (`internal/snapshotstore/s3.go:168-172`). Object
  keys are a closed set of patterns (`internal/snapshotstore/s3.go:128-136`).
- **Pinned restore.** The node authenticates the manifest against the CP pin before it creates
  scratch files (`internal/nodeclient/publication_restore.go:247-255`). The engine restores from
  that single verified read (`internal/snapshotpublication/engine.go:202-205`).
- **Helper-owned import.** Managed restore writes disks through `begin`/`write`/`seal` grants
  (`internal/executiongrant/publication_restore.go:9-11`), with a durable prepared record and
  source-node readiness that is not an admission dependency
  (`docs/publication-managed-restore.md:9-17`). Export reads go through
  `linux_snapshot_export_*` grants (`internal/executiongrant/snapshot_export.go:9-11`).
- **Not given.** The format has two disks only (`internal/snapshotexport/manifest.go:29-38`).
  Chunks are content-addressed by plaintext digest in a shared project namespace
  (`internal/snapshotpublication/engine.go:62-65`). Nothing is encrypted (SEC-03,
  `docs/security/threat-model.md:173`). M4-02, restoring onto a second host, is TODO
  (`docs/implementation-tracker.md:476`).

### 1.3 What fencing exists today

- **Reboot fence.** Reboot retirement accepts `TerminationBasis:
  authenticated_same_node_boot_transition` (`internal/hostruntime/reboot_retirement.go:649`;
  `docs/checkpoint-reboot-retirement.md:25`). This is a host fact authenticated by the node
  certificate, not a database row. It proves that old-boot processes are gone. It requires the
  node to come back.
- **Node revocation** sets `nodes.state='Revoked'` (`internal/enrollment/store.go:435`) and
  withdraws publication credential holders. However, "the bucket credential itself stays valid at
  the provider until it is rotated" (`internal/enrollment/store.go:442-443`). Revocation stops
  new CP authority. It does not stop a running VMM or the node's bucket access.
- **Drill catalog.** `m7-host-power-loss` expects out-of-band power control, "BMC/PDU, or
  hypervisor destroy for a nested lab VM", whose log can be captured
  (`internal/resiliencedrill/catalog.go:104-110`). It records that no fencing integration exists
  (`internal/resiliencedrill/catalog.go:141`).
- **Plan.** "An assignment epoch in PostgreSQL prevents stale control commands but cannot prove a
  partitioned host has stopped executing a VM … Operator-assisted recovery requires trusted
  evidence of power-off, runtime termination or infrastructure fencing"
  (`firecracker-orchestrator-implementation-plan.md:431`). A durable suspended checkpoint that
  loses its host may resume "only after fencing/retirement and on a compatible qualified host"
  (`firecracker-orchestrator-implementation-plan.md:424`).

### 1.4 Lab facts

- lab01 and lab02 are libvirt guests on one parent (`192.168.50.141`). Their vCPUs are
  host-passthrough on an AMD Ryzen 9 7950X
  (`docs/reports/m0-baseline-and-compatibility-2026-11-17.md:43`). "Two VMs on the same parent do
  not provide independent physical compute" (`docs/runbooks/milestone-execution-order.md:11-15`).
- H-VM2 (a lab03 node on the same parent) and H-HOST (an independent second host) are separate
  owner gates (`docs/lab-evidence-plan.md:59`, `:69`). LW18 needs H-HOST and has no runbook
  (`docs/lab-evidence-plan.md:117`).
- The 23 Nov owner answer to D-01 is "VMs only". The brief recommends renting a host only when
  the two-host gates are the last beta blockers (`docs/decisions-brief.md:373`).

## 2. Durable checkpoint upload

### 2.1 When

Plan §10 runs: local commit, verified source exit, RAM release, then "Upload immutable checkpoint
artifacts asynchronously or wait when remote durability was requested", and then "Publish the
remote manifest last and mark `durable`" (`firecracker-orchestrator-implementation-plan.md:289-290`).
This design keeps that order:

- Upload starts only after the CP has accepted the suspend result
  (`internal/hostruntime/persistent_checkpoint.go:104-110`). The checkpoint is then `suspended`
  with source exit proven. An upload never races the suspend transaction, and a
  post-Pause failure ([#791](checkpoint-post-pause-recovery.md)) is never uploadable.
- Durability is a **separate CP column**, `machine_checkpoints.durability`, with values
  `local_only` (the default for every existing row), `uploading`, `durable` and `upload_failed`.
  It is not a new value of `state`. The 17 states (`internal/machines/observability.go:279`) and
  every transition rule stay as they are.
- Two admission forms are proposed:
  - `vmctl user suspend --durable`, which admits the upload as the suspend's follow-up;
  - `vmctl user checkpoint make-durable`, for an existing suspended checkpoint.

  Whether durable is the default is **HUMAN** (Q6).
- A local resume admitted while an upload runs cancels the upload. The checkpoint is about to be
  consumed. Uploaded objects become remote debt for collection (§2.6). The upload never blocks a
  local resume.

### 2.2 What is uploaded

All four committed artifacts, bit-exact, plus the local manifest:

| Role | Source | Bound by | Bounds |
| --- | --- | --- | --- |
| `root`, `data` | the checkpoint's own disk clones (`RootFileName`, `DataFileName`) | `Artifacts.Root/Data` length and SHA-256 | together ≤ `Resources.DiskMiB` (`internal/checkpoint/manifest.go:138-139`) |
| `memory` | `memory.bin` | `Artifacts.Memory` | exactly `MemoryMiB << 20` (`internal/checkpoint/manifest.go:139`) |
| `state` | `state.bin` (Firecracker device state) | `Artifacts.State` | ≤ `MaxStateBytes` = 64 MiB (`internal/checkpoint/manifest.go:27`) |
| local manifest | the canonical bytes whose SHA-256 is the CP's pin | the pin itself | ≤ 64 KiB (`internal/checkpoint/manifest.go:26`) |

The export path mirrors snapshot export. Three new grant scopes,
`linux_checkpoint_export_begin`, `_read` and `_release`, sit beside
`internal/executiongrant/snapshot_export.go:9-11`. Under each:

- `begin` opens the checkpoint store reader under the owner lock;
- `begin` verifies the manifest against the pin (`checkpoint.Reader.Verify`,
  `internal/checkpoint/store.go:430`);
- `begin` writes an **export reference** in the checkpoint directory. Collection, integrity
  recovery and disposal refuse while it exists. This is a new hold kind, `checkpoint_export`,
  beside `HoldKinds` (`internal/machines/observability.go:286`);
- `read` returns bounded byte ranges of a named role, re-hashed by the node;
- `release` removes the reference by identity.

The helper never sees bucket credentials. The node holds them in its protected backend file, as
for publications (`docs/publication-managed-restore.md:11`).

### 2.3 Object layout and the DCM

All objects go under a per-checkpoint prefix:

```text
projects/<project>/checkpoints/<checkpoint-id>/chunks/<role>/<index>-<sha256>
projects/<project>/checkpoints/<checkpoint-id>/local-manifest.json
projects/<project>/checkpoints/<checkpoint-id>/durable-v1.json        (DCM, written last)
projects/<project>/checkpoints/<checkpoint-id>/consumed.json          (optional, §4.6, HUMAN Q8)
```

Each is a new closed key pattern in `objectLimit` (`internal/snapshotstore/s3.go:128-136`). The
choice of prefix is deliberate:

- **No cross-checkpoint deduplication.** Memory chunks do not join the shared
  `chunks/raw/<digest>` namespace (`internal/snapshotpublication/engine.go:62`). The deciding
  reasons:
  - a consumed checkpoint must be deletable at once (§2.6), without reference counting against
    other owners;
  - per-checkpoint encryption keys (§2.5) make ciphertext digests differ anyway, so
    deduplication would hold only until encryption ships.

  In v1 a bucket reader can read the plaintext chunks directly, so the equality oracle that a
  plaintext-addressed namespace gives (to a holder of list-only access, and to anyone once
  encryption ships) is a secondary reason. Disks follow the same rule in v1 for one collection
  rule. Deduplication of disk chunks against disk publications is a later
  measurement question (plan §9, `firecracker-orchestrator-implementation-plan.md:268`).
- **Index in the key.** The key binds the chunk's position. A substituted chunk with a valid
  digest for another index cannot be served at this key.

The **DCM** (`durable-v1.json`) is canonical JSON with unknown fields refused, in the style of
`internal/checkpoint/manifest.go:155-176`. It contains:

- `version: 1`, `kind: "durable-execution-checkpoint"`;
- `project_id`, `machine_id`, `checkpoint_id`, `machine_generation` (= `Source.Generation`);
- `local_manifest_sha256`, the CP's existing pin, and the exact byte length of
  `local-manifest.json`;
- `suspend_result_sha256`: the digest of the suspend result the CP accepted (its source exit);
- `class`: the class tuple and its digest (§3);
- `codec`: `raw-zero-v1` or the opt-in v2 profile, as in `snapshotexport`;
- `protection`: `{"mode":"none","acknowledgement_id":…}` in v1. The `aead-v1` shape is reserved
  (§2.5);
- `artifacts`: for each role, the logical length, the full SHA-256 (equal to the local manifest's)
  and the extent map (offset, length, encoding, object digest). Zero extents are explicit, as in
  `snapshotexport` (`internal/snapshotexport/manifest.go:46-52`);
- `uploaded_by`: node ID and node generation digest. This is information only and never
  authority.

Bound: the DCM is at most 32 MiB, the same as `snapshotexport.MaxJSONBytes`
(`internal/snapshotexport/manifest.go:21`). A 64 GiB guest at 8 MiB chunks is 8,192 memory
extents, far under the bound.

### 2.4 Integrity

- Every object is verified on write by exact read-back (the M4 rule) and on read by its digest
  before use.
- Every artifact's reconstructed full SHA-256 must equal the **local manifest's** value. The
  local manifest is the thing the CP pinned at suspend, so the DCM cannot redefine an artifact.
- The CP records `durable_manifest_sha256` once (immutable, as other receipts are). Every restore
  command carries it. The target authenticates the DCM bytes against it **before** it allocates
  or writes anything, then reconstructs from that single read, as
  `RestorePinnedToScratch` does (`internal/snapshotpublication/engine.go:202-205`).
- The target re-verifies the local manifest bytes against `local_manifest_sha256`, decodes them
  with the strict decoder, and checks that the decoded manifest equals the CP's stored manifest.

### 2.5 Encryption and key custody hooks (D-05, **HUMAN**)

Plan §14 asks for snapshot authentication and encryption, or an explicit trust statement. It also
notes that "memory snapshots can contain application secrets"
(`firecracker-orchestrator-implementation-plan.md:446`). SEC-03 is a proposed beta blocker
(`docs/security/findings-register.md:131`). The brief recommends a trust statement for beta and
encryption before GA (`docs/decisions-brief.md:194-199`). This design therefore:

- **ships v1 with `protection.mode = "none"` only**. Durable admission refuses with
  `durable_protection_unconfigured` unless the operator has recorded an acknowledgement of the
  published trust statement for the backend. Its ID goes into the DCM, so every durable
  checkpoint names the statement it was made under;
- **reserves `aead-v1`** so that encryption is an additive DCM change, not a format break:
  - a per-checkpoint random data key;
  - chunk AEAD with associated data `(checkpoint_id, role, index, plaintext_length)`, so chunks
    cannot be swapped, reordered or truncated;
  - object digests over ciphertext, so integrity still holds before decryption;
  - the data key wrapped by a CP-held key-encryption key (D-04 wrapping keys,
    `docs/decisions-brief.md:101`) and handed to the target inside its import command, wrapped to
    the target node. Custody, rotation and backup of that key (plan §13: back up "the key
    material needed to decrypt snapshots", `firecracker-orchestrator-implementation-plan.md:435`)
    are Q4;
- refuses any DCM whose `protection.mode` the reader does not implement, with
  `durable_protection_unsupported`. A v1 node therefore never misreads an encrypted checkpoint.

### 2.6 Interrupted upload and retention

| Interruption | State left | Next step |
| --- | --- | --- |
| Node or helper crash before any object | export reference may exist | the node retries `begin` with a fresh grant; `begin` is idempotent on the same operation |
| Crash during chunk upload | some immutable chunks; no DCM | a retry of the same operation re-scans. `PutIfAbsent` plus read-back makes each chunk idempotent, and an ambiguous PUT is resolved by read-back (`internal/snapshotpublication/engine.go:89-94`) |
| DCM PUT ambiguous | DCM present or absent | lookup by key: exact canonical bytes mean success; different bytes mean `ErrConflict`, and the CP marks `upload_failed` (never `durable`) |
| CP completion lost | DCM present, CP `uploading` | the node re-posts the same completion. The CP accepts identical bytes and refuses others |
| Local resume admitted mid-upload | upload cancelled | the CP marks `upload_failed` with reason `consumed`. The objects become remote debt |
| Object store unavailable | `uploading` | bounded retries, then `upload_failed`. The checkpoint stays `local_only`-resumable (plan §13, `firecracker-orchestrator-implementation-plan.md:425`) |

**Collection of remote objects** reuses the M4-04 retention machinery: tombstone, grace, and an
owned-only sweep with the manifest deleted **last** and absence checked by read-back
(`internal/machines/publication_retention.go:101-104`). The rules:

- `upload_failed` objects are collected after the grace period;
- a `durable` copy is retained while it is the machine's current suspended checkpoint;
- once the checkpoint is consumed by any resume, local or cross-host, its durable copy is
  tombstoned **immediately**. Only the grace period delays it. A consumed full checkpoint is a
  rollback hazard (plan §10: replay "is rollback",
  `firecracker-orchestrator-implementation-plan.md:312`), not a backup. The CP refuses any restore
  from a consumed checkpoint regardless of whether objects remain;
- remote quota uses `PublicationQuota.RemoteMiB` (`internal/machines/publication.go:37-40`).
  Staging is the 40 MiB publication staging (`internal/machines/publication.go:34`).

**Q7** asks whether to retain consumed durable copies for forensics, and for how long.

## 3. Same-class host

### 3.1 The class tuple

The class of a checkpoint is the SHA-256, under a domain tag `checkpoint-class-v1`, of:

| Component | Source | Rule |
| --- | --- | --- |
| `Architecture` | `Compatibility` | equal |
| `HostKernel` (release and version string) | `Compatibility` | equal (v1) |
| `CPUFingerprintSHA256` (vendor, family, model, stepping, model name, microcode, flags) | `Compatibility` | equal |
| `MicrocodeFingerprintSHA256` | `Compatibility` | equal |
| `FirecrackerVersion`, `JailerVersion` | `Compatibility` | equal |
| `FirecrackerSHA256`, `JailerSHA256` | `Source` | equal to the target's qualified artifact policy |
| `DeviceLayoutSHA256` (fixed paths, vsock CID, network mode, clock policy) | `Compatibility` | equal |
| `KernelSHA256`, `RootFSSHA256`, `DataDiskSHA256`, `InitrdSHA256` (the guest kernel and guest agent live here) | `Source` | equal to an artifact policy the target is qualified for, as in `checkpointLaunchEligible` (`internal/machines/checkpoint_resume.go:30-52`) |
| `ProfileSHA256`, `RuntimeProfileSHA256` / `Resources` | `Source` | the target is qualified for this exact profile (`qualifiedRuntimeProfile`, `internal/machines/checkpoint_resume.go:42`) |
| `NetworkMode` | `Source` | v1: `isolated_no_nic` only; `restricted_ipv4_egress` from S9 (§8) |

Excluded: `HostID` and `HostBootID`. These are the instance, not the class. Host ID is the
machine-ID digest (`internal/hostruntime/checkpoint_backend_linux.go:80`).

v1 is deliberately as strict as same-host resume, except for instance identity. Plan §10 says "A
CPU template alone is not a universal portability guarantee"
(`firecracker-orchestrator-implementation-plan.md:308`). Relaxing the kernel to an equal release
with a different build string, or the CPU to a Firecracker CPU template plus a flag superset, is
a later, measured change (Q9).

**Guest agent.** The guest agent and its protocol version are inside the root filesystem and
initrd digests, so the class binds them. The guest sees a new host, a new vsock peer and a clock
jump. The existing post-resume clock sync and vsock reconnection run unchanged. For restricted
networking, the typed rebind ([guest network rebind](../guest-network-rebind.md)) is a
requirement of S9.

### 3.2 Qualifying a target for a given checkpoint

A target T is eligible for checkpoint K only if all of these hold. Every rule is checked in the CP
admission transaction **and again by T's helper** against its own observation:

1. **Class match.** T's helper computes `CurrentCheckpointCompatibility`
   (`internal/hostruntime/checkpoint_backend_linux.go:27`) and its class digest equals K's. The
   CP compares the digest from T's current qualification receipt. The helper compares its fresh
   observation at import seal and again at claim. The CP's word is never enough, as today
   (`internal/hostruntime/checkpoint_backend_linux.go:384-387`).
2. **Class qualified for cross-host.** An administrator has recorded a **class qualification** for
   the class digest: a passing canary cross-host restore between two named nodes of the pool, with
   its receipts (§8 S7). The command is `vmctl node checkpoint-class qualify --class … --evidence
   …`, audited and append-only. A class can be revoked. Without a live qualification the CP
   refuses with `class_unqualified`. This is the plan's "explicitly tested matching pools".

   **Bootstrap (the first canary of a class).** The canary that produces this evidence cannot
   itself need the qualification. A restore admitted with `--class-canary` waives rule 2 only,
   and only when all of the following hold:
   - the admitter is an administrator;
   - the machine belongs to a platform-owned canary project, which an administrator marks as such
     and which never holds tenant workloads. The mark is append-only and audited. It is refused
     for a project that has any machine or any non-administrator member when it is marked, and
     the project then refuses non-administrator members. An administrator therefore cannot
     relabel a tenant project to reach the waiver;
   - the case is C1 (planned move with an E3 relinquish receipt), so no failover is ever a
     canary;
   - every other rule of §3.2 and every fence rule of §4 still applies.

   A canary restore never makes the class eligible by itself. Only `checkpoint-class qualify`,
   citing the canary's receipts, does. `qualify` checks that the cited receipts are settled
   canary restores of exactly this class digest, in both directions between two distinct nodes. A tenant machine can never be admitted with
   `--class-canary`; it refuses with `class_canary_not_permitted`.
3. **Host stack clean.** T's CKP-22 guard reports `sanctioned`, not `changed` or `unverified`
   (`internal/machines/host_stack.go:58-69`).
4. **Ordinary eligibility.** T is `Ready`, qualified, in the project's pool, not in maintenance
   and not draining (cross-host restore is never drain-permitted), with network qualification and
   capacity for RAM, vCPU, the disks and import staging. This is the existing
   `checkpointLaunchEligible` predicate with `drainPermitted=false`
   (`internal/machines/checkpoint_resume.go:30-52`).
5. **Not the source.** `T != S`, and T's machine-ID digest differs from K's `HostID`. Two node
   identities on one machine ID refuse with `target_is_source_host`, because a re-enrolled source
   is still the source.
6. **Capability.** T advertises `checkpoint_import: 1` in its heartbeat capabilities (the map at
   `internal/nodeclient/client.go:785-818`).

The CP shows the eligible targets per suspended durable checkpoint in `vmctl user checkpoint` and
the node maintenance plan. This is the "suspend and move to a compatible host" choice of plan §13
(`firecracker-orchestrator-implementation-plan.md:433`).

## 4. Fencing evidence model

### 4.1 What must be proven

The CP already holds proof that the **suspending** runtime on S exited, in the accepted suspend
result. What a cross-host restore must exclude is any **later** execution of K's state on S:

- (a) a resume, transition, cold or recovery launch on S that the CP authorized but whose outcome
  it does not know;
- (b) S's helper claiming K later from its local copy;
- (c) a guest from K still running on S because the CP's view is wrong.

(a) and (c) are execution facts on S. (b) is prevented for honest software only if S can never
again obtain authority for K and its local copy is unclaimable. The model therefore has two
independent parts.

**Part A: CP authority closure (necessary, never sufficient).** The CP proves from its own rows:

- every execution grant it ever issued for the machine to S is settled by an accepted receipt or
  expired. Grants are retained in their tables, as reboot collection grants are
  (`docs/checkpoint-reboot-retirement.md:91`). Expiry closes only a grant that cannot launch or
  change execution. A helper may use a grant before it expires, so an expired **launch-capable**
  grant (resume, transition, cold or recovery) without an accepted result is never closed. It
  is case C3 (§4.4);
- no lifecycle row for the machine on S has a NULL result;
- S is revoked, or, in the planned-move case only, S's helper has relinquished K (E3 below).

The CP then stops issuing any authority for the machine to S. Part A is what plan §13 calls "an
assignment epoch". Alone it is **not** fencing (`docs/implementation-tracker.md:496`), so it never
admits a restore by itself.

**Part B: execution evidence (one of E1–E3).**

| Kind | What it proves | Who produces it | Valid when |
| --- | --- | --- | --- |
| **E1 out-of-band power-off** | S's machine is off, so no VMM of any boot runs | an administrator attests evidence from the hypervisor, BMC or provider console: target identity, the hypervisor-side UUID, state `shut off`/`powered off`, timestamps. Later, an automated integration (E1-auto, §4.5) | the **fence target binding** (§4.2) exists, is confirmed and matches. Ordering uses **CP time only**: the evidence carries the fence intent's nonce, so it was captured after the intent, which the CP recorded after Part A closed. Attested hypervisor or BMC timestamps are information, never ordering, so clock skew cannot reorder them. The power-off must not preserve memory. For libvirt: the state reason is `destroyed` or `shutdown`, never `saved`; `virsh dominfo` shows no managed save; and the domain has no snapshot with memory state. A saved or memory-snapshotted domain can come back on its old boot with its VMMs, so it is refused (`fence_power_state_preserved`). No heartbeat from S's old boot is accepted after the intent (§4.3). S stays off until the restore is admitted, or returns only with a new boot (then E2 also holds) |
| **E2 authenticated boot change** | every process of S's old boot is dead | S's node agent, authenticated by its node certificate, reports a boot ID different from K's `HostBootID` and from the last accepted generation. This is the existing reboot basis (`internal/hostruntime/reboot_retirement.go:649`) | the report is accepted **after the fence intent**, and its boot ID has never been reported by S before, so an older report cannot be replayed. S is **not** revoked at report time (its certificate must still authenticate), or the report is a re-enrolment that binds the same machine-ID digest. For C2 with E2, R1 therefore records the revocation **after** it accepts E2. After a reboot, S cannot resume K: the old boot ID refuses every claim (`internal/checkpoint/ownership.go:267`), and old-boot RAM restore is a non-goal of the reboot contract (`docs/design/multi-generation-reboot-contract.md:349`) |
| **E3 relinquish receipt** (planned move) | S's helper has made K's local copy unclaimable and found no runtime of K | S's helper, under the checkpoint owner lock: it writes a durable ownership phase `relinquished` (a new phase that `ClaimResume` refuses), lists the absence of any resume claim, and returns a receipt bound to K's manifest pin, the DCM pin, the **relinquish operation** that R1 created, and S's current generation. The transfer row does not exist yet, so the receipt cannot bind it. The transfer row binds the fence row, and the fence row binds the receipt | the receipt validates against K and against the fence row's relinquish operation. The ownership record before relinquish was `source_exited` with no `Resume`. S is reachable, so this is the cooperative path. Part A's revocation is replaced by this receipt. Relinquish is one-way and per checkpoint: a later transfer to another target T′ cites the same receipt |

E3 is the "host-level kill receipt" of the brief, made precise. There is nothing left to kill,
because the source runtime exit is already proven. What the receipt removes is the **ability to
claim**. If a resume claim exists on S, E3 is refused and the case is ambiguous (§4.4).

### 4.2 Fence target binding (before any failure)

E1 is only as good as the link between "this domain or server is off" and "node S is off". An
operator who powers off the wrong machine and attests must be caught. So:

- When a node is enrolled or later, an administrator records a **fence target** for it:
  `vmctl node fence-target set --node S --kind libvirt|bmc|provider --target <opaque id>`. This
  is audited and append-only. Changing it supersedes the old binding with a new audit event.
- The binding is checked against a **hardware identity** that the node itself reports: the SMBIOS
  system UUID (`/sys/class/dmi/id/product_uuid`), hashed, sent as a new optional heartbeat
  capability `system_uuid_sha256`. For a libvirt guest this is the domain UUID. For a physical
  host it is the BMC-visible system UUID. The administrator's binding includes the UUID observed
  from the hypervisor or BMC side, and the CP checks its digest against the node's report. A
  mismatch refuses with `fence_target_unbound`.
- A binding backs E1 only once it is **confirmed**: S has sent an accepted heartbeat carrying the
  same `system_uuid_sha256` **after** the binding was recorded and before the fence intent. A
  binding recorded or changed after S's last accepted heartbeat, for example one re-bound while S
  is unreachable, can name the right UUID with the wrong opaque target. It refuses with
  `fence_target_unconfirmed`.
- Two enrolled nodes that report the same `system_uuid_sha256`, for example cloned domains, make
  both bindings unusable (`fence_target_ambiguous`).
- E1 evidence must name the bound target **and** carry the UUID observed for it on the
  hypervisor or BMC side at power-off. Evidence for any other target, or with another UUID,
  refuses.
- **Nested nodes.** For a libvirt node the evidence is taken on the parent that runs the domain
  (lab02 and lab03 share one parent). If S were itself nested inside another node, the evidence
  must come from the outermost hypervisor that S's own administrators cannot control.

The UUID is not a secret and not an authenticator. It binds two views of one machine. A root
attacker on S can lie about it, but that attacker can also run a cloned guest whatever the
protocol does (§6.1).

### 4.3 Contradiction tripwires (ambiguity is refused)

The fence record moves to `contradicted`, and any pending restore admission refuses with
`fence_contradicted`, if any of these happens:

- a heartbeat or helper report from S **with the old boot ID** is accepted after the E1 power-off
  time or after the fence intent. A revoked S's heartbeats are refused, but each refused attempt
  is still recorded with its boot ID, as an observation, not as authority;
- E1 evidence is older than the closure of Part A, so a grant was issued after the claimed
  power-off;
- E2 is reported with the old boot ID, or with a machine-ID digest that differs from K's `HostID`;
- two fence records for the same machine disagree;
- the target is not bound (§4.2), or the evidence names another target;
- an E3 receipt names a relinquish operation other than the fence row's, or arrives for a
  checkpoint that already has a transfer row.

A contradicted fence is never repaired in place. The operator records a new fence intent with new
evidence after investigating. The old record stays as history.

**After admission.** A tripwire cannot stop T once the restore is admitted. An old-boot
observation from S after admission, for example a node VM reverted to a hypervisor snapshot,
marks the transfer row `contradicted_after_admission` and raises an operator incident. It never
moves the machine back. Reverting a node VM is a hypervisor-administrator act, out of scope as
host root is (§6.1). The E1 rules above refuse the evidence forms that leave such a revert
possible.

### 4.4 Which evidence is required, per case

| Case | CP facts | Required | Default when it is missing |
| --- | --- | --- | --- |
| **C1 planned move**: S reachable, K `suspended` and `durable`, no unsettled authority | Part A without revocation | **E3** | refuse `source_relinquish_required` |
| **C2 failover, quiescent**: S unreachable, K `durable`, every authority settled or expired | Part A with S revoked | **E1 or E2** | refuse `source_fence_required` |
| **C3 failover, ambiguous**: S unreachable and a resume, transition, cold or recovery grant for the machine was issued to S with no accepted result | Part A cannot close | E2 **plus** S's own inventory showing the attempt never launched (reboot registration and lookup), or E3-style lookup evidence once S is reachable | refuse `source_outcome_ambiguous`. Even with E1, the guest may have continued on S, and restoring K would be **rollback** (`firecracker-orchestrator-implementation-plan.md:312`). If S never returns: **HUMAN** Q5 (an explicit rollback acknowledgement), never automatic |
| **C4 not durable**: K is `local_only`, `uploading` or `upload_failed` | — | — | refuse `checkpoint_not_durable`. The local-only row of plan §13 applies (`firecracker-orchestrator-implementation-plan.md:423`) |
| **C5 not the current state**: K is not the machine's current suspended checkpoint, or it is consumed | — | — | refuse `checkpoint_not_current` / `checkpoint_consumed` |
| **C6 machine `Unknown`**: S partitioned while the machine was **running**, not suspended | — | out of scope: there is no checkpoint to restore | refuse. Plan §13 says do not launch a second copy (`firecracker-orchestrator-implementation-plan.md:421`). The existing test `TestPartitionedNodeRuntimeStaysAmbiguousAndBound` (`internal/machines/node_maintenance_integration_test.go:120`) is unchanged |

### 4.5 Options considered

- **Object-store lease or fence token: rejected as a fence.** A conditional-write lease can stop S
  from **writing** objects. It cannot stop S's VMM from running or the guest from causing side
  effects, and S's bucket credential outlives revocation (`internal/enrollment/store.go:442-443`).
  It is kept only as the **consumption marker** of §4.6.
- **STONITH via BMC, PDU or provider API (E1-auto): later, HUMAN.** It is the same evidence kind
  as E1, but the CP or a fencing agent calls the API and records the response. It needs reviewed
  credential custody (a power-control credential is more dangerous than a bucket credential) and
  an integration per provider. The plan defers it: "Later BMC/provider integrations can automate
  fencing and make limited failover safe" (`firecracker-orchestrator-implementation-plan.md:431`).
  The S5 record format reserves `attested_by: automation:<integration>` so this is additive (Q2).
- **Quorum or lease on the node (self-fencing watchdog): rejected for v1.** A node that kills its
  VMMs when it loses the CP lease turns a CP outage into a tenant outage. Plan §13 says existing
  workloads continue when the host loses the CP (`firecracker-orchestrator-implementation-plan.md:420`).
- **Database epoch or heartbeat age: rejected** (I8).

### 4.6 Off-database single-use marker (optional, **HUMAN** Q8)

A CP database restored from backup (OPS-03) can forget that K was consumed and admit a second
restore. The proposal is that the target's helper, at claim, conditionally creates
`checkpoints/<id>/consumed.json` with `If-None-Match: *` (`internal/snapshotstore/s3.go:168-172`).
The object names the transfer operation and the target. The rules:

- an existing marker for another operation refuses the claim with `checkpoint_consumed_remote`;
- the marker is meaningful only when bucket deletes and rollbacks are prevented, so it depends on
  SEC-04's versioning requirement (`docs/security/findings-register.md:528`);
- it adds an object-store round trip to the claim, and an object-store outage then blocks
  cross-host claims, which is acceptable for a failover path.

## 5. Cross-host restore flow

### 5.1 CP admission

**R1 Fence intent and evidence.** The administrator's command is `vmctl admin checkpoint-fence
--machine M --case planned|failover [--evidence FILE]`, with session step-up. In one transaction
it:

- checks K and the case (§4.4);
- checks Part A;
- for C2, records the revocation, or requires that it already exists;
- writes the immutable `machine_source_fences` row: machine, checkpoint, S, the evidence kind,
  the evidence digest (raw evidence is kept in restricted storage and never in the row), the
  fence target binding ID and the time;
- emits `checkpoint.source_fence` to the audit chain (SEC-07).

From then on the CP issues **no** authority for M to S. For C1 the row is pending until the E3
receipt arrives (R2a). The fence intent carries a CP-generated nonce, which E1 evidence must
quote (§4.1).

**R2 Restore admission.** `POST /v1/projects/{p}/machines/{m}/cross-host-resume` (`vmctl user
resume --target-node T`). The idempotency key is scoped as for resume
(`internal/machines/checkpoint_resume.go:83-87`). Who may admit is **HUMAN** Q2. The default is an
administrator for failover and a project writer for a planned move. In one transaction:

1. lock the machine, the checkpoint and both nodes in the existing lock order;
2. recheck K (durable, current, not consumed), the fence row (valid, not contradicted) and Part A;
3. check the target rules of §3.2;
4. reserve T's capacity and the import staging;
5. **transfer ownership**: insert an append-only `machine_node_transfers` row binding (machine, S,
   T, checkpoint, local manifest pin, DCM pin, fence row digest, operation), then set
   `machines.node_id = T`;
6. insert the incarnation (`machine_incarnations`, `internal/machines/checkpoint_resume.go:250`)
   with T, a fresh assignment, generation source + 1, and T's node generation;
7. set K's state `resuming` with `resume_kind = cross_host`;
8. create the operation and the `checkpoint_cross_host_restores` row with the immutable command.

The transfer row is the CP's single-owner fact. A later failure before launch leaves M on T. A
retry on T reuses the row. Moving on to T′ needs a new transfer row, and the fence on S still
holds.

**Open: steps 4 and 5 against today's schema (review of #842).** As written, steps 4 and 5
cannot commit, and the design must settle the following before S7:

- `machine_reservations` has primary key `machine_id`. It also has a **non-deferrable** foreign
  key `(machine_id,node_id,project_id) → machines(id,node_id,project_id)`
  (`migrations/0009_machine_admission.sql:14`); 0014 re-pointed the other machine FKs to
  incarnations but not this one. A suspended machine keeps its row, with
  `compute_released_at` set and `released_at` NULL (`internal/machines/checkpoint_resume.go:172`).
  `UPDATE machines SET node_id=T` therefore fails the FK at statement end, and step 4 cannot
  insert T's reservation for the same machine. S's disk holds stay on S until the superseded
  copy is collected, so the reservation must become per (machine, node). That is a key change,
  and every `machine_reservations WHERE machine_id=…` reader changes with it.
- `machines.node_id` has never changed after creation. 27 call sites read it **unlocked**,
  then lock the node, capacity and machine (`internal/machines/checkpoint_resume.go:132-143`,
  `internal/machines/restart.go:56-63`) and never re-read it. A path that read S before the
  transfer committed would act on S after it. Every such path must re-read `node_id` under the
  machine lock and retry or refuse on a change. Cross-host admission must lock S's and T's node
  rows in one global order (for example by node ID) before the machine.
- K's checkpoint row keeps `node_id = S`. Setting it to `resuming` (step 7) makes the existing
  same-host selector serve it to S (`internal/machines/checkpoint_delivery.go:405`), and
  `AuthorizeResume` would sign a resume grant for S
  (`internal/machines/checkpoint_delivery.go:252`, `:284`). In C1, S is not revoked, so only the
  `relinquished` phase on S stops that grant. That breaks "no authority for M to S". Every
  same-host selector and authorizer must exclude `resume_kind = cross_host`. A PG test must
  show that S receives nothing after the fence row exists.

**R2a Planned move.** For C1, R1 creates a relinquish operation together with the pending fence
row. The CP delivers the relinquish command to S (scope `linux_checkpoint_relinquish`),
validates the E3 receipt in its own completion transaction, and completes the fence row. R2 is a
later, separate transaction. Its step 2 refuses while the fence row is pending, so no transaction
waits on S. If S answers that a resume claim exists, the row closes as
`refused: source_claim_present` and the operator investigates.

### 5.2 Target pull and verification

**R3 Import** on T, under the new scopes `linux_checkpoint_import_begin`, `_write` and `_seal`
(the managed-restore pattern, `internal/executiongrant/publication_restore.go:9-11`):

1. The node fetches the DCM once and authenticates it against the command's DCM pin before
   anything else (as `internal/nodeclient/publication_restore.go:247-255` does). It checks the
   embedded local manifest pin, then decodes and compares the local manifest with the command's.
2. `begin`: the helper creates an import staging directory for K's checkpoint ID with a durable
   import intent. The intent binds the command digest, the transfer row digest and T's current
   generation. If K's ID already exists in T's checkpoint store, it refuses with
   `checkpoint_id_present` (this also catches T = S). The one exception is a sealed import of K
   on T that has a **disposal receipt** (§5.4, sealed-import disposal) bound to the same transfer
   row. Then `begin` proceeds under a new import operation.
3. `write`: bounded chunks of at most 8 MiB, each with the exact role, index, offset, length and
   digest. The helper re-hashes each one. Network reads happen before the fleet lock, as in
   managed restore (`docs/publication-managed-restore.md:13`).
4. `seal`: the helper verifies the four full SHA-256 values against the local manifest, fsyncs
   files and directories, and **compares the class digest of its own fresh compatibility
   observation**. It then publishes an **imported checkpoint**: the original manifest bytes
   unmodified, the four artifacts, and an `import.json` record that binds the DCM pin, the
   transfer row digest, the fence row digest, T's host ID, boot ID and generation, and the time.
   Publication uses the store's existing atomic stage, fsync, rename and directory-fsync sequence
   (`internal/checkpoint/store.go:434-582`).
5. The initial ownership is **version 3, `imported`**. Its validity rule replaces the two
   same-host rules of §1.1: runtime identities bind `HostBootID == import.HostBootID`, not
   `m.Compatibility.HostBootID`; the resume identity's node generation must equal
   `import.NodeGenerationSHA256`. Everything else is unchanged: generation + 1, a new assignment,
   epoch 1, and single use.

### 5.3 Claim, launch and settlement

**R4 Claim and launch.** A new command, `CrossHostResumeCommand` (version 1), carries the
`ResumeCommand` fields (`internal/hostruntime/persistent_checkpoint.go:49-59`) plus the import
binding. Its `CurrentCompatibility` is T's. `ClaimImported`:

- compares the **class** of the observation with K's class, and the instance fields with
  `import.json`;
- writes `resume_claimed` before launch (the existing discipline);
- if Q8 is enabled, conditionally creates the consumption marker before launch.

Launch, readiness, clock sync, and the ACK, lost-ACK and dead-resume recovery paths are the
existing ones, reading the imported record. The memory file is pinned until the resumed runtime
exits (`internal/checkpoint/collection.go:55`).

**R5 Settlement.** The CP accepts the result:

- the machine is `running` on T;
- K is consumed, so its durable copy is tombstoned (§2.6);
- the transfer row is marked complete;
- S's local copy is recorded as `superseded` with a `source_debt` hold on S. It is collectable
  only through:
  - typed collection of a `relinquished` copy (C1, once T's result is accepted);
  - reboot retirement and collection of S's root after an E2 return;
  - CKP-02 teardown of S's install.

  A revoked S never gets authority for it again (`internal/enrollment/store.go:435`).

**Refusals on ambiguous ownership.** Every R-step refuses, and never "repairs", on:

- a missing or contradicted fence;
- an unsettled grant on S;
- K not current;
- a class or host-stack mismatch observed by T's helper;
- a DCM or manifest pin mismatch;
- an existing checkpoint ID on T;
- a resume claim on S (C1);
- an existing consumption marker (Q8).

Each refusal is typed and audited, and the holds stay.

### 5.4 Reboot inventory (CKP-06) and teardown (CKP-02)

**New on-disk families.**

- On S: the export reference (transient) and the `relinquished` ownership phase.
- On T: import staging, the import intent, `import.json` and version-3 ownership.

Until adapters exist, the reboot inventory must refuse them with typed reasons
(`checkpoint_export_history`, `checkpoint_import_history`), not as generic `unsupported_family`.
The remaining-families design found exactly that gap for the M4 import markers
(`docs/design/reboot-inventory-remaining-families.md:45-48`). S8 adds adapters:

- a **settled** `relinquished` checkpoint is a node-held artifact, preserved and never retired;
- a **settled** imported checkpoint whose resume has exited is an ordinary retired owner;
- an import staging without a sealed record is refused until the import abort (S6) disposes it;
- a sealed, never-claimed import from an old boot is refused (`checkpoint_import_unclaimed`) until
  the sealed-import disposal settles it, and is then accepted as a settled disposal;
- a claimed but unsettled imported resume is refused as in-flight.

**Cross-node lineage.** The multi-generation reboot contract keeps "cross-node recovery" as a
non-goal (`docs/design/multi-generation-reboot-contract.md:349`). Nothing here changes that. A
machine's lineage on T **starts** at the imported checkpoint. T's inventory binds T's boot only,
and S's old records stay on S.

**Teardown.** The CKP-02 plan acts only on journal-attributed objects
([failed-installation teardown](failed-installation-teardown.md)). Its frozen shapes fail closed on
the new families, as #791 notes for its suffixes
(`docs/design/checkpoint-post-pause-recovery.md:619-625`). The next teardown revision must bind
`relinquished` and import records explicitly.

**Interrupted import.** An import abort (scope `linux_checkpoint_import_abort`) removes an
unsealed staging by identity under its intent. This is the M4 import-abort pattern
(`docs/publication-managed-restore.md:29-33`). The CP then releases T's reservation and staging.
The machine stays on T with K still durable, and the restore can be re-admitted.

**Sealed-import disposal.** A sealed import that was never claimed is not removed by the import
abort. This happens, for example, when T reboots after seal and before claim. It is handled by a
separate typed disposal (scope `linux_checkpoint_import_dispose`) under the same rules as other
disposals (`docs/design/checkpoint-post-pause-recovery.md:710-715`). The helper, under the
checkpoint owner lock:
- verifies that the record is K's import for this transfer row (`import.json` digest);
- verifies that its ownership is version 3 in phase `imported` with **no** `Resume` claim. A
  claimed import is never disposed here; it follows the ordinary dead-resume or retirement paths;
- writes a durable disposal intent;
- removes the artifacts and the record by identity, accepting a missing object only under the
  intent;
- returns a receipt.

The claim is unreachable anyway after a reboot, because claim needs `HostBootID ==
import.HostBootID`. The disposal therefore removes only bytes, never execution authority. The CP
accepts the receipt, releases the old import's reservation exactly once, and only then admits a
re-import on T's new boot. The durable copy and the fence on S are untouched.

## 6. Threats

### 6.1 Stale source resurrecting state

| Threat | Mitigation |
| --- | --- |
| S comes back and its helper claims K locally | E2: the old boot ID refuses every claim. E3: the `relinquished` phase refuses. C2 also revokes S, so it gets no grants. The CP never issues authority for M to S after the fence row |
| S was mid-resume when partitioned and the guest ran on S | C3: refused `source_outcome_ambiguous`. A restore would be rollback, and only Q5 can allow it |
| S is still running the guest (the CP view is wrong) | E1 needs bound power-off evidence; E2 proves old-boot death; old-boot heartbeats after the fence contradict it (§4.3) |
| A root-compromised S clones the guest from its local copy | **Not prevented by any protocol.** Root on S can run any memory image it holds. This is out of scope, as for every host-root threat in the threat model. The mitigation is operational: revoke S, rotate its bucket credential (SNP-13 report), tear it down |
| S uploads a late, different DCM for K | The DCM key is write-once. The CP pins the first DCM it accepted, and a different DCM is `ErrConflict` |

### 6.2 Split-brain

- **CP.** The transfer row and `machines.node_id` change in one transaction. Admission locks the
  machine, so two concurrent cross-host admissions serialize, and the second sees `resuming`.
  Local resume admission on S refuses once the fence row exists (`checkpoint_resume.go` gains the
  check), and a cross-host admission refuses while K is `resuming` locally.
- **Hosts.** Single use is enforced per store. Each host's helper consumes **its own** copy. Two
  copies (S's local and T's imported) are two stores, so the CP fence and E1–E3 are what prevent
  both from running. The optional consumption marker (§4.6) adds an off-database check against a
  rolled-back CP.
- **Partition between CP and T after the claim.** These are ordinary lost-ACK and dead-resume
  cases on T. The fence on S is unaffected.

### 6.3 Tampered artifact

- Each chunk is checked by its digest and position (the index is in the key). Each artifact is
  checked by its full SHA-256 against the local manifest, which the CP pinned at suspend. The DCM
  is checked against the CP pin before any write.
- A bucket writer can replace objects without versioning (SEC-04). Replacement is detected by
  digest, and the restore refuses with `artifact_integrity` and keeps diagnostics (plan §13:
  "Reject artifact; preserve diagnostics and original checkpoint",
  `firecracker-orchestrator-implementation-plan.md:428`).
- `state.bin` is parsed by Firecracker, which is attack surface. It is accepted only when its
  digest matches the pinned manifest. That is the same trust as same-host restore.
- Confidentiality is the subject of §2.5 (SEC-03).

### 6.4 Rolled-back manifest

- **Older DCM of the same checkpoint.** There is none: one write-once key per checkpoint, and the
  CP pin.
- **DCM of an older checkpoint of the same machine.** The CP admits a restore only of the
  machine's **current** suspended checkpoint. The command carries that checkpoint's ID and pin,
  and the target refuses a DCM whose `machine_generation` or checkpoint ID differs.
- **Rolled-back CP database** that points at an older, already consumed checkpoint whose objects
  survived the grace period: prompt tombstoning after consumption (§2.6) shrinks the window. The
  consumption marker (§4.6, with versioning) closes it. Without Q8 the residual risk is recorded
  and tied to the OPS-03 restore procedure, which must not re-admit restores until the bucket's
  consumed markers are reconciled.
- **Local manifest substitution on T after seal.** T's store verifies the manifest pin and
  `import.json` under the owner lock at claim, as same-host claim does.

## 7. Crash consistency and version skew

### 7.1 Step by step

| Point | State left | What happens next |
| --- | --- | --- |
| Upload, any step | §2.6 | idempotent retry of the same operation |
| R1 fence transaction | all or nothing | a retry with the same key returns the row |
| R2 admission | all or nothing; the transfer and `node_id` change commit together | a retry with the same key returns the operation |
| R2a relinquish: helper crash before the phase write | ownership `source_exited` | retry. The phase write is one atomic record replacement (`internal/checkpoint/ownership.go:182`) |
| R2a: phase written, receipt lost | `relinquished` on disk | a lookup returns the receipt. The CP accepts identical bytes |
| R3 import: crash before the intent | nothing | retry `begin` |
| R3: crash after the intent, before seal | partial staging | `begin` replay returns the intent; writes resume or replay by role and index; or the import abort disposes the staging by identity |
| R3: crash between seal stage and rename | the store's existing publish boundaries (`internal/checkpoint/store.go:537`, `:561`, `:565`, `:577`, `:582`) | the existing orphan sweep and replay rules. The import intent decides whether a found sealed record is this import's |
| R4 claim and launch | the existing claim, lost-ACK and dead-resume recovery, on the imported record | unchanged |
| T reboot after seal, before claim | imported checkpoint bound to T's old boot | claim refuses on the boot change. The CP first admits the sealed-import disposal (§5.4), which needs ownership `imported` with no claim. After its receipt the CP re-imports on T's new boot (a new import operation) or moves to T′. RAM never crosses a reboot |
| CP crash anywhere | PostgreSQL rolls back the open transaction | nodes retry. Results are exactly-once by digest |

### 7.2 Version skew (every wire change is optional)

- **New routes and DTOs only.** The bytes of `SuspendCommand`, `SuspendResult` and `ResumeCommand`
  do not change. `internal/revs3frozen` tests pin them, as #791 does
  (`docs/design/checkpoint-post-pause-recovery.md:579-581`).
- **No new field on an existing strictly decoded response.** The node agent decodes every
  `/v1/nodes/checkpoints/*` response with unknown fields refused
  (`internal/nodeclient/checkpoint_io.go:123`, `internal/nodeclient/commands.go:113-115`), and
  those responses embed `machines.CheckpointOperation` (for example
  `internal/nodeclient/checkpoint.go:999`). `vmctl user checkpoint-command-hash` decodes the same
  type strictly too (`internal/userclient/checkpoint_command_hash.go:176-177`). A `durability`
  field on `CheckpointOperation` would make every old node refuse every ordinary checkpoint
  completion during a rolling upgrade, and `omitempty` does not help, because the default
  `local_only` is not empty. So `durability`, `durable_manifest_sha256`, and fence and transfer
  status are served only by new routes and in a new DTO (`CheckpointDurability`), never added to
  `CheckpointOperation` or another type an old node or CLI decodes strictly. S2 adds a skew test:
  a response from the new CP decodes under the previous release's node and CLI types.
- **Capabilities.** `checkpoint_export: 1` (upload source), `checkpoint_import: 1` (target),
  `checkpoint_relinquish: 1` (C1 source) and `system_uuid_sha256` (§4.2) are optional heartbeat
  keys. The CP never sends a new command to a node without the key. The C1 path is then
  unavailable on that S, and C2/C3 do not need S at all.

| Combination | Behaviour |
| --- | --- |
| New CP, old source | durable admission refuses with `capability_missing:checkpoint_export` |
| New CP, old target | the target is not eligible (§3.2 rule 6) |
| Old CP, new node | the new node routes answer 404, and the node logs and drops them (`docs/design/checkpoint-post-pause-recovery.md:588`) |
| Old helper on new on-disk records (downgrade) | unknown families and ownership version 3 make the projection and the reboot inventory refuse. This fails closed |
| Mixed DCM versions | a reader refuses an unknown DCM version or `protection.mode` (§2.5) |

**Migration** (one, at the next free number at merge time; `0087` at this base, after
`migrations/0086_reboot_deleted_owner_collection.sql`):

- `machine_checkpoints.durability` with CHECK and default `local_only`, plus
  `durable_manifest_sha256` (immutable once set);
- `checkpoint_durable_uploads`;
- `node_fence_targets`;
- `machine_source_fences`;
- `machine_node_transfers`;
- `checkpoint_cross_host_restores`;
- `checkpoint_class_qualifications`;
- the hold kind `checkpoint_export`, added to `HoldKinds`
  (`internal/machines/observability.go:286`).

The new tables are append-only with update guards, in the style of 0063. Reboot fence coverage:
every new machine-scoped table joins the 0062 machine-table fence list. The
`reboot_fence_completeness` integration test fails until it does.

## 8. Slices

Each slice is its own reviewed PR. Every slice runs real PostgreSQL tests (`LABCI_PG=1`) and
Linux-root store and helper tests in the guarded lab-host Docker runner. Skips on native macOS
earn no credit. Container runs are source evidence only and close no row
(`docs/reports/m5-exit-gate-audit-2026-11-30.md:127-129`).

| Slice | Content | Tests | Lab evidence | Hosts |
| --- | --- | --- | --- | --- |
| **S0** facts, test only | Golden tests that pin today's refusals, which the later slices must keep: exact-compatibility refusal of a foreign host ID or boot ID (`internal/hostruntime/checkpoint_backend_linux.go:384-387`, `internal/checkpoint/ownership.go:267`), `durability != local-only` refused by `DecodeManifest`, resume admission bound to `machines.node_id`, revocation leaving the bucket credential (documented) | Each pinned refusal has a named test. Mutants: drop `HostBootID` from the comparison; accept `durable` in the local manifest; select the node from the request. Each is killed | none | none |
| **S1** DCM format and engine | `internal/checkpointpublication`: DCM type, strict decoder, key patterns, `PublishCheckpoint` (manifest last) and `RestoreCheckpointPinned` over the `Backend` interface; `protection: none` only | Fuzz the decoder; refuse unknown fields, duplicates and versions; manifest-last ordering under an injected backend; ambiguous PUT resolution; chunk position swap refused; DCM pin mismatch refused before any write; S3 contract suite on MinIO in the lab-host container (`snapshotstore` integration) | none (container MinIO) | none |
| **S2** source export and upload | helper export scopes and reference; the `checkpoint_export` hold (collection, integrity recovery and disposal refuse while it exists); the node upload worker; CP `durability` column, admission (`--durable`, `make-durable`), completion, `upload_failed`, cancel on local resume; trust-statement acknowledgement gate | The §2.6 crash matrix at each boundary; a collection race with an export reference; a local resume during upload; quota and staging accounting exactly once; authorization matrix (node B cannot export node A's checkpoint) | **one host**: a lab02 window with H-OBJ (MinIO VM): suspend, then `make-durable`; DCM present; every object verified by an independent `verify`; the local resume still works afterwards and tombstones the remote copy | 1 |
| **S3** class and qualification records | class digest (§3.1) in the helper and the CP; `checkpoint_class_qualifications`; eligibility (§3.2) shown in `vmctl` and the maintenance plan | One test per tuple field: changing it changes the digest, and changing `HostID`/`HostBootID` does not; CKP-22 `changed` refuses; a revoked qualification refuses | none | none |
| **S4** fence evidence model | `node_fence_targets`, the `system_uuid_sha256` capability, `machine_source_fences`; Part A closure; E1/E2/E3 validation; §4.3 tripwires; typed refusals; audit | A PG matrix for every case of §4.4 and every tripwire of §4.3; an E1 timestamp before Part A closure refused; an old-boot heartbeat after the fence turns it `contradicted`; grant issuance to S refused after the fence row; Q2 admission roles | **one host**: a lab02 window with H-PWR: bind the fence target (libvirt domain UUID equals the node's `product_uuid` digest); `virsh destroy`; capture the domain state and libvirt log digests; record E1; power on; E2 is reported; then a deliberately stale old-boot report is shown refused. **No restore is run** | 1 |
| **S5** relinquish (E3) | the `relinquished` phase in ownership; helper route and lookup; CP R2a | Crash between the phase write and the receipt; claim after relinquish refused; relinquish refused when a resume claim exists; collection of a relinquished copy only after T's result | **one host**: on lab02, relinquish a durable fixture, then show the local resume refused. The receipt's use in a transfer is S7 | 1 |
| **S6** import on one host (loopback) | helper import scopes, import intent, seal, `import.json`, ownership version 3, `ClaimImported`, the import abort, the sealed-import disposal; `CrossHostResumeCommand` | The §7.1 crash matrix for R3/R4; class mismatch at seal and at claim; manifest pin mismatch; an existing checkpoint ID refused; reboot after seal refused at claim, then the disposal, then a re-import admitted; disposal refused for a claimed import; a crash between the disposal's unlinks; ownership v3 validity mutants (accept the source boot ID; accept the source node generation) | **one host, mechanism only**: on lab02, a **test-only** path imports a durable checkpoint whose **local copy was collected**, as a *different* checkpoint ID under a lab-only flag, refused in release builds, then claims and launches it. Guest continuity (nonce, counter, disk marker) shows the import path is bit-exact. This is **not** cross-host credit (same `HostID`) | 1 |
| **S7** cross-host restore end to end | R1–R5 in the CP; the transfer row; settlement and S `source_debt`; class-qualification canary | `--class-canary` bootstrap: refused for a tenant machine, for C2 and for a non-administrator; the class stays ineligible until `qualify` cites the receipts. PG state machine, idempotency and concurrency (cross-host admission against local resume, delete and a second cross-host admission); exactly-once reservation moves; the authorization matrix for every new route through real records | **two nodes**: LW18, or lab02 + lab03 under Q1: C1 planned move and C2 failover with E1 (§9) | 2 |
| **S8** reboot inventory and teardown | typed refusals first, then the adapters of §5.4; the next teardown revision binds the new families | Inventory golden tests per settled and unsettled shape; downgrade refusals | on the S7 window: reboot T after a settled import; registration accepts it. Reboot S after C1; the `relinquished` copy is preserved | 2 |
| **S9** restricted networking; **HUMAN** items | `restricted_ipv4_egress` through the typed rebind on T; E1-auto (Q2), encryption (`aead-v1`, Q3/Q4), the consumption marker (Q8), class relaxation (Q9) | per decision | per decision | 2 |

**What one host can prove:** S0–S6. That is the format, the upload, the class records, the fence
evidence capture and tripwires, relinquish, and a bit-exact import and claim. **What needs a
second node:** S7 and S8 (and S9), the actual transfer. Credit against I6 needs S7 on a host that
the owner accepts as same-class (Q1).

## 9. LW18 lab plan (durable suspend, fenced same-class recovery)

Preconditions:

- H-HOST, or Q1's lab03 answer with H-VM2;
- H-OBJ (MinIO VM, versioning on);
- H-PWR for the source's power control;
- release N containing S0–S8, installed on both nodes;
- both nodes' fence targets bound (§4.2);
- the class qualified by step 2 below.

The steps are a sketch. The LW18 runbook (missing today, `docs/lab-evidence-plan.md:117`) is
written from them after S7 merges.

1. **Fingerprints.** Record each node's compatibility tuple and class digest, the CKP-22 state and
   `system_uuid_sha256`. If the class digests differ, stop: the hosts are not same-class. The
   tuple diff is the result.
2. **Class canary.** This uses the bootstrap path of §3.2: a `--class-canary` admission by an
   administrator, in the platform canary project. On a fixture machine:
   - suspend `--durable`; the CP shows `durable`;
   - C1 planned move A→B (relinquish, import, claim);
   - continuity check: guest boot ID, PID, start ticks, nonce, counter advanced, disk marker;
   - suspend `--durable` again;
   - C1 B→A.

   Record the receipts as the class qualification evidence.
3. **C2 failover.** On machine M2 on A:
   - run a disk writer and a counter;
   - suspend `--durable` and wait for `durable`;
   - `virsh destroy` A (or the provider or BMC power-off);
   - capture the power state and log digests;
   - record E1;
   - admit the cross-host resume on B;
   - check continuity on B;
   - leave A **off** throughout the restore.
4. **Tripwire.** Before step 3's admission, on a separate fixture, show that a fence whose E1
   evidence names an unbound target refuses, and that an attempted admission without a fence
   refuses with `source_fence_required`.
5. **C3 refusal.** On a third fixture:
   - admit a resume on A;
   - cut A's CP link after the grant and before the ACK, then power A off;
   - show `source_outcome_ambiguous`, even with E1;
   - power A on; A returns with a new boot (E2); its inventory shows the attempt;
   - follow the C3 rule.
6. **A's return.** Power A on:
   - A is revoked (C2), and its heartbeats are refused and recorded with the new boot ID;
   - re-enrol A as a new identity only after teardown of its old install, or keep it for the
     reboot-retirement path (S8);
   - the duplicate-runtime check: per host, Firecracker processes and cgroups show at most one
     runtime per machine (`docs/runbooks/resilience-drills.md:20`).
7. **Tamper.** Overwrite one memory chunk of a durable fixture's DCM in a versioned bucket. The
   restore refuses with `artifact_integrity`, keeps diagnostics and changes nothing.
8. **Cleanup.** Typed stop and delete of every fixture; collection of remote copies (manifest
   last, absence read back); `source_debt` holds settled; zero owned debt.

Evidence keys: fingerprints, class digests, the canary receipts, E1 evidence digests, the fence
rows, transfer rows, continuity samples, the C3 refusal, the duplicate-runtime check, tamper
refusal, and the before and after inventories. Credits on pass: I6. Also the CKP-08 durable-suspend
part, and with H-HOST the shared second-host rows (`docs/lab-evidence-plan.md:117`).

## 10. Owner questions

- **Q1. Is lab03 with hypervisor power-off a same-class host for M5?** When no second physical
  host is available, a nested lab03 on lab02's parent is the only second node. Facts:
  - Host-passthrough on the same 7950X gives an identical CPU, microcode and flags, so the class
    tuple can match exactly.
  - `virsh destroy` with a domain UUID bound to the guest's SMBIOS UUID is a real E1 fence for
    that node.
  - But the parent is a shared failure domain. The repository already says two VMs on one parent
    are "not independent physical compute" (`docs/runbooks/milestone-execution-order.md:11-15`).

  **Recommendation:** count lab03 as a **same-class host for the M5 mechanism clause**, credited
  as "same-class, same parent", with a register caveat. Keep LW18 on an independent host
  (H-HOST) as the proof for independent-host durability claims (M4-02, SNP-04, M7). The other
  options are: rent the host now; or decide that I6 stays open until H-HOST.
- **Q2. Who may attest fence evidence and admit a failover?** The proposal: an administrator with
  step-up attests and admits failover; a project writer may admit a planned move (C1). Should
  failover need two administrators? When, and with which provider credentials, may automated
  power-off (E1-auto) be added?
- **Q3. Protection of durable RAM checkpoints (D-05, SEC-03).** Is a published trust statement
  plus an acknowledgement enough for durable **memory** in beta, or must `aead-v1` ship before
  any durable suspend?
- **Q4. Key custody.** If encryption is required: where the key-encryption key lives (D-04), how
  the data key reaches the target, rotation, and backup together with the CP (plan §13).
- **Q5. Rollback acknowledgement for C3.** If S never returns after an ambiguous in-flight resume,
  may an administrator restore K anyway, with a recorded acknowledgement that the guest may roll
  back? Or does the machine go only to cold recovery from disks, or deletion?
- **Q6. Durable by default?** Should every suspend upload (cost: bucket space and bandwidth equal
  to RAM plus disks per suspend), only opt-in suspends, or should it be a pool policy?
- **Q7. Retention.** Should consumed durable copies be tombstoned at once with the standard
  grace (proposed), or kept for forensics? Should S's `superseded` local copy be collectable
  without S's cooperation, after a set time on a revoked node?
- **Q8. Consumption marker.** Should the off-database single-use marker be adopted, which needs
  SEC-04 bucket versioning to be required?
- **Q9. Class strictness.** Should v1 keep exact kernel and microcode equality? Plan §10 allows
  only explicitly tested pools. A relaxation (an equal kernel release; a Firecracker CPU template
  with a flag superset) would need its own canary evidence.
- **Q10. Restricted networking in M5.** Is `isolated_no_nic` enough for the M5 exit, with S9
  after? Or must the M5 demonstration include a restricted-egress guest and the rebind?

## 11. Relation to existing designs

- [Post-Pause recovery](checkpoint-post-pause-recovery.md) (#791): an upload starts only after
  an accepted suspend result. A `suspend_recovery_required` checkpoint is never uploadable.
- [Damaged recovery](checkpoint-damaged-recovery.md) (CKP-10): a DCM or artifact integrity
  failure on the target is a held import, disposed by the import abort. The source's copy and the
  durable copy are unchanged. Cold recovery from a durable copy's disks is a possible later
  extension. It is not in this design.
- [Multi-generation reboot contract](multi-generation-reboot-contract.md): cross-node recovery
  stays its non-goal. Lineage on T starts at the import (§5.4).
- [Reboot inventory, remaining families](reboot-inventory-remaining-families.md) (CKP-06): new
  families get typed refusals first, then adapters (S8).
- [Failed-installation teardown](failed-installation-teardown.md) (CKP-02): it must bind the new
  families (§5.4).
- [Node service upgrade](node-service-upgrade.md) (INS-01): class (iv) host-stack upgrades
  (`docs/design/node-service-upgrade.md:490`) gain a third way out for suspended checkpoints:
  move them to a qualified same-class node before the upgrade (plan §13).
- [Publication credential holders](publication-credential-holders.md) (SNP-06/SNP-13): the
  export and import nodes are credential holders. A revoked S's credential must be rotated
  (`internal/enrollment/store.go:442-443`).
