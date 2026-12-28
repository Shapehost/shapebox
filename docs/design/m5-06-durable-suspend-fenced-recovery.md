# Durable suspend, then fenced recovery on a same-class host (design, M5-06)

**Production design proposed.** The [offline prototype](../reports/checkpoint-publication-2026-12-14.md)
covers parts of S1–S3 with synthetic inputs. It cannot export a guest, fence a source or launch
a restore. **Remote suspend is off.** On 14 December 2026 the owner required encryption before
any real guest memory upload. Each deployment must use its own external key manager,
separate from object storage (§2.5, Q3 and Q4). Implementation and verification remain open.

Base: `codex/network-retention-integration` at `b70c904d` (#831 merged), re-checked at `4e7d8ff5`
and again at `7d61354a` for the second revision. Every `path:line` citation is against
`7d61354a`, and every citation added by the rv842b review against `4f24e6c7`. On 2026-12-06 its `path:line` citations were re-mapped to `cfa584ab` (`scripts/ci/doc_citations.py`: lines that only moved through git history, the rest by hand); a citation written `path:N` at `<commit>` keeps that commit.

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
  host ID and host boot ID included (`internal/hostruntime/checkpoint_backend_linux.go:446-449`;
  the claim repeats it at `internal/checkpoint/ownership.go:280`);
- the CP resumes only on the machine's current node (`internal/machines/checkpoint_resume.go:146`);
- publications carry disks only, and "neither label establishes remote durability"
  (`internal/machines/publication.go:20`, `internal/snapshotexport/manifest.go:29-38`);
- the drill catalog records that "No BMC/STONITH fencing integration exists; fencing evidence is
  operator-supplied" (`internal/resiliencedrill/catalog.go:141`).

This design proposes four additions. None changes the format of an existing record, no machine
ever changes node, and the local checkpoint format is untouched.

1. **Durable checkpoint upload (§2).** After a suspend is complete, the source node exports the
   four committed artifacts (root, data, memory, state) through the helper, uploads them as
   immutable, read-back-verified objects under a per-checkpoint prefix, and publishes a
   **durable checkpoint manifest** (DCM) last. The CP pins the DCM digest and only then reports
   `durable`. This reuses the M4 engine's write-once, manifest-last pattern
   (`internal/snapshotpublication/engine.go:71-130`). The source must encrypt guest memory
   before upload (§2.5). Every consumption of a checkpoint that was ever
   uploaded, local or cross-host, first writes a **mandatory off-database consumption marker** to a versioned,
   object-locked bucket (§4.6).
2. **A same-class definition (§3).** The class is the manifest's compatibility tuple without the
   two host-instance fields (`HostID`, `HostBootID`), plus the template artifacts and resources it
   already binds, plus a **KVM platform** component that `/proc/cpuinfo` and the kernel string
   miss: KVM's supported CPUID and MSRs, the KVM module parameters, the TSC frequency and the
   clock source. A target qualifies for a checkpoint only when (a) its helper's own observation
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
   typed reason. An object-store lease is rejected as a fence, because it cannot stop a VMM. A
   write-once object is kept, but in another role: the mandatory consumption marker (§4.6). Its
   bucket preconditions are **HUMAN** (Q8).
4. **A cross-host restore flow (§5).** It has these steps:
   - fence admission, which moves the source machine M to `transfer_fenced` and puts it behind
     an SQL write fence;
   - restore admission, which creates a **successor machine** M′ on the target and leaves M's
     row on the source. No machine ever changes node: `machines.node_id` stays write-once;
   - a target pull that authenticates the DCM against the CP pin before writing anything;
   - an **imported checkpoint** on the target, with the original manifest bytes unmodified and a
     new import record and ownership version bound to the target boot and to M′;
   - claim and launch through the existing single-use and memory-pin rules, after the
     consumption marker.

   M and K become `transferred`. The source's local copy is collectable only through the
   relinquish receipt, reboot retirement or teardown. After a planned move whose target failed,
   the machine can **return** to the source from the durable copy (§3.2 rule 5).

Slices S0–S9 (§8) separate what one host can prove from what needs a second node. Everything
but S7b and S9 runs on one host: S7a proves the transfer itself through the return path, and S8
proves the reboot inventory the same way. Only S7b, the cross-host canary and failover, needs a
second node. §9 is the LW18 plan. §10 Q1 asks whether a nested lab03 with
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
| `Source.AssignmentEpoch == 1`; resume generation is source + 1; resume node generation must equal the source's | `internal/checkpoint/manifest.go:120`; `internal/checkpoint/ownership.go:72-74` | The ownership record cannot express a different target node. A new ownership version is needed |
| Runtime identities bind `HostBootID == m.Compatibility.HostBootID` | `internal/checkpoint/ownership.go:66-67` | Same |
| `ClaimResume` consumes the checkpoint durably before launch and compares compatibility exactly | `internal/checkpoint/ownership.go:278-318` | Reuse the claim discipline; replace only the comparison and the identity rule |
| Collection needs ownership `retired`, which needs the resumed runtime's exit: the memory file stays pinned while it is mapped | `internal/checkpoint/collection.go:56`; `TestOwnershipSingleUseAndMemoryPin` (`internal/checkpoint/ownership_test.go:23`) | The target inherits this unchanged |
| The suspend result carries the source exit proof the CP accepts | `internal/hostruntime/persistent_checkpoint.go:104-110` | The CP already holds proof that the **suspending** runtime exited. Only later authority on the source is open |
| CP resume admission takes the node from `machines.node_id` and applies the CKP-22 guard first | `internal/machines/checkpoint_resume.go:17-27`, `:146` | Cross-host needs its own admission. Incarnations already record a node per incarnation (`internal/machines/checkpoint_resume.go:275`) |
| CKP-22 guard: the node compares the observed host stack with a sanctioned baseline on every heartbeat; the CP refuses resumes while it is changed or unverified | `internal/hoststack/hoststack.go:1-10`, `:80-88`; `internal/machines/host_stack.go:58-69` | Reused on the target unchanged |
| `machines.node_id` is written once, when the machine row is inserted, and never updated (`internal/machines/admission.go:274`, `internal/machines/publication_restore.go:253`, `internal/machines/snapshot_restore.go:152`). `machine_reservations` has primary key `machine_id` and a **non-deferrable** FK `(machine_id,node_id,project_id) → machines(id,node_id,project_id)` (`migrations/0009_machine_admission.sql:13-14`). `machines` has a deferred FK to its current incarnation (`migrations/0014_machine_incarnations.sql:11`). 32 admission sites read `node_id` before they lock the machine (§5.1) | as cited | A machine cannot move to another node in place. The cross-host restore creates a successor machine instead (§5.1) |

### 1.2 What the M4 path already gives

- **Write-once objects and manifest last.** `Publish` uploads each chunk with `PutIfAbsent`,
  verifies it by exact read-back, publishes the canonical manifest only after both disks verify,
  and reads it back (`internal/snapshotpublication/engine.go:71-130`). The S3 adapter sends
  `If-None-Match: *` with no overwrite fallback (`internal/snapshotstore/s3.go:196-200`). Object
  keys are a closed set of patterns (`internal/snapshotstore/s3.go:156-164`).
- **Pinned restore.** The node authenticates the manifest against the CP pin before it creates
  scratch files (`internal/nodeclient/publication_restore.go:245-253`). The engine restores from
  that single verified read (`internal/snapshotpublication/engine.go:213-216`).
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
  authenticated_same_node_boot_transition` (`internal/hostruntime/reboot_retirement.go:674`;
  `docs/checkpoint-reboot-retirement.md:25`). This is a host fact authenticated by the node
  certificate, not a database row. It proves that old-boot processes are gone. It requires the
  node to come back.
- **Node revocation** sets `nodes.state='Revoked'` (`internal/enrollment/store.go:496`) and
  withdraws publication credential holders. However, "the bucket credential itself stays valid at
  the provider until it is rotated" (`internal/enrollment/store.go:510-511`). Revocation stops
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
  owner gates (`docs/lab-evidence-plan.md:111`, `:122`). LW18 needs H-HOST; its runbook is drafted
  but not drilled (`docs/runbooks/lw18-two-host-lab.md:3`, `docs/lab-evidence-plan.md:194`).
- The 23 Nov owner answer to D-01 is "VMs only". The brief recommends renting a host only when
  the two-host gates are the last beta blockers (`docs/decisions-brief.md:431`).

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
  It is not a new value of `state`. Durability leaves the 17 states
  (`internal/machines/observability.go:291`) and every transition rule as they are. The only new
  checkpoint states are the cross-host restore's `transfer_fenced` and terminal `transferred`
  (§5.1). S7a adds them to `CheckpointStates` and to the node maintenance plan's terminal set
  (`internal/machines/node_maintenance.go:259`), so that a `transferred` K does not count as an
  active checkpoint on S.
- Two admission forms are proposed:
  - `shapebox user suspend --durable`, which admits the upload as the suspend's follow-up;
  - `shapebox user checkpoint make-durable`, for an existing suspended checkpoint.

  Whether durable is the default is **HUMAN** (Q6).
- A local resume admitted while an upload runs cancels the upload. The checkpoint is about to be
  consumed. Uploaded objects become remote debt for collection (§2.6). The upload itself never
  blocks a local resume, but the mandatory consumption marker does while the object store is
  unreachable: once durability has left `local_only`, a local resume waits for the marker
  (§4.6, Q8).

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
  `internal/checkpoint/store.go:519`);
- `begin` writes an **export reference** beside the provenance record in the store root.
  The [local hold tests](../reports/checkpoint-export-hold-2026-12-14.md) keep the sealed
  directory at five entries so the reference cannot be mistaken for damage. Collection,
  integrity recovery and disposal refuse while it exists. Control-plane accounting still
  needs the new hold kind `checkpoint_export`,
  beside `HoldKinds` (`internal/machines/observability.go:308`);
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
projects/<project>/checkpoints/<checkpoint-id>/consumed.json          (mandatory consumption marker, §4.6)
```

Each is a new closed key pattern in `objectLimit` (`internal/snapshotstore/s3.go:156-164`). The
choice of prefix is deliberate:

- **No cross-checkpoint deduplication.** Memory chunks do not join the shared
  `chunks/raw/<digest>` namespace (`internal/snapshotpublication/engine.go:62`). The deciding
  reasons:
  - a consumed checkpoint must be deletable at once (§2.6), without reference counting against
    other owners;
  - per-checkpoint encryption keys (§2.5) make ciphertext digests differ. Object names use
    ciphertext digests to avoid revealing equal plaintext chunks across checkpoints.

  Disks follow the same collection rule. Deduplication of disk chunks against disk publications is a later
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
- `protection`: a required encryption envelope for real memory (§2.5). Only synthetic
  fixtures may use `none`;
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
  `RestorePinnedToScratch` does (`internal/snapshotpublication/engine.go:213-216`).
- The target re-verifies the local manifest bytes against `local_manifest_sha256`, decodes them
  with the strict decoder, and checks that the decoded manifest equals the CP's stored manifest.

### 2.5 Encryption and key custody

**Owner decision, 14 December 2026 (D-05, Q3).** Keep remote suspend disabled until key
management is ready. Encrypt real guest memory on the source before the first upload,
including in a lab or canary. The [beta trust statement](../operator/snapshot-storage-trust-statement.md)
for disk publications cannot authorize a plaintext memory upload. An operator acknowledgement,
transport encryption, bucket encryption or a narrower storage credential cannot waive this rule.

Guest memory can contain tenant passwords, tokens and decrypted files. In the
[revocation test](../reports/s27-local-resume-2026-12-14.md), a disposable MinIO credential
still allowed a write after control-plane revocation withdrew the node's holder record.
An existing storage credential must give its holder no access to the decryption keys.

**Owner decision, 14 December 2026 (Q4).** Each deployment chooses its own external
key manager, separate from object storage. The deployment controls the wrapping keys.
Access to a bucket cannot confer permission to release a key. No provider is prescribed.

**Proposed implementation and checks.** The offline engine uses synthetic bytes. Its unencrypted
format is ineligible for real checkpoints. Before connecting any source export to a backend:

- Define and review an authenticated format (candidate `aead-v1`) with a random data key
  per checkpoint, a unique nonce for each encryption under that key and authenticated
  project, checkpoint, role, chunk index and length. Pin ciphertext digests, verify each
  chunk before using its plaintext and check the reconstructed artifact against the local pin.
- Keep wrapping keys in the deployment's external key manager. Specify how the source
  obtains a data key and how a separately authorized target recovers it. Store only a
  wrapped data key and its key version with the ciphertext. Test that a storage credential
  alone cannot unwrap it and a revoked node cannot obtain a fresh key grant. Revocation
  cannot erase a key or plaintext already held by a node.
- Demonstrate rotation and recovery of a retained checkpoint after restoring the control
  plane. Document how the deployment backs up or recovers the wrapping keys. Use
  synthetic fixtures and record outcomes without recording key material.
- Require the source to refuse admission before uploading memory if key management is
  missing or unavailable. Refuse missing, plaintext or unsupported protection on import.
  Exercise failed key retrieval, retries, rotation and tampering with synthetic inputs first.
  A failure must never fall back to plaintext.

The [synthetic chunk and key experiments](../reports/checkpoint-publication-2026-12-14.md#synthetic-encryption-and-key-recovery) exercise a subset offline. No production key service, export or import is enabled.

**Full encrypted chunks exceed the current transport limit.** The
[synthetic boundary check](../../internal/checkpointpublication/protected_retry_test.go)
uses the same 8,388,608-byte memory extent as the scanner. AES-GCM adds
a 12-byte random nonce and a 16-byte tag, yielding 8,388,636 bytes.
The [checkpoint object limit](../../internal/checkpointpublication/keys.go)
is 8,388,608 bytes. With this encoding, 8,388,580 plaintext bytes fill
that limit exactly. The [integration adapter test](../../internal/checkpointpublication/s3_contract_integration_test.go)
confirms refusal of the full encrypted extent before reading its body
or requesting credentials. The 4 KiB retry exercise cannot establish
full-size transfer. Keep remote suspend disabled pending a reviewed
protected format that accounts for ciphertext size in chunk boundaries,
storage limits and reservations, and the separate deployment key manager.
Never truncate the ciphertext or fall back to plaintext.

A [16 December experiment](../reports/checkpoint-readiness-2026-12-16.md#full-encrypted-extents-with-a-separate-nonce-and-tag)
moved nonce and tag bytes into a protected index for synthetic data.
It preserved the object limit on loopback storage. The production format
and key management decision remain unchanged.

### 2.6 Interrupted upload and retention

**Proposed encrypted retry rule.** A scan of unchanged plaintext cannot
reproduce a randomly encrypted object. Before the first PUT, retain the
exact ciphertext and an independently trusted record binding its digest
and authenticated context to this upload. For a retry, authorize key
access again, authenticate the staged bytes and reuse them unchanged.
No new encryption or nonce allocation occurs on that path. Never send
plaintext, reseal a chunk as a retry or accept a digest supplied solely
by the store. If staging, binding or key access is missing, refuse before
accessing the store for this retry. Account for any earlier writes as
unresolved until reconciled. The same constraint applies to the sealed
index. Recovery from permanent staging loss and the per-key nonce budget
remain open. The [single-object exercise](../reports/checkpoint-publication-2026-12-14.md#encrypted-object-retry-on-15-december)
uses only synthetic input.

| Interruption | State left | Next step |
| --- | --- | --- |
| Node or helper crash before any object | export reference may exist | the node retries `begin` with a fresh grant; `begin` is idempotent on the same operation |
| Crash during chunk upload | some immutable chunks; no DCM | a retry rechecks the input and uses the original staged bytes for encrypted objects. `PutIfAbsent` plus read-back makes each chunk idempotent, and an ambiguous PUT is resolved by read-back (`internal/snapshotpublication/engine.go:100-105`) |
| DCM PUT ambiguous | DCM present or absent | lookup by key: exact canonical bytes mean success; different bytes mean `ErrConflict`, and the CP marks `upload_failed` (never `durable`) |
| CP completion lost | DCM present, CP `uploading` | the node re-posts the same completion. The CP accepts identical bytes and refuses others |
| Local resume admitted mid-upload | upload cancelled | the node writes the consumption marker before the claim (§4.6). The CP marks `upload_failed` with reason `consumed`. The objects other than the marker become remote debt |
| Object store unavailable | `uploading` | bounded retries, then `upload_failed`. The checkpoint stays resumable on S only (plan §13, `firecracker-orchestrator-implementation-plan.md:425`), and that local resume still needs the marker (§4.6), so it waits until the store is back (Q8) |

**Collection of remote objects** reuses the M4-04 retention machinery: tombstone, grace, and an
owned-only sweep with the manifest deleted **last** and absence checked by read-back
(`internal/machines/publication_retention.go:103-106`). The rules:

- `upload_failed` objects are collected after the grace period;
- a `durable` copy is retained while it is the machine's current suspended checkpoint, or while
  K is `transfer_fenced` (§5.1);
- once the checkpoint is consumed by any resume, local or cross-host, its durable copy is
  tombstoned **immediately**, except the consumption marker (§4.6), which is never deleted by
  collection. For a cross-host consumption, "consumed" here means the CP holds T's claim result,
  not only its marker report (§5.1). Only the grace period delays it. A consumed full checkpoint is a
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
| `KernelSHA256`, `RootFSSHA256`, `DataDiskSHA256`, `InitrdSHA256` (the guest kernel and guest agent live here) | `Source` | equal to an artifact policy the target is qualified for, as in `checkpointLaunchEligible` (`internal/machines/checkpoint_resume.go:32-51`) |
| `ProfileSHA256`, `RuntimeProfileSHA256` / `Resources` | `Source` | the target is qualified for this exact profile (`qualifiedRuntimeProfile`, `internal/machines/checkpoint_resume.go:44`) |
| `NetworkMode` | `Source` | v1: `isolated_no_nic` only; `restricted_ipv4_egress` from S9 (§8) |
| **KVM platform** (below): KVM supported CPUID, KVM MSR lists and feature MSR values, KVM module parameters, TSC frequency and scaling, clock source, `address sizes` and `bugs` | helper observation, recorded by the CP at suspend (below) | equal |

Excluded: `HostID` and `HostBootID`. These are the instance, not the class. Host ID is the
machine-ID digest (`internal/hostruntime/checkpoint_backend_linux.go:80`).

**What `/proc/cpuinfo` and the kernel string miss.** The restore is a Firecracker
`/snapshot/load` of the saved vCPU state, with no CPU template and no custom CPU configuration.
The load request carries only:

- the memory and state paths;
- the clock flag;
- the vsock and network overrides.

(`internal/vmm/firecracker/client.go:257-282`, called at
`internal/hostruntime/checkpoint_backend_linux.go:674`.) The machine configuration has only the
vCPU count, the memory size and SMT (`internal/vmm/firecracker/client.go:140-144`). So the
saved state carries the CPUID leaves, MSR values and TSC frequency that KVM exposed on S, and
KVM on T must accept them as they are.

A mismatch found only at load time is found **after** the claim, so K is already consumed
(§5.3). The class must therefore predict the load. Today's tuple misses four inputs:

- `cpuIdentity` keeps only vendor, family, model, stepping, model name, microcode and flags
  (`internal/hostruntime/generation_linux.go:49`). It drops every other line, including
  `address sizes` and `bugs`;
- the kernel string is only the release and the version (`internal/hostruntime/checkpoint_backend_linux.go:80`);
- KVM module parameters and firmware settings change what KVM exposes without changing either;
- nothing observes the TSC.

The class therefore adds a **KVM platform** component. The helper observes it as root. No
collector exists today: the tree reads none of these values, and the node reports only that
`/dev/kvm` is present (`internal/nodeclient/client.go:869`). S2 writes the collector
(`KVM_CREATE_VM` and one scratch vCPU for `KVM_GET_TSC_KHZ`, closed again before it returns).

| Sub-component | Observation | Why |
| --- | --- | --- |
| `kvm_supported_cpuid_sha256` | `KVM_GET_SUPPORTED_CPUID` on `/dev/kvm`, entries sorted by function and index | the CPUID KVM can expose. Module parameters (for example `kvm_amd.nested`, `kvm_amd.avic`, `kvm.enable_pmu`) and firmware settings change it without changing `/proc/cpuinfo` |
| `kvm_msrs_sha256` | `KVM_GET_MSR_INDEX_LIST`, `KVM_GET_MSR_FEATURE_INDEX_LIST`, and the feature MSR values read with `KVM_GET_MSRS` on the system descriptor | the restore sets every saved MSR. A target KVM that lacks one refuses the load. One that reports another feature value changes what the guest sees |
| `kvm_params_sha256` | every file under `/sys/module/kvm/parameters` and under `/sys/module/kvm_amd/parameters` or `/sys/module/kvm_intel/parameters`, as name and value, sorted. A closed list of runtime tunables that change neither CPUID, MSRs nor the TSC is excluded: the halt-polling tunables `halt_poll_ns`, `halt_poll_ns_grow`, `halt_poll_ns_grow_start`, `halt_poll_ns_shrink`, and the NX huge-page recovery tunables `nx_huge_pages_recovery_ratio` and `nx_huge_pages_recovery_period_ms`. Otherwise an administrator's tuning would flap the digest | catches parameters whose effect the two lists above do not show, for example `ignore_msrs` and `tsc_tolerance_ppm` |
| `tsc_khz`, `tsc_scaling` | `KVM_GET_TSC_KHZ` on a scratch vCPU; `KVM_CAP_TSC_CONTROL` | the saved state carries the source TSC frequency. On another frequency, the restore depends on KVM TSC scaling and on `kvm.tsc_tolerance_ppm`. Two hosts of one SKU can calibrate a few kHz apart. v1 requires an equal `tsc_khz` and refuses `class_tsc_mismatch` otherwise |
| `clocksource` | `/sys/devices/system/clocksource/clocksource0/current_clocksource` | a nested node runs on `kvm-clock`, bare metal on `tsc` |
| `address_sizes`, `bugs` | the `address sizes` and `bugs` lines of `/proc/cpuinfo`, per processor | firmware memory encryption (for example AMD SME) lowers the physical address width. `bugs` follows microcode and kernel mitigations |

**Where the source's value comes from.** The local manifest cannot carry this component (§1.1),
and the suspend result bytes are frozen (§7.2). So:

- the node reports the component's digest in a new optional heartbeat key,
  `kvm_platform_sha256`;
- when the CP accepts a suspend result, it copies the value from the node's current report into
  K's row (a CP-only column);
- export `begin` (§2.2) refuses unless S's helper observes the same digest then
  (`class_platform_changed`);
- the DCM's `class` carries the full component, not only its digest, so a tuple diff can name
  the field.

A checkpoint suspended before its node reported the key stays `local_only`
(`class_platform_unknown`). A change and a change back between two heartbeats are not seen.
Reloading KVM modules needs host root, which is out of scope (§6.1). §9 step 1 prints the
component-by-component diff of both nodes, KVM platform included, and stops before the canary
on any difference.

v1 is deliberately as strict as same-host resume, except for instance identity. Plan §10 says "A
CPU template alone is not a universal portability guarantee"
(`firecracker-orchestrator-implementation-plan.md:308`). Relaxing the kernel to an equal release
with a different build string, the CPU to a Firecracker CPU template plus a flag superset, or the
TSC to scaling within tolerance, is a later, measured change (Q9).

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
   (`internal/hostruntime/checkpoint_backend_linux.go:446-449`).
2. **Class qualified for cross-host.** An administrator has recorded a **class qualification** for
   the class digest: a passing canary cross-host restore between two named nodes of the pool, with
   its receipts (§8 S7b). The command is `shapebox node checkpoint-class qualify --class … --evidence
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
   (`internal/machines/checkpoint_resume.go:32-51`).
5. **Not the source, except a return.** `T != S`, and T's machine-ID digest differs from K's
   `HostID`. Two node identities on one machine ID refuse with `target_is_source_host`, because
   a re-enrolled source is still the source.

   **The return.** T = S (the same node identity and the same machine-ID digest) is allowed in
   one case only, when all of these hold:
   - the case is C1. A return never follows C2 or C3;
   - S's copy of K was relinquished (E3), and the typed collection of that relinquished copy has
     an accepted receipt, so S's store no longer holds K;
   - K is not consumed, and no transfer attempt for K is live (§5.1);
   - an administrator has re-qualified S after that collection
     (`shapebox node checkpoint-target requalify --node S --checkpoint K`, audited). The command
     records a fresh helper observation and rechecks rules 1, 3, 4 and 6.

   Rule 2 is waived for a return. The class qualification proves that a checkpoint loads on
   **another** host, and a return loads it on the host that made it, under a class digest that
   rule 1 has just rechecked. A return creates a successor machine on S, exactly as for any
   other target, and goes through every import check (§5.2). §5.1 explains why this is the
   recovery for a planned move whose target failed. It is also the one-host path of S7a and S8
   (§8).
6. **Capability.** T advertises `checkpoint_import: 1` in its heartbeat capabilities (the map at
   `internal/nodeclient/client.go:868-897`).

The CP shows the eligible targets per suspended durable checkpoint in `shapebox user checkpoint` and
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

The CP then stops issuing any authority for the machine to S. Here **authority** means any
command or grant that can launch, resume or restore a runtime, or change K's ownership other
than towards `relinquished` or collected. §5.1 shows how the successor-machine transfer enforces
this in SQL. The only commands S still receives for M are destruction-only: the C1 relinquish,
the typed collection of a relinquished or old-boot copy, and the deletion of M. Each one refuses
a claimable copy. Part A is what plan §13 calls "an assignment epoch". Alone it is **not** fencing (`docs/implementation-tracker.md:496`), so it never
admits a restore by itself.

**Part B: execution evidence (one of E1–E3).**

| Kind | What it proves | Who produces it | Valid when |
| --- | --- | --- | --- |
| **E1 out-of-band power-off** | S's machine is off, so no VMM of any boot runs | an administrator attests evidence from the hypervisor, BMC or provider console: target identity, the hypervisor-side UUID, state `shut off`/`powered off`, timestamps. Later, an automated integration (E1-auto, §4.5) | the **fence target binding** (§4.2) exists, is confirmed and matches. Ordering uses **CP time only**: the evidence carries the fence intent's nonce, so it was captured after the intent, which the CP recorded after Part A closed. Attested hypervisor or BMC timestamps are information, never ordering, so clock skew cannot reorder them. The power-off must not preserve memory. For libvirt: the state reason is `destroyed` or `shutdown`, never `saved`; `virsh dominfo` shows no managed save; and the domain has no snapshot with memory state. A saved or memory-snapshotted domain can come back on its old boot with its VMMs, so it is refused (`fence_power_state_preserved`). No heartbeat from S's old boot is accepted after the intent (§4.3). S stays off until the restore is admitted, or returns only with a new boot (then E2 also holds) |
| **E2 authenticated boot change** | every process of S's old boot is dead | S's node agent, authenticated by its node certificate, reports a boot ID different from K's `HostBootID` and from the last accepted generation. This is the existing reboot basis (`internal/hostruntime/reboot_retirement.go:674`) | the report is accepted **after the fence intent**, and its boot ID has never been reported by S before, so an older report cannot be replayed. S is **not** revoked at report time (its certificate must still authenticate), or the report is a re-enrolment that binds the same machine-ID digest. For C2 with E2, R1 therefore records the revocation **after** it accepts E2. After a reboot, S cannot resume K: the old boot ID refuses every claim (`internal/checkpoint/ownership.go:280`), and old-boot RAM restore is a non-goal of the reboot contract (`docs/design/multi-generation-reboot-contract.md:353`) |
| **E3 relinquish receipt** (planned move) | S's helper has made K's local copy unclaimable and found no runtime of K | S's helper, under the checkpoint owner lock: it writes a durable ownership phase `relinquished` (a new phase that `ClaimResume` refuses), lists the absence of any resume claim, and returns a receipt bound to K's manifest pin, the DCM pin, the **relinquish operation** that R1 created, and S's current generation. No transfer attempt exists yet, so the receipt cannot bind one. Each attempt binds the source fence, and the source fence binds the receipt | the receipt validates against K and against the fence row's relinquish operation. The ownership record before relinquish was `source_exited` with no `Resume`. S is reachable, so this is the cooperative path. Part A's revocation is replaced by this receipt. Relinquish is one-way and per checkpoint: a later transfer to another target T′ cites the same receipt, and so does a return to S (§3.2 rule 5) |

E3 is the "host-level kill receipt" of the brief, made precise. There is nothing left to kill,
because the source runtime exit is already proven. What the receipt removes is the **ability to
claim**. If a resume claim exists on S, E3 is refused and the case is ambiguous (§4.4).

### 4.2 Fence target binding (before any failure)

E1 is only as good as the link between "this domain or server is off" and "node S is off". An
operator who powers off the wrong machine and attests must be caught. So:

- When a node is enrolled or later, an administrator records a **fence target** for it:
  `shapebox node fence-target set --node S --kind libvirt|bmc|provider --target <opaque id>`. This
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
  checkpoint that already has a transfer attempt.

A contradicted fence is never repaired in place. The operator records a new fence intent with new
evidence after investigating. The old record stays as history.

**After admission.** A tripwire cannot stop T once the restore is admitted. An old-boot
observation from S after admission, for example a node VM reverted to a hypervisor snapshot,
marks the transfer attempt `contradicted_after_admission` and raises an operator incident. It
never moves the machine back. Reverting a node VM is a hypervisor-administrator act, out of scope as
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
  effects, and S's bucket credential outlives revocation (`internal/enrollment/store.go:510-511`).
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

### 4.6 Off-database consumption marker (mandatory)

**Why it is mandatory.** On one host, single use is enforced by that host's store
(`resume_claimed`, `internal/checkpoint/ownership.go:278-318`), whatever the CP database says.
Once a DCM exists, K can also be claimed in **another** store: a target's fresh import. A CP
database restored from an older backup (OPS-03) can forget that K was consumed, and then admit:

- a failover restore of K after K was resumed locally on S;
- or a second cross-host restore of K after the first one ran.

Either is rollback (plan §10). C1 keeps S's store guarantee, because relinquish is refused when
a claim exists. C2 and C3 import into a fresh store and would rely on the CP database alone.

The marker is therefore **mandatory** for every consumption of a checkpoint whose durability
has ever left `local_only` (`uploading`, `durable` or `upload_failed`):

- every cross-host claim, in C1, C2 and C3;
- every **local** resume of such a K. Otherwise a later failover would not know about the
  resume. This includes `uploading`: a CP restored from a backup taken mid-upload could accept
  the node's re-posted completion (§2.6) after K was resumed, and only the marker would show
  the resume.

A checkpoint that never left `local_only` needs no marker, because no DCM of it exists and no
other store can ever import it.

**Where it lives.** At `projects/<project>/checkpoints/<checkpoint-id>/consumed.json`, in the
bucket that holds the DCM. It is canonical JSON with unknown fields refused, at most 4 KiB:

- `checkpoint_id` and `durable_manifest_sha256`;
- `consumer`: the machine ID, the node ID, and the kind (`local_resume`, or `cross_host` with
  the transfer attempt ID);
- the time, as information only.

The consumer names a machine and a node, not a single operation. So the existing retry rules on
that machine and node (`resume_retryable`) still work under one marker.

**Bucket preconditions.** These are checked when the backend is configured and at every durable
admission, which refuses with `durable_bucket_unprotected` otherwise. So a failover never meets
an unprotected bucket.

- Versioning is enabled, and object lock is enabled with a default retention, as the SEC-04
  check reports them (`docs/operator/bucket-protection.md:80`, `:89-92`).
- The marker PUT also sets its own retention: COMPLIANCE mode, retained at least as long as the
  CP backup retention (D-06) plus the tombstone grace. A marker must outlive every CP backup
  older than itself. The check compares the **marker's** retention with D-06, not the bucket
  default: object lock's default retention applies to every object of the bucket, chunks
  included (`docs/operator/bucket-protection.md:89-92`), so a long default would keep every
  tombstoned memory chunk too (below).
- The node credential adds `s3:ListBucketVersions`, `s3:GetObjectVersion` and
  `s3:PutObjectRetention` (needed to set a per-object retention on the marker PUT) to today's
  set, and still lacks `s3:DeleteObjectVersion` (`docs/operator/bucket-protection.md:118-123`).

**Deletion is logical on this bucket.** On a versioned bucket, collection's DELETE without a
version ID only adds a delete marker (`docs/operator/bucket-protection.md:118-123`). A
caller with `s3:GetObjectVersion` can still retrieve a tombstoned chunk's ciphertext until
retention ends and the lifecycle rule expires it. Account for that period in key custody
(Q4) and retention (Q7). The default retention should stay as short as SEC-04 allows.
Only the marker needs the long one.

**How it is written and checked.** The node agent does both, not the helper: the helper never
holds bucket credentials (§2.2). The CP signs the claim grant (cross-host) or the resume grant
(local) first. Then, before the helper's claim, the node:

1. PUTs the marker with `If-None-Match: *` (`internal/snapshotstore/s3.go:196-200`);
2. whatever the PUT returned (created, 412 or ambiguous), lists the key's versions and reads the
   **oldest** version that is not a delete marker, by its version ID;
3. goes on to the claim if that version names this consumer. If it names another consumer, the
   node refuses with `checkpoint_consumed_remote`. If no version exists, it retries from step 1,
   bounded.

The oldest version decides, not the current one. On a versioned bucket a DELETE without a
version ID only adds a delete marker (`docs/operator/bucket-protection.md:119-121`), and a
conditional PUT can then succeed over it. A credential holder who hides the first marker that
way and writes a second one still loses to the oldest version, and object lock keeps that
version. The node sends the marker's version ID and digest with the claim or resume result, and
the CP records them.

**Failure modes.**

| Failure | Result |
| --- | --- |
| Object store unreachable, or the version listing refused | no claim: `consumption_marker_unavailable`, retried. A local resume of a durable K waits too. That is the cost of this rule (Q8) |
| PUT ambiguous | resolved by step 2 |
| The oldest version names another consumer | no claim. The CP marks K consumed and raises the incident `cp_rollback_suspected`. Nothing is launched |
| Marker written, node crashes before the claim | the retry finds its own marker and claims. Until then K is consumed for every other consumer. A crash here can strand K (§7.1) but never run it twice |
| Versioning or object lock turned off later | the SEC-04 metrics report it. The CP refuses new durable admissions and every consumption of a durable K (`durable_bucket_unprotected`) until it is back |
| Marker retention shorter than the CP backup retention plus the grace | refused at durable admission (`durable_bucket_unprotected`). The CP compares the marker retention it will request with the configured D-06 retention |
| A bucket administrator who can bypass the lock, or the provider | out of scope, as SEC-04 states for bucket administrators ([register row](../security/findings-register.md#sec-04)) |
| A node too old to write markers | a K whose durability left `local_only` is never resumed or claimed on a node without the capability `checkpoint_consumption_marker: 1` (§7.2). Upload admission already requires that capability on the source |
| A root-compromised consumer node skips the marker | out of scope, like every host-root threat (§6.1) |

Collection (§2.6) never deletes the marker. It deletes every other object of the prefix, and the
marker's versions expire only through the lifecycle rule, after their retention.

## 5. Cross-host restore flow

### 5.1 CP admission

**The transfer: a successor machine, not a node move.** A machine never changes node. The
cross-host restore of source machine M (on S) creates a **successor machine** M′ on the target T.
M′ is linked to M and to K, and M ends in a terminal state. The options considered:

| Option | What it costs against today's schema | Verdict |
| --- | --- | --- |
| **(a) Successor machine.** A new `machines` row M′ on T with its own reservation, incarnation and operation. M's row stays on S, is fenced at R1 and becomes terminal | Migration 0102 enforces write-once `machines.node_id` for ordinary updates. All 32 unlocked readers (below) retain the original placement across a concurrent update. Managed publication restore already creates a fresh machine on a new node this way (`docs/publication-managed-restore.md:9`). **Cost:** the moved machine has a new machine ID, which tenants see (Q11). The CP-side resume records of the move are new tables, because `machine_checkpoints.id` is the checkpoint ID and K's row stays M's | **chosen** |
| **(b) Node move in place.** Fence M into a state every reader refuses, then in one transaction re-key the reservation and the FKs and update `machines.node_id` | `machine_reservations` gains primary key `(machine_id,node_id)`, and its FK `(machine_id,node_id,project_id) → machines(id,node_id,project_id)` (`migrations/0009_machine_admission.sql:14`) must become deferrable or be re-pointed. The FK from `machines` to its current incarnation (`migrations/0014_machine_incarnations.sql:11`) and `machine_checkpoints.node_id` follow. All 32 unlocked readers, the four locked readers and the join readers, plus 67 `machine_reservations` references in 44 files, must re-read under the machine lock. So must the reboot registration's per-node reservation scan (`internal/machines/reboot_ownership.go:107`). The runtime-inventory view joins `nodes` on `m.node_id` (`migrations/0014_machine_incarnations.sql:28`). Every future reader would have to know that `node_id` can change | rejected: a large, permanent audit surface for a rare operation, and one missed reader is an authority leak |
| **(c) A placement row.** Readers go through a `machine_placements` row instead of `machines.node_id` | The same reader and FK audit as (b), plus a join on every hot path. `machine_incarnations` already records a node per incarnation (`migrations/0014_machine_incarnations.sql:7`), but `machines` binds its current incarnation **with** the node in the FK, so this is (b) under another name | rejected |

The successor design relies on three properties.

- A placement read for M stays valid across ordinary machine updates.
- R1 must fence writes in SQL and separately refuse grants on read and replay paths in Go
  ([grant review](../reports/checkpoint-transfer-grants-2026-12-14.md)).
- M′ is an ordinary machine on T, so every existing path acts on T for it.

**Schema.** [Migration 0102](../../migrations/0102_machine_node_write_once.sql)
enforces placement on updates targeting `node_id`. The [placement test](../../migrations/machine_node_write_once_integration_test.go)
covers a fresh database and upgrade from schema 101. The [report](../reports/checkpoint-machine-placement-2026-12-14.md)
records the coordinated update that passed every foreign key before the migration.
The remaining transfer schema below is proposed (§7.2).

```sql
-- New values: machines.desired_state and observed_state gain 'transfer_fenced', 'transferred'
-- and 'transfer_aborted' (an aborted attempt's successor); machine_checkpoints.state gains
-- 'transfer_fenced' and 'transferred'.

CREATE TABLE machine_transfer_fences (
 machine_id text PRIMARY KEY REFERENCES machines(id),          -- M
 project_id text NOT NULL,
 source_node_id text NOT NULL,                                  -- S
 checkpoint_id text NOT NULL UNIQUE REFERENCES machine_checkpoints(id),   -- K
 source_fence_id text NOT NULL UNIQUE REFERENCES machine_source_fences(id),
 transferred_attempt_id text,                                   -- set once, at the claim
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(machine_id,source_node_id,project_id) REFERENCES machines(id,node_id,project_id)
);
CREATE TABLE machine_transfer_attempts (
 id text PRIMARY KEY,
 source_machine_id text NOT NULL REFERENCES machine_transfer_fences(machine_id),
 checkpoint_id text NOT NULL REFERENCES machine_checkpoints(id),
 successor_machine_id text NOT NULL UNIQUE,                     -- M'
 target_node_id text NOT NULL,                                  -- T
 project_id text NOT NULL,
 kind text NOT NULL CHECK(kind IN ('cross_host','return')),
 local_manifest_sha256 text NOT NULL, durable_manifest_sha256 text NOT NULL,
 command jsonb NOT NULL,                                        -- immutable CrossHostResumeCommand
 state text NOT NULL CHECK(state IN ('admitted','aborting','aborted','claimed','settled')),
 marker_version_id text, marker_sha256 text,                    -- §4.6, set once
 FOREIGN KEY(successor_machine_id,target_node_id,project_id) REFERENCES machines(id,node_id,project_id)
);
CREATE UNIQUE INDEX machine_transfer_one_consumer ON machine_transfer_attempts(checkpoint_id)
 WHERE state IN ('admitted','aborting','claimed','settled');
```

The two composite FKs use the existing `UNIQUE(id,node_id,project_id)` on `machines`
(`migrations/0009_machine_admission.sql:11`). Because `node_id` is write-once, they pin the
following facts in the schema:

- the fence's S is M's own node;
- the attempt's T is M′'s own node.

The partial unique index allows at most one non-aborted attempt per checkpoint, so K has a single
consumer in the CP. In the 0062 lineage resolution, an attempt row resolves to both M and M′, so
a reboot fence of either machine covers it (the transfer fence's own rule for these rows is
below). M′'s reservation is a new `machine_reservations` row keyed by M′, so the
existing reservation FK holds unchanged. Both tables are append-only, with update guards in the
style of 0063. Only the listed columns are set once, and `state` moves only forward.

**The transfer fence (SQL, proposed).** Schema 102 has no transfer trigger. The proposed
`reject_transfer_fenced_machine_write()` runs `BEFORE INSERT OR UPDATE OR DELETE` on
an initial set of 54 tables.

- The 16 tables of 0047 (`migrations/0047_reboot_retirement.sql:69-84`).
- The 24 tables of 0062 (`migrations/0062_reboot_fence_completeness.sql:135-158`).
- The 11 additions in 0064, 0066, 0068 and 0084.
- `checkpoint_damage_fences`, added by [0096](../../migrations/0096_checkpoint_damage_fence.sql).
- `machine_command_receipts` and `machine_reservations`, both explicitly in scope even though
  neither has a reboot fence trigger.

**Schema 101 correction, 14 December 2026.** The original list stopped at 0084 and missed 0096.
The [catalog test](../../migrations/transfer_fence_inventory_integration_test.go) checks the
existing reboot trigger coverage and classifies every current table. The
[inventory report](../reports/checkpoint-transfer-fence-inventory-2026-12-14.md) identifies 25
additional tables with a foreign-key path to a machine, including
`machine_checkpoint_reservations`, idle and wake state, tickets, diagnostics and the reboot
protocol itself. Review their writes and cascade behavior before enabling transfer. A retained
text machine ID in `session_record_tombstones` needs separate review. These candidates have
no implicit exemption. The test does not implement transfer enforcement.

Each proposed trigger must resolve the old and new lineage of its row. Use
`reboot_fence_lineage_machine` (`migrations/0062_reboot_fence_completeness.sql:14`) for
the kinds it understands. Preserve [0084's snapshot lookup and target-only restore
rule](../../migrations/0084_reboot_fence_snapshot_holds.sql). If the machine has a
`machine_transfer_fences` row, the trigger permits only these writes.

- the transfer's own transitions: M from `transfer_fenced` to `transferred`, and K likewise; the
  insert of each `machine_transfer_attempts` row and its forward `state` moves; and the set-once
  columns of `machine_transfer_fences` and `machine_transfer_attempts`;
- the C1 relinquish, and the typed collection of the relinquished copy (§5.3);
- M's source cleanup, which is M's ordinary deletion. The delete admission gains `transferred`
  as an accepted source state, and the trigger allows the deletion only after the fence has a
  `transferred_attempt_id`. Its only target state is `deleted`.

The fence row stays and keeps refusing every other write.

**Lineage of attempt rows.** The 0062 history resolver already resolves every lineage column of
a row (`migrations/0062_reboot_fence_completeness.sql:105-133`). `machine_transfer_attempts`
lists two columns: `source_machine_id` (M) and `successor_machine_id` (M′). The records that hang
off an attempt **after** its insert (the import, marker, claim, lost-ACK, dead-resume and
post-resume collection records of §5.3) list only `successor_machine_id`. So the transfer fence
of M never refuses M′'s own lifecycle on T, and a reboot fence of T (on M′) covers it.

**No reboot retirement of a transfer-fenced M.** The 0047 trigger refuses every later write to
a machine once it has **any** `machine_reboot_retirements` row, apart from the two reboot
transitions (`migrations/0047_reboot_retirement.sql:48-68`). The deleted-owner collection also
requires that no such row exists (`migrations/0086_reboot_deleted_owner_collection.sql:20`). A
reboot retirement of M after R1 would therefore make M → `transferred` at the claim, K →
`transferred` and M's source cleanup impossible forever. A claimed M′ on T would then run with
no CP record of the claim. So:

- reboot retirement admission keeps refusing M while K is `transfer_fenced` or `transferred`.
  Today's busy check already refuses any checkpoint state outside `running`, `suspended` and
  `retired` (`internal/machines/reboot_retirement.go:329`), and S7a pins that with a test. M
  has no runtime on S to retire: the suspend result proved its exit (§4.1);
- R1 refuses a machine that already has a reboot-retirement row (`machine_reboot_fenced`).
  For C2 with E2 the operator records R1 **before** admitting S's reboot retirement of M. Once
  M is reboot-retired, the cross-host restore of K is unavailable, and the old-boot checkpoint
  follows the reboot contract. Whether the 0047 exception should instead gain a
  `reboot_fenced` → `transfer_fenced` transition is left to S7a's review. It is a migration
  change to a fence, not a default.

Like the 0047 function, it first takes `FOR SHARE` on the machine row
(`migrations/0047_reboot_retirement.sql:55`). So a writer that raced R1 either commits first, in
which case R1's Part A recheck sees its row and refuses, or it waits and is then refused. The
catalog test checks classification now. The [schema 102 writer matrix](../reports/checkpoint-transfer-writers-2026-12-14.md)
covers the 54 initial tables and 26 additional candidates. Nine combinations of table and
write operation in the initial set fall outside the reboot trigger masks. Include the four
dynamic session deletes and restore-time preview session revocation in the review.
The [disposable PostgreSQL rehearsal](../reports/checkpoint-transfer-events-2026-12-14.md)
exercises the nine event combinations with a test-only hold. A mixed maintenance batch
rolls back when one parent is held. A [bounded selection rehearsal](../reports/checkpoint-transfer-prune-2026-12-14.md)
advances past held records and rechecks the hold at deletion. Decide how to preserve
progress across restarts and review lock ordering. S7a still needs the transfer policy and tests of the
production trigger on each classified write path.

**The 32 unlocked `node_id` readers.** Each site reads
`SELECT node_id FROM machines WHERE id=$1 AND project_id=$2` before taking the
machine row lock. Several are shared helpers. The [reader test](../../internal/machines/transfer_placement_readers_test.go)
compares this list with production SQL literals. It cannot prove lock order
or refusal. Cover the invoking routes, including idle suspend and wake,
in the PostgreSQL matrix.

After R1, require a typed refusal under lock for both `transfer_fenced` and
`transferred`. Exercise the SQL fence independently for a racing writer.
For damage recovery, verify placement and the suspended, damaged state
again under the machine lock after locking node capacity. Include candidate
selection, reservation retries that return from stored history, pending
delivery and authorization in the transfer matrix.
Each case must leave all rows unchanged and sign no grant. Include retries
that might return from idempotency lookup before reaching the placement read.

- `internal/machines/checkpoint.go` in `suspendTx`
- `internal/machines/checkpoint_cleanup.go` in `DeleteCheckpointMachine`
- `internal/machines/checkpoint_cold.go` in `ColdRecoverCheckpoint`
- `internal/machines/checkpoint_cold_contained_recovery.go` in `RecoverCheckpointColdContained`
- `internal/machines/checkpoint_cold_disposal.go` in `DisposeCheckpointCold`
- `internal/machines/checkpoint_cold_launch_recovery.go` in `RecoverCheckpointColdLaunch`
- `internal/machines/checkpoint_damage_candidate.go` in `checkpointDamageCandidate`
- `internal/machines/checkpoint_damage_fence.go` in `FenceCheckpointDamage`
- `internal/machines/checkpoint_ordinary_cleanup_repair.go` in `RepairOrdinaryResumeCleanup`
- `internal/machines/checkpoint_ordinary_disposal_repair.go` in `RepairOrdinaryResumeDisposal`
- `internal/machines/checkpoint_ordinary_recovery.go` in `requestOrdinaryResumeRecovery`
- `internal/machines/checkpoint_ordinary_recovery_repair.go` in `RequestOrdinaryResumeRecoveryRepair`
- `internal/machines/checkpoint_ordinary_resume_cleanup.go` in `CleanupOrdinaryResume`
- `internal/machines/checkpoint_ordinary_resume_disposal.go` in `DisposeOrdinaryResume`
- `internal/machines/checkpoint_prelaunch.go` in `AbortCheckpointResume`
- `internal/machines/checkpoint_resume.go` in `resumeTx`
- `internal/machines/checkpoint_resume_disposal.go` in `DisposeCheckpointResume`
- `internal/machines/checkpoint_resume_retirement.go` in `RetireCheckpointResume`
- `internal/machines/checkpoint_suspend_abort.go` in `AbortCheckpointSuspend`
- `internal/machines/checkpoint_suspend_residue_disposal.go` in `DisposeCheckpointSuspendResidue`
- `internal/machines/checkpoint_transition_admission.go` in `admitCheckpointTransitionTx`
- `internal/machines/checkpoint_transition_ambiguous.go` in `requestTransitionAmbiguous`
- `internal/machines/checkpoint_transition_ambiguous_disposal.go` in `requestTransitionAmbiguousDisposal`
- `internal/machines/checkpoint_transition_cancel.go` in `cancelCheckpointTransition`
- `internal/machines/checkpoint_transition_cleanup.go` in `requestTransitionCleanup`
- `internal/machines/checkpoint_transition_disposal.go` in `requestTransitionDisposal`
- `internal/machines/checkpoint_transition_predecessor_disposal.go` in `requestTransitionPredecessorDisposal`
- `internal/machines/checkpoint_transition_terminal.go` in `requestTransitionTerminalRecovery`
- `internal/machines/guest_exec.go` in `execRuntimeDesired`
- `internal/machines/publication_restore_abort.go` in `AbortPublicationRestore`
- `internal/machines/restart.go` in `Start`
- `internal/machines/snapshot.go` in `CreateSnapshot`

Four more readers take the node with the machine row or its reservation, and need no change for
the same reason:

- `internal/machines/exec_retirement.go:168` and `internal/machines/reboot_collection.go:122`
  lock the machine `FOR UPDATE`;
- `internal/machines/reboot_ownership.go:107` and `internal/machines/reboot_cleaned_owner.go:133`
  read the reservation's node.

**The same-host selector and authorizer.** K's row keeps `node_id = S`. Its state is
`transfer_fenced`, then `transferred`, and never `resuming`:

- S's delivery selector lists only `discovering`, `suspending`, `resuming`, `cleaning`,
  `aborting`, `collecting` `resume_retiring` and `suspend_aborting` (`internal/machines/checkpoint_delivery.go:426`),
  so it never serves K to S;
- `AuthorizeResume` refuses any state but `resuming` (`internal/machines/checkpoint_delivery.go:266`);
- `AuthorizeResume` refuses unless M's current operation is the resume and M is desired
  `running` (`:280`). Neither holds for a fenced M.

The cross-host command, grants and results name M′ and T only, through new routes. No row that
any S-side path reads ever names T or M′.

**R1 Fence intent and evidence.** The administrator's command is `shapebox admin checkpoint-fence
--machine M --case planned|failover [--evidence FILE]`, with session step-up. It is one
transaction, with the existing lock order: S's `nodes` row `FOR UPDATE` (only in C2, which
revokes, as revocation does at `internal/enrollment/store.go:468`), then M `FOR UPDATE`, then K
`FOR UPDATE`. It:

- checks K and the case (§4.4);
- checks Part A;
- for C2, records the revocation, or requires that it already exists;
- writes the immutable `machine_source_fences` row: machine, checkpoint, S, the evidence kind,
  the evidence digest (raw evidence is kept in restricted storage and never in the row), the
  fence target binding ID, the CP nonce and the time;
- writes the `machine_transfer_fences` row, and sets M's desired and observed state and K's
  state to `transfer_fenced`;
- emits `checkpoint.source_fence` to the audit chain (SEC-07).

From this commit on, the SQL fence refuses every write that could carry authority for M. For C1
the source fence is pending until the E3 receipt arrives (R2a). E1 evidence must quote the fence
intent's CP-generated nonce (§4.1). R1 does not need the target.

**R2a Planned move.** For C1, R1 also creates a relinquish operation, which the trigger
allowlists. The CP delivers the relinquish command to S (scope `linux_checkpoint_relinquish`),
validates the E3 receipt in its own completion transaction, and completes the fence row. If S
answers that a resume claim exists, the row closes as `refused: source_claim_present`. The
operator then investigates, and M stays fenced. Lifting a refused fence is an explicit
administrator action (`shapebox admin checkpoint-fence cancel`). It is allowed only when the fence
never completed and no attempt exists. It removes the transfer-fence row and restores M's and
K's prior states in one transaction, and it is audited.

**R2 Restore admission** (one attempt). `POST /v1/projects/{p}/machines/{m}/cross-host-resume`
(`shapebox user resume --target-node T`). The idempotency key is scoped as for resume
(`internal/machines/checkpoint_resume.go:97-101`). Who may admit is **HUMAN** Q2. The default is an
administrator for failover and a project writer for a planned move. One transaction, in the
lock order of local resume (`internal/machines/checkpoint_resume.go:142-167`) with T as the
node:

1. lock `project_quotas(P)`, `nodes(T)`, `node_capacities(T)`, `machines(M)`, `machine_checkpoints(K)`
   and `machine_transfer_fences(M)`, each `FOR UPDATE`. S's node row is not locked: R2 changes
   nothing on S, and every writer of M's lineage serializes on M's row;
2. recheck K (durable, `transfer_fenced`, not consumed), the source fence (complete, not
   contradicted), Part A and the absence of a live attempt;
3. check the target rules of §3.2, including the return rule;
4. check quota. M′ replaces M, so the project's machine count is unchanged (`usage` counts
   unreleased reservations, `internal/machines/store.go:122`, minus M's). Compute and disk are
   M′'s, plus import staging. M's disk stays charged until its source cleanup, because those
   bytes still exist on S;
5. insert the operation (`machine.restore.checkpoint_transfer`). Then insert M′ into `machines`:
   - a new ID, M's project and template;
   - `node_id = T`, T's node generation and a fresh assignment;
   - `generation = K.Source.Generation + 1`, and epoch 1;
   - desired `running`, observed `pending`.

   The insert is as `internal/machines/publication_restore.go:253` does, but **without** an
   `operation.requested` outbox event: M′ is never a create. T's ordinary create selector picks
   any machine of T that is desired `running` and observed `pending`, excluding only cold
   recoveries (`internal/machines/delivery.go:182`). Left alone, it would pick M′, then fail
   every command poll of T because `loadCommand` finds no event
   (`internal/machines/delivery.go:65-67`), or, with an event, cold-boot M′ from its template.
   S7a adds `AND NOT EXISTS` over `machine_transfer_attempts` by `successor_machine_id` to that
   selector, beside the cold-recovery exclusion. The claim moves M′ to observed `resuming`;
6. insert M′'s `machine_reservations` row on T. Its FK finds M′ at statement end. Then insert
   M′'s import-staging reservation (`checkpoint_import_reservations`, which joins `usageWhere`,
   `internal/machines/store.go:120`);
7. insert M′'s first `machine_incarnations` row (operation, M′, T, assignment, generation). The
   deferred FK from `machines` to its current incarnation is checked at commit;
8. insert the `machine_transfer_attempts` row (`admitted`) with the immutable command. The
   command binds M, M′, K, S, T, both pins, the source fence digest and the attempt ID. The
   partial unique index refuses a second live attempt.

M stays `transfer_fenced`. The attempt is the CP's single-consumer fact: the import (R3), the
consumption marker (§4.6) and the claim (R4) all bind its ID.

**Attempt end states.**

- **Claimed.** T's claim result, or its marker report, moves the attempt to `claimed`. In the
  same transaction it sets `transferred_attempt_id`, M to `transferred` and K to `transferred`
  (consumed). From then on, M′ is the machine. A failure on T after the claim follows T's resume
  recovery for M′ (§5.3). It never returns to K, which is consumed. K's durable copy is
  tombstoned (§2.6) only once the CP holds T's **claim result**. A marker report alone
  consumes K but keeps the durable copy: if T is then lost before the claim
  (`transfer_marker_stranded`, §7.1), the copy is the only one left, and Q5 decides it.
- **Aborted (before the claim).** `shapebox user resume-abort --attempt …` follows the M4
  import-abort pattern (`docs/publication-managed-restore.md:29-31`): the attempt moves to
  `aborting`, and the CP stops issuing its grants. Then one of these:
  - **T reachable**: T's helper returns an import-abort or sealed-import disposal receipt (§5.4).
  - **T unreachable**: every grant for the attempt has expired, plus the allowed clock skew
    (five seconds, as for ordinary resume recovery,
    `internal/hostruntime/ordinary_resume_recovery.go:9`), and the bucket shows no marker
    version for the attempt (§4.6).

  In both cases the bucket must also show no marker version naming M′. If one exists, K
  already belongs to M′: the abort is refused, and the attempt can only go forward (a re-import
  and claim on T). If T is lost for good, the attempt stays stranded (§7.1).

  When the abort succeeds, M′ moves to the terminal `transfer_aborted` with its reservations
  released, and the attempt is `aborted`. M and K stay `transfer_fenced`, and K stays durable. A
  new attempt can then be admitted to T′, or as a return to S. A marker for the aborted attempt
  may still appear later, written by an unreachable T whose node put it after the check and whose
  claim then failed on the expired grant. The next attempt is then refused with
  `checkpoint_consumed_remote`. That is the fail-closed outcome: K is stranded, but it never runs
  twice.

**A stuck machine after a planned move.** After C1, S's copy is relinquished, so S cannot resume
K locally. If T then fails before the claim and no other eligible target exists, M would have no
way out. The design gives it one: the **return** (§3.2 rule 5). The attempt is aborted, the
relinquished copy on S is collected, an administrator re-qualifies S, and a new attempt of kind
`return` creates a successor M′ on S from the durable copy. This is chosen over a typed terminal
state with the data retained, for three reasons:

- **The risk is no greater than a local resume.** The bytes are those the CP pinned at suspend,
  the class digest is re-observed on S, and S's own copy is gone, so one store holds K.
- **The marker keeps single use.** The marker (§4.6) still enforces one consumption.
- **The guest survives.** A terminal state would lose the guest's RAM state for a failure that
  is not the guest's.

If no target is eligible, including S, M stays `transfer_fenced` and the CP shows the reason
`transfer_no_target`. The durable copy is retained, and the §2.6 rules never tombstone an
unconsumed K. The other exit is deleting M, which tombstones the copy. Cold recovery from the
durable disks remains a later extension (§11).

**Version skew of the transfer.** Old nodes see none of this:

- no existing DTO gains a field. The successor link is served by a new route
  (`GET …/machines/{m}/transfer`) and a new DTO;
- S receives only the relinquish and its collection (with capability `checkpoint_relinquish`),
  and later the ordinary deletion of M, which an old S already understands;
- T must advertise `checkpoint_import` and `checkpoint_consumption_marker`;
- an old S in C2 is revoked and receives nothing;
- the new states appear only in `machines` and `machine_checkpoints` rows that the strictly
  decoded node responses never carry for M′ or K. A response for M (on S) that carries a state
  is a CLI read, where the state field is a plain string (`internal/machines/types.go:111`).

### 5.2 Target pull and verification

The [local staging and seal tests](../reports/checkpoint-import-identity-2026-12-14.md#scratch-staging-and-seal)
cover synthetic files under exclusive custody with in-memory and disposable
PostgreSQL progress records. The [ordinary store test](../reports/checkpoint-import-identity-2026-12-14.md#ordinary-store-boundary)
checks refusal of version 5 ownership. The [Linux rename experiment](../reports/s27-import-publication-2026-12-14.md)
covers publisher process death and occupied checkpoint IDs in a test-only
directory. The following helper scopes and live publication remain proposed.

**R3 Import** on T, under the new scopes `linux_checkpoint_import_begin`, `_write` and `_seal`
(the managed-restore pattern, `internal/executiongrant/publication_restore.go:9-11`):

1. The node fetches the DCM once and authenticates it against the command's DCM pin before
   anything else (as `internal/nodeclient/publication_restore.go:245-253` does). It checks the
   embedded local manifest pin, then decodes and compares the local manifest with the command's.
2. `begin`: the helper creates an import staging directory for K's checkpoint ID with a durable
   import intent. The intent binds the command digest, the attempt ID, M′ and T's current
   generation. The import goes into **M′'s** checkpoint store. Stores are per owner
   (`fleet/<owner>/checkpoint-artifacts`, `internal/hostruntime/checkpoint_owner_store.go:23`,
   `internal/hostruntime/fleet.go:912`), so M′'s store is new and never holds S's copy, even
   when T = S. If K's ID already exists in M′'s store, `begin` refuses with
   `checkpoint_id_present`, except for a sealed import of K that has a **disposal receipt**
   (§5.4, sealed-import disposal) bound to the same attempt. Then `begin` proceeds under a new
   import operation. This check does **not** catch a non-return attempt with T = S: rule 5's
   machine-ID check does (§3.2), at the CP and again by the helper. For a `return`, the helper
   also requires the receipt of the collection of the relinquished copy in M's store, bound to
   the same source fence, so that one store on S holds K.
3. `write`: bounded chunks of at most 8 MiB, each with the exact role, index, offset, length and
   digest. The helper re-hashes each one. Network reads happen before the fleet lock, as in
   managed restore (`docs/publication-managed-restore.md:13`).
4. `seal`: the helper verifies the four full SHA-256 values against the local manifest, fsyncs
   files and directories, and **compares the class digest of its own fresh compatibility
   observation**. It then publishes an **imported checkpoint**: the original manifest bytes
   unmodified, the four artifacts, and an `import.json` record that binds the DCM pin, the
   attempt ID, M′ and its assignment, the source fence digest, T's host ID, boot ID and
   generation, and the time.
   Publication uses the store's existing atomic stage, fsync, rename and directory-fsync sequence
   (`internal/checkpoint/store.go:523-677`).
5. The proposed initial ownership is **version 5, `imported`**. Version 3 already
   identifies transition ownership. Version 4 records source relinquishment.
   Version 5 is reserved here for the offline import fixture. The store must
   refuse it until a dedicated import reader and writer exist.
   Its validity rule replaces the two
   same-host rules of §1.1: runtime identities bind `HostBootID == import.HostBootID`, not
   `m.Compatibility.HostBootID`; the resume identity's node generation must equal
   `import.NodeGenerationSHA256`; the resume identity's assignment must be M′'s, from
   `import.json`. Everything else is unchanged: generation + 1, a new assignment, epoch 1, and
   single use.

### 5.3 Claim, launch and settlement

**R4 Claim and launch.** A new command, `CrossHostResumeCommand` (version 1), carries the
`ResumeCommand` fields (`internal/hostruntime/persistent_checkpoint.go:49-59`) plus the import
binding. Its `CurrentCompatibility` is T's. `ClaimImported`:

- compares the **class** of the observation with K's class, and the instance fields with
  `import.json`;
- runs only after T's node has written and checked the consumption marker for this attempt
  (§4.6). The claim grant binds the attempt, and the node sends the marker's version ID with the
  claim result;
- writes `resume_claimed` before launch (the existing discipline).

On the helper, launch, readiness, clock sync, and the ACK, lost-ACK and dead-resume recovery
are the existing mechanisms, reading the imported record. On the CP, their records hang off the
attempt row, not off `machine_checkpoints`: K's row is M's and keeps `node_id = S`. So the
cross-host lost-ACK, dead-resume and post-resume collection paths are new typed paths keyed by
the attempt, and they deliver to T for M′ only. The memory file is pinned until the resumed
runtime exits (`internal/checkpoint/collection.go:56`). After that, the imported K on T is
collected through the attempt row, as a same-host checkpoint is after its resume. M′'s next
suspend creates an ordinary `machine_checkpoints` row for M′ on T.

**R5 Settlement.** The CP accepts the resume result for M′:

- M′ is `running` on T;
- the attempt is `settled`. M and K have been `transferred` since the claim (§5.1);
- K is consumed, so its durable copy is tombstoned (§2.6). The marker is kept (§4.6);
- S's local copy keeps the existing `checkpoint` hold of K on S. That is the source debt, and it
  is collectable only through:
  - in C1: the typed collection of the `relinquished` copy, then **source cleanup**, which is
    M's ordinary deletion on S. The transfer fence allows exactly this once M is
    `transferred` (§5.1). It releases M's reservation on S and K's checkpoint reservation;
  - after an E2 return of S: reboot retirement and collection of S's root;
  - CKP-02 teardown of S's install.

  A revoked S never gets authority again (`internal/enrollment/store.go:496`). Its holds are
  counted as holds on a revoked node (CKP-104, `internal/machines/observability.go:279-281`).

**Refusals on ambiguous ownership.** Every R-step refuses, and never "repairs", on:

- a missing or contradicted fence;
- an unsettled grant on S;
- K not current;
- a class or host-stack mismatch observed by T's helper;
- a DCM or manifest pin mismatch;
- an existing checkpoint ID on T;
- a resume claim on S (C1);
- a consumption marker naming another consumer (§4.6), or no readable marker.

Each refusal is typed and audited, and the holds stay.

### 5.4 Reboot inventory (CKP-06) and teardown (CKP-02)

**New on-disk families.**

- On S: the export reference (transient) and the `relinquished` ownership phase.
- On T: import staging, the import intent, `import.json` and version-3 ownership.

Until adapters exist, the reboot inventory must refuse them with typed reasons
(`checkpoint_export_history`, `checkpoint_import_history`), not as generic `unsupported_family`.
The remaining-families design found exactly that gap for the M4 import markers
(`docs/design/reboot-inventory-remaining-families.md:45-48`). S8 adds adapters:

- a **settled** `relinquished` checkpoint is a node-held artifact, preserved and never retired.
  Its owner M is `transfer_fenced` or `transferred` in the CP. Until the source cleanup, S's
  registration binds M as a **transfer source**: the held reservation is M's on S, and the
  closure records M's transfer fence. Such an owner is **never reboot-retired**: it has no
  runtime on S, and a 0047 retirement row would freeze M's transfer for ever (§5.1). The
  registration preserves it and writes nothing for M;
- a **settled** imported checkpoint whose resume has exited is an ordinary retired owner;
- an import staging without a sealed record is refused until the import abort (S6) disposes it;
- a sealed, never-claimed import from an old boot is refused (`checkpoint_import_unclaimed`) until
  the sealed-import disposal settles it, and is then accepted as a settled disposal;
- a claimed but unsettled imported resume is refused as in-flight.

**Interaction with CKP-06 D1 and D2.**

- *After the source cleanup*, S holds exactly the records of a deleted owner with checkpoint
  history, because the cleanup is M's ordinary deletion and M always has K's row. That is D2's
  class (`checkpoint-deletions`, in design review,
  `docs/design/reboot-inventory-remaining-families.md:243`), not D1's: the D1 collection
  authority of 0086 refuses any machine with a `machine_checkpoints` row
  (`migrations/0086_reboot_deleted_owner_collection.sql:21`). No new class is needed. Until D2
  lands, a reboot of S after a source cleanup refuses registration, which fails closed, as for
  any deleted owner with checkpoint history.
- *Between relinquish and the source cleanup*, a reboot of S meets the `relinquished` phase. It
  refuses with `checkpoint_export_history` until S8's adapter, and is then preserved as above.
- *On T*, M′ is an ordinary owner whose lineage starts at the imported K. Before the claim, its
  only records are import records, which the adapters above classify.
- *During teardown*, M after its source cleanup is a deleted owner with checkpoint history, so
  the D2 rule covers it once D2 lands. The D1 `DeletedOwner` variant does not, for the reason
  above.

**Cross-node lineage.** The multi-generation reboot contract keeps "cross-node recovery" as a
non-goal (`docs/design/multi-generation-reboot-contract.md:353`). Nothing here changes that.
Successor machines keep it true by construction: no machine has records on two nodes. M's
lineage stays on S and ends there; M′'s lineage **starts** on T at the imported checkpoint.
T's inventory binds T's boot only.

**Teardown.** The CKP-02 plan acts only on journal-attributed objects
([failed-installation teardown](failed-installation-teardown.md)). Its frozen shapes fail closed on
the new families, as #791 notes for its suffixes
(`docs/design/checkpoint-post-pause-recovery.md:655-661`). The next teardown revision must bind
`relinquished` and import records explicitly.

**Interrupted import.** An import abort (scope `linux_checkpoint_import_abort`) removes an
unsealed staging by identity under its intent. This is the M4 import-abort pattern
(`docs/publication-managed-restore.md:29-35`). The CP then releases M′'s reservation and
staging, and M′ becomes `transfer_aborted` (§5.1). M stays `transfer_fenced` with K still
durable, and a new attempt can be admitted.

**Sealed-import disposal.** A sealed import that was never claimed is not removed by the import
abort. This happens, for example, when T reboots after seal and before claim. It is handled by a
separate typed disposal (scope `linux_checkpoint_import_dispose`) under the same rules as other
disposals (`docs/design/checkpoint-post-pause-recovery.md:756-761`). The helper, under the
checkpoint owner lock:
- verifies that the record is K's import for this attempt (`import.json` digest);
- verifies that its ownership is version 5 in phase `imported` with **no** `Resume` claim. A
  claimed import is never disposed here; it follows the ordinary dead-resume or retirement paths;
- writes a durable disposal intent;
- removes the artifacts and the record by identity, accepting a missing object only under the
  intent;
- returns a receipt.

The claim is unreachable anyway after a reboot, because claim needs `HostBootID ==
import.HostBootID`. The disposal therefore removes only bytes, never execution authority. The CP
accepts the receipt, releases the old import's staging exactly once, and only then admits a
re-import on T's new boot under the same attempt and M′. If T's node wrote the marker before
the reboot, the marker names M′ and T (§4.6), so it still matches the re-import. Otherwise the
CP may abort the attempt instead. The durable copy and the fence on S are untouched.

## 6. Threats

### 6.1 Stale source resurrecting state

| Threat | Mitigation |
| --- | --- |
| S comes back and its helper claims K locally | E2: the old boot ID refuses every claim. E3: the `relinquished` phase refuses. C2 also revokes S, so it gets no grants. After R1 the SQL transfer fence refuses every write that could carry authority for M (§5.1), and no row ever names S for M′ |
| A local resume of K on S raced the fence | the race serializes on M's row (§5.1). Either the resume committed first and R1's Part A refuses, or R1 committed first and the resume refuses. A local resume of a durable K also writes the consumption marker first (§4.6), so even a rolled-back CP cannot then restore K elsewhere |
| S was mid-resume when partitioned and the guest ran on S | C3: refused `source_outcome_ambiguous`. A restore would be rollback, and only Q5 can allow it |
| S is still running the guest (the CP view is wrong) | E1 needs bound power-off evidence; E2 proves old-boot death; old-boot heartbeats after the fence contradict it (§4.3) |
| A root-compromised S clones the guest from its local copy | **Not prevented by any protocol.** Root on S can run any memory image it holds. This is out of scope, as for every host-root threat in the threat model. The mitigation is operational: revoke S, rotate its bucket credential (SNP-13 report), tear it down |
| S uploads a late, different DCM for K | The DCM key is write-once. The CP pins the first DCM it accepted, and a different DCM is `ErrConflict` |

### 6.2 Split-brain

- **CP.** No machine changes node. Each attempt creates a successor machine on T, and the
  partial unique index allows one live attempt per checkpoint. R1 and R2 lock M `FOR UPDATE`, so
  two concurrent admissions serialize and the second sees the first's attempt. Local resume
  admission refuses K in `transfer_fenced` (its state check, `internal/machines/checkpoint_resume.go:167`
  selects only `suspended` and `resume_retryable`), and R1 refuses while K is `resuming` locally.
- **Hosts.** Single use is enforced per store. Each host's helper consumes **its own** copy. Two
  copies (S's local and T's imported) are two stores, so the CP fence and E1–E3 are what prevent
  both from running. The mandatory consumption marker (§4.6) is the off-database check that still
  holds against a rolled-back CP.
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
  survived the grace period: prompt tombstoning after consumption (§2.6) shrinks the window, and
  the mandatory consumption marker (§4.6) closes it. The oldest marker version names the first
  consumer, so a second consumer is refused whatever the restored CP believes. The OPS-03
  restore procedure gains one step: after a restore, mark every durable checkpoint consumed
  whose marker names any consumer, before any admission.
- **Local manifest substitution on T after seal.** T's store verifies the manifest pin and
  `import.json` under the owner lock at claim, as same-host claim does.

## 7. Crash consistency and version skew

### 7.1 Step by step

| Point | State left | What happens next |
| --- | --- | --- |
| Upload, any step | §2.6 | retry the same operation only with the required staging and proof |
| R1 fence transaction | all or nothing | a retry with the same key returns the row |
| R1 committed, nothing after | M and K `transfer_fenced`; SQL fence active; no attempt | for C1 the relinquish is delivered (R2a). Otherwise admit R2, or cancel a fence that never completed (§5.1) |
| R2 admission | all or nothing: M′, its reservation, incarnation and the attempt commit together, or none do | a retry with the same key returns the attempt and M′ |
| R2 committed, no import yet | M′ `pending` on T, no runtime; attempt `admitted` | the import is delivered to T. Or the attempt is aborted (§5.1), and M′ becomes `transfer_aborted` |
| R2a relinquish: helper crash before the phase write | ownership `source_exited` | retry. The phase write is one atomic record replacement (`internal/checkpoint/ownership.go:195`) |
| R2a: phase written, receipt lost | `relinquished` on disk | a lookup returns the receipt. The CP accepts identical bytes |
| R3 import: crash before the intent | nothing | retry `begin` |
| R3: crash after the intent, before seal | partial staging | `begin` replay returns the intent; writes resume or replay by role and index; or the import abort disposes the staging by identity |
| R3: crash between seal stage and rename | the store's existing publish boundaries (`internal/checkpoint/store.go:629`, `:656`, `:660`, `:672`, `:677`) | the existing orphan sweep and replay rules. The import intent decides whether a found sealed record is this import's |
| Marker PUT ambiguous, node crash before the version check | a marker version for M′ on T may exist | the retry lists versions (§4.6). Its own marker means claim, and none means put again |
| Marker written, crash before the claim | K consumed for every other consumer; the attempt can no longer be aborted | the claim is retried on T. If T is lost for good here, K is stranded (`transfer_marker_stranded`): a fail-closed state shown to the operator. Q5 governs it, like C3 |
| R4 claim and launch | the existing claim, lost-ACK and dead-resume recovery, on the imported record; CP records on the attempt | the claim result moves the attempt to `claimed` and M and K to `transferred` in one transaction (§5.1) |
| Claim done, result lost | `resume_claimed` on T, attempt `admitted` in the CP | the lookup returns the claim. The CP accepts it exactly once by digest. Abort is refused, because the marker names M′ |
| Source cleanup on S (C1) | relinquished copy collected, M's deletion in flight | the existing delete recovery. The fence allows only `deleted` as M's target |
| Return attempt (§3.2 rule 5) | as any attempt, with T = S | the same rows, with `kind = return` |
| S reboots while M is `transfer_fenced` or `transferred` | M has no runtime; its K row blocks reboot retirement (§5.1) | S's registration preserves M as a transfer source and writes nothing for M. The claim, settlement and source cleanup still commit |
| T reboot after seal, before claim | imported checkpoint bound to T's old boot | claim refuses on the boot change. The CP first admits the sealed-import disposal (§5.4), which needs ownership `imported` with no claim. After its receipt, the CP re-imports on T's new boot (a new import operation under the same attempt), or aborts the attempt if no marker names M′. RAM never crosses a reboot |
| CP crash anywhere | PostgreSQL rolls back the open transaction | nodes retry. Results are exactly-once by digest |

### 7.2 Version skew (every wire change is optional)

- **New routes and DTOs only.** The bytes of `SuspendCommand`, `SuspendResult` and `ResumeCommand`
  do not change. `internal/revs3frozen` tests pin them, as #791 does
  (`docs/design/checkpoint-post-pause-recovery.md:615-617`).
- **No new field on an existing strictly decoded response.** The node agent decodes every
  `/v1/nodes/checkpoints/*` response with unknown fields refused
  (`internal/nodeclient/checkpoint_io.go:140`, `internal/nodeclient/commands.go:118-120`), and
  those responses embed `machines.CheckpointOperation` (for example
  `internal/nodeclient/checkpoint.go:1051`). `shapebox user checkpoint-command-hash` decodes the same
  type strictly too (`internal/userclient/checkpoint_command_hash.go:176-177`). A `durability`
  field on `CheckpointOperation` would make every old node refuse every ordinary checkpoint
  completion during a rolling upgrade, and `omitempty` does not help, because the default
  `local_only` is not empty. So `durability`, `durable_manifest_sha256`, and fence and transfer
  status are served only by new routes and in a new DTO (`CheckpointDurability`), never added to
  `CheckpointOperation` or another type an old node or CLI decodes strictly. S2 adds a skew test:
  a response from the new CP decodes under the previous release's node and CLI types.
- **Capabilities.** These are optional heartbeat keys:
  - `checkpoint_export: 1` (upload source);
  - `checkpoint_import: 1` (target);
  - `checkpoint_relinquish: 1` (C1 source);
  - `checkpoint_consumption_marker: 1` (a node that writes markers, §4.6);
  - `system_uuid_sha256` (§4.2);
  - `kvm_platform_sha256` (§3.1).

  The CP never sends a new command to a node without the key. Without
  `checkpoint_relinquish`, the C1 path is unavailable on that S, and C2/C3 do not need S at
  all. A node without `checkpoint_consumption_marker` is never sent the resume of a checkpoint
  whose durability left `local_only`. So upload admission requires that key on the source, as
  it requires `checkpoint_export`.

| Combination | Behaviour |
| --- | --- |
| New CP, old source | durable admission refuses with `capability_missing:checkpoint_export` |
| Old S after a C2 fence | revoked; it gets nothing. Its heartbeats are refused and recorded (§4.3) |
| Old S, any CP state of M | no response that an S node decodes carries M's new states or any transfer field. M's states appear only in user routes, as a plain string (§5.1) |
| New CP, old target | the target is not eligible (§3.2 rule 6) |
| Old CP, new node | the new node routes answer 404, and the node logs and drops them (`docs/design/checkpoint-post-pause-recovery.md:624`) |
| Old helper on new on-disk records (downgrade) | unknown families and ownership versions 4 and 5 make the projection and the reboot inventory refuse. This fails closed |
| Mixed DCM versions | a reader refuses an unknown DCM version or `protection.mode` (§2.5) |

**Migrations.** Migration 0102 installs the S7a placement guard. Each remaining
schema change takes the next available migration number at merge time.

- S2: `machine_checkpoints.durability` with CHECK and default `local_only`, plus
  `durable_manifest_sha256` and `kvm_platform` (both immutable once set);
  `checkpoint_durable_uploads`; the hold kind `checkpoint_export`, added to `HoldKinds`
  (`internal/machines/observability.go:308`);
- S3: `checkpoint_class_qualifications`;
- S4: `node_fence_targets`, `machine_source_fences`;
- S7a still needs the new `transfer_fenced`, `transferred` and
  `transfer_aborted` state values, `machine_transfer_fences`, `machine_transfer_attempts`,
  `checkpoint_import_reservations` and the transfer-fence trigger on every machine-scoped table
  (§5.1).

The new tables are append-only with update guards, in the style of 0063. Reboot fence coverage:
every new machine-scoped table joins the 0062 machine-table fence list. The
`reboot_fence_completeness` integration test fails until it does. The transfer-fence twin of
that test (S7a) fails until every machine-scoped table carries the transfer-fence trigger.

## 8. Slices

Each slice is its own reviewed PR. Every slice runs real PostgreSQL tests (`LABCI_PG=1`) and
Linux-root store and helper tests in the guarded lab-host Docker runner. Skips on native macOS
earn no credit. Container runs are source evidence only and close no row
(`docs/reports/m5-exit-gate-audit-2026-11-30.md:127-129`).

| Slice | Content | Tests | Lab evidence | Hosts |
| --- | --- | --- | --- | --- |
| **S0** facts, test only | Golden tests that pin today's refusals, which the later slices must keep: exact-compatibility refusal of a foreign host ID or boot ID (`internal/hostruntime/checkpoint_backend_linux.go:446-449`, `internal/checkpoint/ownership.go:280`), `durability != local-only` refused by `DecodeManifest`, resume admission bound to `machines.node_id`, revocation leaving the bucket credential (documented) | Each pinned refusal has a named test. Mutants: drop `HostBootID` from the comparison; accept `durable` in the local manifest; select the node from the request. Each is killed | none | none |
| **S1** DCM format and engine | `internal/checkpointpublication`: DCM type, strict decoder, key patterns, `PublishCheckpoint` (manifest last) and `RestoreCheckpointPinned` over the `Backend` interface; synthetic fixtures only until §2.5 is implemented and reviewed | Fuzz the decoder; refuse unknown fields, duplicates and versions; manifest-last ordering under an injected backend; ambiguous PUT resolution; chunk position swap refused; DCM pin mismatch refused before any write; S3 contract suite on MinIO in the lab-host container (`snapshotstore` integration) | none (container MinIO) | none |
| **S2** source export, upload and consumption marker | helper export scopes and reference; the `checkpoint_export` hold (collection, integrity recovery and disposal refuse while it exists); the node upload worker; CP `durability` column, admission (`--durable`, `make-durable`), completion, `upload_failed`, cancel on local resume; mandatory encryption and deployment-specific external key management (§2.5, Q4) before any real memory upload; the KVM platform observation and `kvm_platform_sha256` (§3.1); the mandatory consumption marker for a **local** resume of a durable checkpoint, and the bucket preconditions (§4.6) | The §2.6 crash matrix at each boundary; a collection race with an export reference; a local resume during upload writes the marker first; marker refusal on another consumer, on an unreadable version list and on an unprotected bucket; the oldest-version rule against a delete marker plus a second PUT (versioned fake, as `TestBucketWriterRollbackRetainsCollection`); KVM platform mutants (drop a module parameter; drop `tsc_khz`); quota and staging accounting exactly once; authorization matrix (node B cannot export node A's checkpoint) | **one host**: a lab02 window with H-OBJ (MinIO VM, versioning and object lock on): suspend, then `make-durable`; DCM present; every object verified by an independent `verify`; the local resume writes the marker and still works, and tombstones the remote copy | 1 |
| **S3** class and qualification records | class digest (§3.1), KVM platform included, in the helper and the CP; `checkpoint_class_qualifications`; eligibility (§3.2) shown in `shapebox` and the maintenance plan; the `requalify` command for a return | One test per tuple field: changing it changes the digest, and changing `HostID`/`HostBootID` does not; an excluded halt-polling parameter does not; CKP-22 `changed` refuses; a revoked qualification refuses | none | none |
| **S4** fence evidence model | `node_fence_targets`, the `system_uuid_sha256` capability, `machine_source_fences`; Part A closure; E1/E2/E3 validation; §4.3 tripwires; typed refusals; audit | A PG matrix for every case of §4.4 and every tripwire of §4.3; an E1 timestamp before Part A closure refused; an old-boot heartbeat after the fence turns it `contradicted`; Q2 admission roles | **one host**: a lab02 window with H-PWR: bind the fence target (libvirt domain UUID equals the node's `product_uuid` digest); `virsh destroy`; capture the domain state and libvirt log digests; record E1; power on; E2 is reported; then a deliberately stale old-boot report is shown refused. **No restore is run** | 1 |
| **S5** relinquish (E3) | the `relinquished` phase in ownership; helper route and lookup; CP R2a; typed collection of a relinquished copy | Crash between the phase write and the receipt; claim after relinquish refused; relinquish refused when a resume claim exists; the collection receipt | **one host**: on lab02, relinquish a durable fixture, then show the local resume refused | 1 |
| **S6** import mechanism (helper only) | helper import scopes, import intent, seal, `import.json`, ownership version 5, `ClaimImported`, the import abort, the sealed-import disposal; `CrossHostResumeCommand` | The §7.1 crash matrix for R3/R4; class mismatch at seal and at claim; manifest pin mismatch; an existing checkpoint ID refused, and the two exceptions of §5.2; reboot after seal refused at claim, then the disposal, then a re-import admitted; disposal refused for a claimed import; a crash between the disposal's unlinks; ownership v3 validity mutants (accept the source boot ID; accept the source node generation; accept an assignment other than M′'s). Linux-root helper tests with a fixture store | none. The lab evidence for the import is S7a's, through the CP. No lab-only flag exists, so every lab window runs a release-candidate build | none |
| **S7a** the transfer, on one host | The successor-machine transfer of §5.1: the write-once trigger (0102), the new states, `machine_transfer_fences`, `machine_transfer_attempts`, the transfer-fence trigger on every machine-scoped table; R1, R2, attempt abort, claim, settlement, source cleanup; the cross-host lost-ACK, dead-resume and collection paths on the attempt row; the return (§3.2 rule 5); the marker on the cross-host claim; the `…/transfer` route | The PostgreSQL matrix covers all 32 placement read sites in §5.1 and their invoking routes, including retries. Each must refuse a fenced M, change no row and sign no grant; S's delivery selector returns nothing for K and `AuthorizeResume` refuses after R1; concurrency of R1 and R2 against a local resume, a stop, a delete, a restart, a snapshot and a second R2; an attempt to update `machines.node_id` refused by the trigger; the transfer-fence completeness test; reboot retirement refused for a transfer-fenced M, and R1 refused (`machine_reboot_fenced`) for a reboot-retired one; every read-only grant authorizer that can answer S for M (for example `internal/machines/checkpoint_resume_disposal_delivery.go:25`) refuses or is destruction-only; T's ordinary create selector skips M′; quota (M′ replaces M; disk charged twice until source cleanup); abort refused once a marker names M′; a return refused before the relinquished copy is collected and before requalify; every crash row of §7.1 | **one host**: on lab02, the **return**: suspend `--durable`; C1 fence and relinquish; collect the relinquished copy; requalify lab02; admit a return. M′ is created on lab02, imported from MinIO, the marker is written, then the claim and launch; the continuity check (guest boot ID, nonce, counter, disk marker); settlement and source cleanup of M; zero owned debt. This proves every CP and helper step of the transfer except the change of host, so it gives **no** cross-host credit (same `HostID`) | 1 |
| **S7b** cross-host canary and failover | the `--class-canary` bootstrap; the class qualification from the canary receipts | `--class-canary` refused for a tenant machine, for C2 and for a non-administrator; the class stays ineligible until `qualify` cites receipts in both directions; the authorization matrix for every new route through real records | **two nodes**: LW18, or lab02 + lab03 under Q1: C1 planned move both ways (the canary), C2 failover with E1 (§9) | 2 |
| **S8** reboot inventory and teardown | typed refusals first, then the adapters of §5.4 (relinquished copy, transfer source owner, imported checkpoint, import staging, sealed unclaimed import); the next teardown revision binds the new families | Inventory golden tests per settled and unsettled shape; downgrade refusals; a transfer-source M is never reboot-retired and its later claim and source cleanup still commit; D2 registers M after source cleanup (D1 refuses it: checkpoint history) | **one host**, on the S7a return window: reboot lab02 between relinquish and source cleanup (the relinquished copy is preserved, and M binds as a transfer source); reboot after a settled return (the imported checkpoint is an ordinary retired owner). Nothing here needs a second node | 1 |
| **S9** restricted networking; **HUMAN** items | `restricted_ipv4_egress` through the typed rebind on T; E1-auto (Q2), the cross-host relaxation of class strictness (Q9) | per decision | per decision | 2 |

**Which slice carries the transfer:** S7a. It is provable on one host: the return path (§3.2
rule 5) runs every step of the transfer, namely the fence, the successor machine, the import, the
marker, the claim, settlement and source cleanup, with T = S. **What one host can prove:**
S0–S7a and S8. That is the format, the upload, the marker, the class records, the fence evidence
capture and tripwires, relinquish, the import, the whole CP transfer and the reboot adapters.
**What needs a second node:** S7b, which is the change of host itself, the canary and the
failover, and S9. Credit against I6 needs S7b on a host that
the owner accepts as same-class (Q1).

## 9. LW18 lab plan (durable suspend, fenced same-class recovery)

Preconditions:

- §2.5 encryption and the deployment’s external key manager in place and verified before any real RAM case, including the class canary. This gate is currently closed.
- H-HOST, or Q1's lab03 answer with H-VM2;
- H-OBJ (MinIO VM, versioning and object lock with a default retention, §4.6);
- H-PWR for the source's power control;
- release N containing S0–S8 (S7a and S7b), installed on both nodes;
- capacity: each node has free RAM, vCPU and disk for the largest fixture plus its import
  staging. The bucket holds, per durable fixture, its RAM plus its disks, twice: the source
  machine's disks stay charged until source cleanup (§5.1);
- both nodes' fence targets bound (§4.2);
- the class qualified by step 2 below.

The steps are a sketch. The LW18 runbook (drafted, not drilled: `docs/runbooks/lw18-two-host-lab.md:3`)
takes its M5-06 cases from them (`:65`); it is updated after S7b merges.

1. **Fingerprints.** Record each node's compatibility tuple, its KVM platform component (§3.1)
   and class digest, the CKP-22 state and `system_uuid_sha256`. Print the
   component-by-component diff. On an independent host this is where a TSC, KVM parameter or
   firmware difference shows up. If any component differs, stop before the canary: the hosts
   are not same-class, and the diff is the result.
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
8. **Cleanup.** Typed stop and delete of every fixture; source cleanup of every transferred
   source machine; collection of remote copies (manifest last, absence read back; markers kept
   under retention); the `checkpoint` holds on the sources released; zero owned debt.

**Pass criteria, to be made exact in the runbook.** Each step names its expected outcome:

| Step | Pass |
| --- | --- |
| 1 | an empty diff |
| 2 | both C1 moves are `settled`, the continuity checks pass, and `qualify` accepts the receipts |
| 3 | `settled` on B, continuity passes, and A stays off |
| 4 | `fence_target_unbound` and `source_fence_required` |
| 5 | `source_outcome_ambiguous` |
| 6 | the refused heartbeats are recorded, and at most one runtime per machine |
| 7 | `artifact_integrity` |
| 8 | zero owned debt |

Any other outcome fails the run.

Evidence keys: fingerprints, class digests, the canary receipts, E1 evidence digests, the fence
rows, transfer attempts, continuity samples, the C3 refusal, the duplicate-runtime check, tamper
refusal, and the before and after inventories. Credits on pass: I6. Also the CKP-08 durable-suspend
part, and with H-HOST the shared second-host rows (`docs/lab-evidence-plan.md:194`).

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
- **Q3. Protection of durable RAM checkpoints (D-05, SEC-03). Decided 14 December 2026.**
  Encrypt before any real guest memory upload. Keep remote suspend off until key management
  is ready ([owner decision](../decisions-brief.md#storage-and-retention), §2.5).
- **Q4. Key custody. Decided 14 December 2026.** Each deployment uses its own external
  key manager separate from object storage. Key delivery, revocation, rotation and recovery
  still require implementation and evidence (§2.5, plan §13).
- **Q5. Rollback acknowledgement for C3.** If S never returns after an ambiguous in-flight resume,
  may an administrator restore K anyway, with a recorded acknowledgement that the guest may roll
  back? Or does the machine go only to cold recovery from disks, or deletion?
- **Q6. Durable by default?** Should every suspend upload (cost: bucket space and bandwidth equal
  to RAM plus disks per suspend), only opt-in suspends, or should it be a pool policy?
- **Q7. Retention.** Should consumed durable copies be tombstoned at once with the standard
  grace (proposed), or kept for forensics? Should S's local copy (the source debt) be collectable
  without S's cooperation, after a set time on a revoked node?
- **Q8. Bucket preconditions of the mandatory consumption marker.** The marker is not optional
  (§4.6). Durable suspend therefore requires, for its bucket:
  - SEC-04 versioning;
  - object lock with a default retention;
  - a marker retention at least as long as the CP backup retention (D-06).

  It also requires that an object-store outage blocks the resume of a **durable** checkpoint,
  local or cross-host. Does the owner accept these as the price of durable suspend? If not,
  durable suspend cannot ship, because without the marker a restored CP database can replay a
  consumed checkpoint.
- **Q9. Class strictness.** Should v1 keep exact kernel and microcode equality? Plan §10 allows
  only explicitly tested pools. A relaxation (an equal kernel release; a Firecracker CPU template
  with a flag superset; a TSC frequency within KVM's scaling tolerance) would need its own
  canary evidence.
- **Q10. Restricted networking in M5.** Is `isolated_no_nic` enough for the M5 exit, with S9
  after? Or must the M5 demonstration include a restricted-egress guest and the rebind?
- **Q11. A moved machine gets a new machine ID.** The transfer creates a successor machine
  (§5.1), as managed publication restore does. The old ID answers with state `transferred` and
  a link to its successor (`GET …/machines/{m}/transfer`). Inside the guest nothing changes,
  because its RAM state is restored. Is that acceptable to tenants? The alternative is a stable
  tenant-facing alias over machine IDs. That is a separate API change, and it would not change
  the transfer itself.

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
- [Managed publication restore](../publication-managed-restore.md): the precedent for creating a
  fresh machine on another node from verified remote bytes (`docs/publication-managed-restore.md:9`).
  The successor machine of §5.1 follows it.
- [Node service upgrade](node-service-upgrade.md) (INS-01): class (iv) host-stack upgrades
  (`docs/design/node-service-upgrade.md:490`) gain a third way out for suspended checkpoints:
  move them to a qualified same-class node before the upgrade (plan §13).
- [Publication credential holders](publication-credential-holders.md) (SNP-06/SNP-13): the
  export and import nodes are credential holders. A revoked S's credential must be rotated
  (`internal/enrollment/store.go:510-511`).
