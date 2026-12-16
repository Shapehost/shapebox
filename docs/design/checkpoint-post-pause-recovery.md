# Recovery from a suspend that fails after Pause (design, CKP-105 follow-up)

Status: **Accepted (owner decisions of 2026-12-05, recorded in §8). Slices S0 and S1
implemented in [#850](https://github.com/Shapehost/shapebox/pull/850) (reviewed, merged); S2
implemented in [#964](https://github.com/Shapehost/shapebox/pull/964) (§10.2); S3 implemented in
[#982](https://github.com/Shapehost/shapebox/pull/982) (§10.3, merged); S5 split, its first part S5a (host
recognition of a settled abort) implemented in [#986](https://github.com/Shapehost/shapebox/pull/986) (§10.4), its second part S5b (the
platform operator's R4 residue disposal, delete only afterwards) in §10.5. S4 (the control-plane abort)
implemented in §10.6, **disabled by default** behind `checkpoint_suspend_abort` pending installed
recovery qualification.** S6 is not implemented.
#791 was design only.
The owner accepted option B carried out as A, with D as the fallback (§4), and answered Q1–Q6
(§8). Sections that said **HUMAN** now cite the decision. §7 is adjusted to the answers. §10
records how S0–S3 were built.

Base: `codex/network-retention-integration` at `6a969415` (#784 merged as `ff9f4ad5`).
Unpinned citations name current lines (re-mapped with `scripts/ci/doc_citations.py`);
a citation written `path:N` at `<commit>` keeps that commit.

Finding: [CKP-105](../security/findings-register.md#ckp-105) (high), "A slow full snapshot left a
suspending guest paused for good". #784 fixed the cause: `PUT /snapshot/create` now has its own
bound (`internal/vmm/firecracker/client.go:55`). The open follow-up is the weakness underneath. Any
`checkpoint_suspend` failure after `Pause` leaves:

- a paused guest;
- a retained suspend intent;
- no receipt;
- no product path to recover.

Evidence: [M5 W3″ on lab02](../reports/m5-lab02-w3pp-2026-11-27.md), the E.4 stop and the read-only
window m5-obs-e4.

## Summary

Today a failure anywhere after the suspend intent becomes durable is final:

- the helper keeps the intent, and every retry refuses;
- the CP keeps the checkpoint `suspending`, with no way out;
- the paused VM fails every lifecycle lookup;
- the reboot inventory refuses the owner.

The guest stays paused until someone tears the install down. W3″ is that case: the guest was still
paused 1 h 48 min later, and a 10,944 MiB checkpoint reservation was still held.

This design proposes a **typed suspend abort** (option B), commanded by the CP and bound to a new
grant scope. The helper carries it out as a **resume from paused** (option A), and only when a
signed, read-only probe has shown, under the manager lock, that:

- the source runtime is the exact live owner, and its VM is `Paused` or `Running`;
- the checkpoint store holds **no trace of a publication** for this checkpoint: no directory, no
  stage, no provenance and no ownership record;
- every RAM copy the suspend left behind (the jail snapshot outputs and the capture staging) can be
  removed by identity before the guest runs again.

The abort removes those copies first, then resumes the guest, then writes an idempotent receipt.
The CP then:

- marks the suspend operation `failed`;
- returns the machine to desired `running`;
- releases the checkpoint reservation.

Every case the probe cannot prove becomes a typed, held **`suspend_recovery_required`** state
(option D). This covers a publication trace, a dead or replaced owner, and a changed node
generation. The operator sees the class, the holds stay, and the reboot inventory gets a typed
refusal, or a typed member once a disposal receipt exists. **Option C**, completing the capture
from the jail files, is **rejected**. The only proof that Firecracker finished the snapshot is its
API response, and that response is what was lost. The suspend's authority had also expired.

Slices S0–S5 (§7) needed two human decisions, the lab fault method (Q3) and who admits the
residue disposal (Q6); both are decided (§8). Automatic abort admission is not adopted (Q1). The
R3 roll-forward is allowed and R2 goes to the CKP-10 operator disposal (Q4); both are in S6.

## 1. Facts

### 1.1 The suspend sequence and where it stops being retryable

`PersistentManager.suspend` (`internal/hostruntime/persistent_checkpoint_manager.go:36-44`, body in `suspendLocked`, `:47-299`) runs
in this order:

The step lines below cite current code; at `6a969415` they were the bare line spans without a
file name.

1. **Receipt replay.** If `<suspend_op>.suspended.json` exists, the helper returns it after checking
   the store owner's source exit (`persistent_checkpoint_manager.go:73-95`).
2. **Refusal of any prior intent.** If `persistent-checkpoints/` holds any record, and any suspend
   intent in the projection names the same source `StartOperationID`, the call fails with
   `ErrRecoveryRequired` (`persistent_checkpoint_manager.go:96-138`; now typed as
   `ErrSuspendIntentRetained`, which still matches it). The comment says why: "retries never
   repeat Pause or snapshot capture after an ambiguous write or lost acknowledgement".
3. Profile, lineage, compatibility and network checks, then the store is opened
   (`persistent_checkpoint_manager.go:139-209`).
4. **The intent** `<suspend_op>.suspend-intent.json`, written with `O_EXCL`
   (`persistent_checkpoint_manager.go:210`). Then `m.active.State = "suspending"`, which fences
   guest requests (`persistent_checkpoint_manager.go:224`), and guest exec is canceled
   (`persistent_checkpoint_manager.go:225`).
5. `CaptureCheckpoint` (`persistent_checkpoint_manager.go:232`), then the network equality check
   (`persistent_checkpoint_manager.go:237`), then `store.Publish`
   (`persistent_checkpoint_manager.go:242`).
6. `CheckpointExit` stops the VMM (`persistent_checkpoint_manager.go:248`). `RecordSourceExit`
   follows (`persistent_checkpoint_manager.go:259`), then the resume-exit bookkeeping
   (`persistent_checkpoint_manager.go:262-289`) and the receipt
   (`persistent_checkpoint_manager.go:294`). Only then does `m.active.State` become
   `"suspended"` (`persistent_checkpoint_manager.go:297`).

**Every return after step 4 leaves `m.active.State == "suspending"` and the intent on disk.** Every
later `Suspend` for that source refuses at `persistent_checkpoint_manager.go:114-118`. That includes returns before `Pause`, such as
a failed compatibility re-check, space check, clock capability or network observation
(`internal/hostruntime/checkpoint_backend_linux.go:134-169`). So the stuck class is wider than
"after Pause". It is **every failure after the intent**. In some of these cases the guest is
running, not paused.

`CaptureCheckpoint` (`internal/hostruntime/checkpoint_backend_linux.go:121-281`) does these steps
after its pre-checks:

- `checkpoint_backend_linux.go:170`: "From this point every failure retains the intent/capture
  and never resumes."
- `checkpoint_backend_linux.go:172-180`: `outputsAbsent` requires both jail output names to be
  absent. They are `checkpoint-<id>-memory.bin` and `checkpoint-<id>-state.bin`.
- `checkpoint_backend_linux.go:181`: `pauseAndSnapshot` (`checkpoint_backend_linux.go:612-630`)
  sends `Pause`, checks `Paused` (`checkpointPaused`, `checkpoint_backend_linux.go:87-105`),
  checks the outputs are absent, then sends `CreateFullSnapshot`.
- `checkpoint_backend_linux.go:184-271`: the four artifacts are copied into
  `checkpoint-captures/<id>/`. The disks are reflinked, and the memory and state files are copied
  and hashed. Each jail output is unlinked once its copy is synced
  (`checkpoint_backend_linux.go:259-269`).
- `checkpoint_backend_linux.go:273`: a final `checkpointPaused` check.

`store.Publish` (`internal/checkpoint/store.go:506-662`) leaves a trace before it commits:

- the stage directory `.checkpoint-stage-<nonce>` (`internal/checkpoint/store.go:556-557`);
- the provenance record, written durably before the rename
  (`internal/checkpoint/store.go:641-645`). "An orphaned record after a crash fences this ID";
- the rename to `<checkpoint_id>/` (`internal/checkpoint/store.go:650`).

A later `Publish` refuses any of these leftovers (`internal/checkpoint/store.go:526-551`). So a publication trace is visible on
disk, and it is already treated as a fence.

### 1.2 What W3″ showed

- The first `checkpoint_suspend` call took 3,603 ms. The 2 s client cut `PUT /snapshot/create`
  after `Pause`. The next 32 calls refused on the retained intent within about 1.5 s each
  (`docs/reports/m5-lab02-w3pp-2026-11-27.md:277`, `:815`).
- m5-obs-e4 found the intent present, no receipt, an empty capture directory, a 536,870,912 B
  memory file and a 14,749 B state file in the jail, a vCPU time delta of 0 (paused) and nothing in
  the store (`docs/reports/m5-lab02-w3pp-2026-11-27.md:634-639`). Whether the two files form a
  complete snapshot "is not observed" (`:658`).
- From 16:34:24.7Z the node never reached the helper again. `runtime_current` needs `observed_at`
  to be less than 2 minutes old (`migrations/0014_machine_incarnations.sql:28`). A paused VM never
  refreshes `observed_at` (`docs/reports/m5-lab02-w3pp-2026-11-27.md:696`). The checkpoint
  reservation stayed held (`:701`).

### 1.3 Why nothing else can end it

| Path | Why it refuses | Where |
| --- | --- | --- |
| Retry `Suspend` | the prior intent for the same source | `internal/hostruntime/persistent_checkpoint_manager.go:114-118` |
| CP suspend authority | `AuthorizeSuspend` needs state `suspending` and `checkpointFreshSuspend`. That calls `execRuntimeDesired`, which needs `observed_state='running'` and `runtime_current` | `internal/machines/checkpoint_delivery.go:157-187`, `:51-63`; `internal/machines/guest_exec.go:119`, `:138` |
| CP abort or cancel | `AbortCheckpointResume` admits only `resuming` with a refusal observation, and `CancelCheckpointDiscovery` only `discovering` with no suspend command. Nothing admits `suspending` | `internal/machines/checkpoint_prelaunch.go:199-211`; `internal/machines/checkpoint_cancel.go:69-71` |
| Lifecycle lookup | `persistentSession.Inspect` requires `State == "Running"`. `LookupSuspended` requires a retained session to be `suspended` | `internal/hostruntime/persistent_linux.go:522-525`; `internal/hostruntime/persistent_suspended_lookup.go:55-57` |
| Stop, delete, start | `checkpointLifecycleFence` refuses while `persistent-checkpoints/` holds records | `internal/hostruntime/checkpoint_lifecycle_fence.go:40-111`; `internal/hostruntime/persistent.go:107`, `:299` |
| Helper shutdown | an uncertain suspend reports `ErrRecoveryRequired`. The deferred fence kills the live child and keeps the intent | `internal/hostruntime/persistent_checkpoint_shutdown.go:64-69`, `:16-24` |
| Reboot inventory | an intent without a receipt fails the owner as "incomplete checkpoint" | `internal/hostruntime/reboot_inventory_linux.go:1014-1016` (the suspend records are read at `:658-673`; the neighbouring `:945-949` is the started-record closure). At REV_S3 `3cadf7d1`, the release W3″ ran, the same check is at `:872` at `3cadf7d1` |
| Node delivery | the node keeps re-requesting `suspend-authorize` every 2 s and never succeeds | `internal/nodeclient/checkpoint.go:733-735`, `:950`; `internal/machines/checkpoint_delivery.go:410` |

### 1.4 Facts the design relies on

- **The VMM dies with the helper.** The helper unit sets `Delegate=cpu memory pids` and no
  `KillMode`, so the default `control-group` applies (`internal/serviceinstall/units.go:65-86`).
  Every installation renders the helper from that one template, which also sets
  `OOMPolicy=continue` (INS-37). The forwarding, publication and memory-limit options add
  `Requires=`, credentials and `MemoryMax=`, never a `KillMode` (`:87-97`). So it holds for the M3 unit and for the M5 unit, whose installer output is
  pinned in `scripts/lab/testdata/m5_delivery_units/agents-cloud-helper.service`, and at REV_S3. The
  W3″ VMM ran in `…/agents-cloud-helper.service/persistent/833f5705…`
  (`docs/reports/m5-lab02-w3pp-2026-11-27.md:313`). A helper restart therefore ends the paused guest
  and loses its RAM. Any step that crashes the helper leaves a dead owner, never an orphaned live
  one. CKP-32's non-default `KillMode=process` lab override is the exception, and S0 must account
  for it.
- **The source exit is the only thing that releases compute** (`persistent_checkpoint_manager.go:246`).
  Up to `CheckpointExit` the source VMM is the one live execution.
- **The capture is never adopted silently** (`internal/hostruntime/checkpoint_backend.go:16-18`).
- **Suspend failures are already logged**, as one bounded `checkpoint_suspend_failure` event
  (`internal/localhelper/runtime_checkpoint.go:241-253`). The class comes from the resume
  diagnostic. At `6a969415` the stage was always `unknown` (`internal/hostruntime/failure_cause.go:104-110` at `6a969415`); it now comes from the typed `CheckpointSuspendFailure` (`internal/hostruntime/failure_cause.go:119-123`).
  The 409 response carries no cause header. Resume does carry one
  (`internal/localhelper/runtime_checkpoint.go:271-274`).
- **Grants** bind scope, command digest, node, node generation and operation
  (`internal/machines/checkpoint_delivery.go:182`; SEC-15). The suspend grant lasts at most 30 s.
- **Historical authority already exists.** `checkpointRecoveryCurrent` reports a loss without
  fresh qualification (`internal/machines/checkpoint_recovery.go:22-24`).

## 2. Residue classes

A failure is classified from durable records and the live session under the manager lock. The
in-memory error is not used. One read-only function, `classifySuspendResidue`, computes the class.
The probe (§4.2) and the abort (§4.3) both call it.

| Class | Durable state | Live state | Reachable from |
| --- | --- | --- | --- |
| **R0 `running_unpublished`** | intent; no receipt; no store trace for the checkpoint ID; jail outputs absent; capture directory absent or empty | exact owner alive (pidfd not readable, runtime identity equal to `persistent-ownership` launched record), VM `Running` | a return between the intent (`persistent_checkpoint_manager.go:210`) and `Pause`; a `Pause` that never took effect |
| **R1 `paused_unpublished`** | as R0, except the jail outputs and capture files may exist, each a regular file owned by the runtime uid/gid with `nlink == 1` and within its size limit | exact owner alive, VM `Paused` | `pauseAndSnapshot` failures, the copy loop, the final paused check, the network check at `persistent_checkpoint_manager.go:237` (W3″ is R1) |
| **R2 `publication_traced`** | any of: a stage directory, `<id>.provenance.json`, a `<id>/` directory, or `<id>.ownership.json` with no source exit | owner alive or not | `store.Publish` failures (`internal/checkpoint/store.go:557-657`) |
| **R3 `source_exited`** | a verified manifest, and ownership with `SourceExit` set; no receipt | owner gone by proof | failures from `RecordSourceExit` to the receipt (`persistent_checkpoint_manager.go:259-295`) |
| **R4 `owner_lost`** | intent; no receipt; no store trace | no session, a readable pidfd, or a changed identity (helper restart, VMM crash, reboot) | any R0/R1 followed by a helper restart (§1.4) |
| **unclassifiable** | anything else: an unknown name, a foreign object, an abort intent that disagrees, or more than one unsettled suspend | — | refuses, as today |

Only R0 and R1 can be aborted back to running. R2–R4 and unclassifiable cases go to D (§3.4).

## 3. Options

### 3.1 Option A: the helper resumes from paused and settles the suspend as failed

**What it does.** When the guest is provably still the live source and nothing was published, the
helper removes the snapshot residue, sends `PATCH /vm {"state":"Resumed"}`
(`internal/vmm/firecracker/client.go:240`) and records the suspend as failed.

Two variants:

- **A-inline:** the helper rolls back inside the failing `Suspend` call.
- **A-commanded:** the helper rolls back only when the CP commands it. This is option B's
  execution.

**Safety.**

- *No resurrection.* The guest keeps running in the same process: same pidfd, PID, start ticks and
  cgroup. No state is loaded from a file. The pre-abort RAM copies are the jail outputs and the
  capture staging. They are unlinked by identity **before** the resume, so none can be adopted
  later. The order matters. A crash between the removal and the resume leaves either a dead owner
  (R4, helper crash) or a paused guest that can still be aborted (node crash). Neither has a RAM
  copy left.
- *No double execution or double capture.* A publication trace makes the class R2, and R2 is never
  resumed. Without a trace, no other copy of this RAM can ever be claimed: `Resume` requires the
  receipt (`persistent_checkpoint_manager.go:362-366`) and a published manifest. The aborted
  checkpoint ID is then fenced for good. `Suspend` and `Publish` refuse any command whose checkpoint
  or suspend operation has an abort record (§4.4).
- *Snapshot still in flight.* The cut is on the client side, and Firecracker keeps writing the
  files. The design **assumes** that Firecracker v1.16.0 serves API requests one at a time. If so,
  an `Inspect` answered after the cut means the in-flight `CreateFullSnapshot` has finished. **S0
  pins this assumption on real Firecracker.** If it does not hold, the probe also requires two equal
  `fstat` samples of each output, 1 s apart, and the abort waits for the API.
  - *Where the assumption comes from.* Firecracker does **not document** it. The v1.16.0
    snapshot guide says only that a full snapshot writes guest memory synchronously, that the VM
    must be `Paused`, and that the files "are immediately available to be used" once the call
    succeeds. The design guide does not say how API requests are scheduled. The assumption is
    **inferred from the v1.16.0 source**: `src/firecracker/src/api_server/mod.rs` serves every
    request on one API thread, and `serve_vmm_action_request` blocks on
    `vmm_response_receiver.recv()` until the VMM thread answers, before it takes the next request.
    A source reading is not a contract, so S0(a) must pin it on the pinned binary, and a Firecracker
    upgrade must re-pin it.
  - *An unanswered `Inspect` is not a class.* While the snapshot runs, the probe's `Inspect` blocks
    and the 2 s client cuts it. The probe then reports no class and changes nothing. It never
    reports R0 or R1, and the node probes again later.
  - *What the deletion races with.* Unlinking a file that Firecracker still writes is harmless: the
    writes go to a nameless inode. The real race is **re-creation**. Firecracker opens the outputs by
    path and truncates or creates them, so a snapshot that starts or opens its files after the
    removal would leave residue behind the receipt. Serialization excludes that. The `fstat`
    fallback does not, because it cannot see a snapshot that has not opened its files yet. So the
    fallback is not sufficient on its own: if S0(a) fails, the design needs another proof that the
    `CreateFullSnapshot` request has ended, and S3 does not start until it has one.
- *Clock.* The guest may have been paused for a long time. After the resume, the helper runs the
  existing `guest-clock-sync-v1` step (`internal/hostruntime/checkpoint_clock.go:40-69`) with a bound,
  and records the result. A failed sync does not undo the resume: the guest cannot be re-paused
  safely.
- *Authority.* **A-inline has none.** The suspend grant lasts at most 30 s, and the failing call's
  context is already canceled when the snapshot timed out
  (`internal/localhelper/runtime_checkpoint.go:237`). Rolling back after that would be a helper
  acting on a guest without a valid grant. A-inline would also change the outcome of an operation
  the CP still believes is in progress. Rejected. **A-commanded** gets fresh authority from B.

**Crash consistency.** See §4.5. All of it comes from the abort intent and receipt, and the helper
crash rule in §1.4.

**Wire and migration.** A alone needs only helper changes. But the CP must learn the outcome, so A
always needs B's wire.

**Reboot and teardown.** After an abort the owner is an ordinary running owner. The inventory must
accept the settled triple: intent, abort intent, aborted receipt (§5).

**Observability.** The abort receipt names the class, the objects it removed, whether a resume was
sent, the identity seen before and after, and the clock sync outcome.

**Tests.** See §6. This needs real Firecracker: `Paused` → `Resumed` after a completed or a cut
snapshot create.

### 3.2 Option B: a typed suspend abort commanded by the CP

**What it does.** A new CP transition `suspending → suspend_aborting → suspend_aborted`, with its
own operation, idempotency key, command, grant scope, helper route and receipt. It follows the
pre-claim resume abort (`internal/machines/checkpoint_prelaunch.go:148-330`): probe, observation,
admission, authorize, helper action, complete.

**Safety.**

- *Ownership.* `checkpointNode` binds the node certificate to the checkpoint's node. Admission
  requires a project writer (`member(..., true)`, as at `internal/machines/checkpoint_prelaunch.go:159`), and an
  audit event is written (`:237`). The owner decided that a project writer admits it (Q1, §8):
  no automatic admission and no operator-only rule.
- *Authority without `runtime_current`.* The abort must work exactly when `runtime_current` has
  expired. Its authority is historical, like `checkpointRecoveryCurrent`. It checks:
  - state, suspend command and observation;
  - the machine's current operation, assignment, epoch and generation equal the source;
  - desired `suspended`, observed `running` or `recovery_required`;
  - no stop row, and holds present;
  - the node is not revoked, its certificate is valid, and its `reported_generation` equals the
    suspend command's node generation.

  It does **not** check qualification freshness or `observed_at`. Freshness comes instead from the
  30 s probe challenge and the 30 s abort grant.
- *Grant scoping (SEC-15).* Two new scopes: `linux_checkpoint_suspend_recovery_probe` and
  `linux_checkpoint_suspend_abort`. Each binds the digest of its own command (the probe challenge,
  or the abort command), and the node and the node generation. They differ in the operation:
  - the **probe** grant binds the **suspend** operation ID. The probe runs before any abort is
    admitted, so no abort operation exists yet. This is how `CheckpointRecoveryProbeScope` binds
    the resume operation (`internal/machines/checkpoint_recovery.go:100`). Scope and digest still
    keep it apart from the suspend grant, which binds the same operation;
  - the **abort** grant binds the **abort** operation ID, which is a new operation, not the suspend
    operation.

  The helper's `checkpointAuthority` also requires the observed host generation to equal the
  source's `NodeGenerationSHA256` (`internal/localhelper/runtime_checkpoint.go:57-73`). The host
  generation covers the boot and the helper's cgroup identity, not qualification renewals, so a
  renewal does not end the abort's authority, while a reboot or a helper restart does.

  So:
  - a replayed suspend grant cannot authorize an abort (different scope and digest);
  - an abort grant cannot authorize a suspend;
  - after a reboot, the node generation changes and the grant is refused before the manager runs.

  The abort command embeds the observation digest. If the residue changed between the probe and
  the abort, the abort refuses and needs a new probe. A replay inside the window returns the
  receipt, or an `intent_without_result` answer (the SEC-15 journal rule: the tombstone as in
  `internal/hostruntime/guest_exec.go:265`, durable by `writeExclusive`,
  `internal/hostruntime/journal.go:225`).
- *Exactly once.* Admission takes an advisory lock on the idempotency key, as
  `internal/machines/checkpoint_prelaunch.go:167` does. The CP accepts exactly one receipt; a different one is a
  conflict. The checkpoint reservation is released once, in the completing transaction.

**Crash consistency.** The CP rows commit in single transactions. The node keeps `Intent=true`
before the helper call, then uses one lookup after a lost response. This is the CKP-18/CKP-100
pattern (`internal/nodeclient/checkpoint.go:976-984`). See §4.5.

**Wire and migration.** These are listed in §4.6. Every addition is optional. Old peers either never
see it (gated by a capability) or refuse it, which fails closed.

**Reboot and teardown.** See §5.

**Observability.** The abort operation and its events, audit records, the checkpoint states in
metrics, `shapebox user checkpoint`.

**Tests.** PostgreSQL state machine and authorization matrix, skew, lost response. See §6.

**B without A.** A B whose helper action **kills** the paused VMM would also end the stuck state.
It would lose the guest's RAM, which is what a crash does, and then need a cold recovery. That is
strictly worse for R0/R1, where resuming is provably safe. It remains the right action only where a
resume is not safe, and that is what D does.

### 3.3 Option C: complete the capture from the jail snapshot files

**What it does.** It treats the 512 MiB memory file and the 14,749 B state file as a finished
snapshot. The helper would copy, hash and publish them, stop the VMM and write the receipt.

**Why it is rejected.**

- *No completion proof.* The only signal that `PUT /snapshot/create` finished is Firecracker's
  response, and that is what was lost. A full file size does not prove the contents were written.
  A file can be sized before its contents are written, and a partly written sparse file has full
  length. A plausible state file size proves nothing either. Firecracker does not checksum the
  files it writes. The helper hashes only its own copy (`checkpoint_backend_linux.go:244`).
  Accepting the files would build a manifest whose digests cover whatever the files happen to hold.
  A later resume from them could run a guest with torn memory. That is silent state corruption,
  which the exit gate forbids.
- *Expired authority.* The suspend grant had expired, and so had `runtime_current`.
  Completing would publish and **release compute** (`internal/machines/checkpoint_delivery.go:225`)
  under authority that no longer exists. A new "complete" grant would mean the CP authorizing a
  capture it cannot inspect.
- *It still needs B and D.* C still needs a CP transition and a fallback for every case where the
  files are missing or partial (R0, most R1 cases).

What C gets right: the user asked for a suspend, and C keeps that intent. A safe form of it already
exists: abort (A+B), then **suspend again** with a new checkpoint ID. That pays one more snapshot
and keeps every proof. §4.4 makes the second suspend possible.

### 3.4 Option D: keep failing closed, with a typed `recovery_required` state

**What it does.** It changes no guest. It gives the stuck state a name:

- the CP moves the checkpoint to `suspend_recovery_required` and the machine to observed
  `recovery_required` (that value exists since `migrations/0036_checkpoint_recovery.sql:3`);
- every hold stays;
- the node stops retrying;
- the operator sees the class and decides.

The reboot inventory gets a typed refusal, and a typed member once a disposal receipt exists.

**Safety.** Nothing runs, nothing is removed without a receipt, and nothing is released. This is
the safest option and the least useful one. On its own it leaves the W3″ guest paused forever.
A typed name helps the operator but does not recover anything.

**Crash consistency.** These are new CP rows and one typed helper disposal (R4). Both are
idempotent.

**Wire and migration.** It shares B's migration and probe.

**Reboot and teardown.** See §5. After a reboot every R0/R1 case becomes R4, because the RAM is
gone.

**Observability.** It is the best of the four options for an operator: a named state, a named class
and a stuck-suspend alert.

**Use in this design.** D is the **terminal fallback** for R2, R3, R4 and unclassifiable cases. For
R4, where the owner is lost and nothing was published, it adds one typed helper action. That action
removes the RAM copies at rest (jail outputs and capture staging) under a durable intent and writes
`<suspend_op>.suspend-failed.json`. The suspend intent then counts as settled, and the owner becomes
an ordinary dead owner. R2 and R3 stay held, with no helper action. The owner decided (Q4, §8)
that the R3 roll-forward is allowed and that R2 goes to the CKP-10 operator disposal; both are in
S6. The R4 disposal is a platform-operator action, and afterwards the machine leaves service only
by delete (Q6, §8).

### 3.5 Comparison

| | A-inline | A+B (commanded resume) | B-kill | C | D |
| --- | --- | --- | --- | --- | --- |
| Guest preserved | yes | **yes** (R0/R1) | no | yes, if the files are sound | no change |
| Proof needed | no publication | no publication, exact live owner | none beyond identity | **snapshot completeness (unavailable)** | none |
| Valid authority at the action | **no** | yes (new scope) | yes | **no** (expired) | yes |
| Resurrection or double-run risk | low | none (RAM copies removed before the resume) | none | **torn-memory resume** | none |
| CP change | still needed | new transition | new transition | new transition | new state |
| Recovers W3″ | yes | **yes** | with RAM loss | unknown | no |

## 4. Proposal: B carried out as A, with D as the fallback

### 4.1 CP state machine

```text
suspending ──(node reports a typed failure: suspend_failure)──► suspending + suspend_failure
   │                         (the node stops retrying suspend)
   ├─(probe → observation R0/R1)──(project writer admits abort, Q1)──► suspend_aborting ──(receipt)──► suspend_aborted (terminal)
   ├─(probe → observation R2/R3/R4/unclassifiable)───────► suspend_recovery_required (held)
   └─(abort receipt says owner_lost)──────────────────────► suspend_recovery_required (held)
```

- `suspend_aborted` is not in `machine_checkpoint_active`, so the machine can take a new checkpoint.
  `suspend_aborting` and `suspend_recovery_required` are in it.
- Completing the abort, in one transaction:
  - the suspend operation becomes `failed`, with the observation and receipt as its observed state,
    and a tenant-visible reason (Q2, §8): the fixed reason `suspend_aborted`, the failure stage and
    class of S1, and the pause length (the guest resumed with a clock jump and its network sessions
    may have timed out). It names no host detail;
  - the abort operation becomes `succeeded`;
  - the machine becomes desired `running` (`desired_revision+1`) and observed `running`, with a
    fresh `observed_at`;
  - the checkpoint reservation is released with the proof `kind=checkpoint_suspend_abort`, as
    `internal/machines/checkpoint_cancel.go:94` does;
  - the machine reservation stays held, because the machine is running.
- The CP never re-admits the suspend: the tenant re-issues it if they still want one (Q5, §8). §4.4
  makes that second suspend possible, with a new checkpoint ID and operation.
- A `suspending` checkpoint without a recorded failure behaves as today.

### 4.2 Read-only probe

- **Node to CP:** `POST /v1/nodes/checkpoints/suspend-recovery-probe` with `{checkpoint_id,
  command_sha256}`. The CP issues a challenge `SuspendRecoveryProbe{version, challenge_id,
  suspend: SuspendCommand, issued_at, expires_at (+30 s)}` and a grant with scope
  `linux_checkpoint_suspend_recovery_probe`. The pattern is `internal/machines/checkpoint_recovery.go:47-108`.
- **Node to helper:** `checkpoints/suspend-recovery-probe`. Under the fleet's checkpoint-activity
  gate and the manager lock, the helper runs `classifySuspendResidue`. It returns
  `SuspendRecoveryObservation{probe, class, runtime: RuntimeIdentity, vm_state, residue: [{name,
  device, inode, bytes}], store: {stage, provenance, directory, ownership}, observed_at}`.
- **The helper changes nothing.**
- **Node to CP:** `suspend-recovery-observed` records the observation once and idempotently. An
  R2/R3/R4/unclassifiable class moves the checkpoint to `suspend_recovery_required` and the machine
  to `recovery_required`. R0/R1 leave the checkpoint `suspending`, now ready to be aborted.
- The store returns a probe and grant or an observation only after PostgreSQL confirms the
  transaction. If confirmation is lost, retry the same request or observation. The
  [suspend](../reports/s27-suspend-recovery-commit-2026-12-14.md) and
  [resume](../reports/s27-resume-recovery-commit-2026-12-14.md) fixtures exercise both
  rollback and a committed transaction whose reply was lost.

### 4.3 Abort

**Admission.** `POST /v1/projects/{p}/machines/{m}/checkpoint/suspend-abort` with an idempotency
key, and `shapebox user checkpoint abort-suspend`. It requires:

- a recorded R0/R1 observation, still within its probe window or re-probed;
- the historical authority checks of §3.2.

It writes:

- `SuspendAbortCommand{version 1, operation_id, suspend: SuspendCommand, observation_sha256,
  issued_at}`;
- operation action `machine.checkpoint.suspend_abort`;
- the audit event `checkpoint.suspend.abort`.

**Authorize.** `suspend-abort-authorize` re-checks the same authority and signs a grant of at most
30 s with scope `linux_checkpoint_suspend_abort`.

**Helper `checkpoints/suspend-abort`**, under the activity gate and the manager lock:

1. If `<suspend_op>.suspend-aborted.json` exists and matches the command, return it.
2. Re-classify. The class, runtime identity and residue set must equal the observation. Otherwise
   refuse with 409 and the cause `observation_stale`. **Replay exception:** when this command's
   abort intent already exists, the residue may be any subset of the observed residue (an earlier
   attempt removed part of it), the VM may be `Paused` or `Running`, the class may move from the
   observed R1 to R0 (the earlier attempt's `Resume` took effect), and never the other way, and the
   runtime identity must still equal the observation. Without that exception the replay rows of
   §4.5 would always refuse as stale.
3. Check that the store has no trace for the checkpoint ID (R2 rule). If one exists, stop before
   writing anything, with the cause `publication_traced`. The check comes **before** any removal:
   for an R2 case the capture staging is the input a later typed collection or roll-forward (Q4)
   needs, so the abort must not destroy it.
4. Write `<suspend_op>.suspend-abort-intent.json` (`O_EXCL`, fsync file and directory) in
   `persistent-checkpoints/`.
5. Remove the residue by identity:
   - Open each jail output with the existing checks (`openCheckpointOutput`: regular file, owner,
     size limit), and require the observed device and inode with `nlink == 1`. Unlink it, then
     fsync the jail directory. This is the same identity check the copy loop uses at `checkpoint_backend_linux.go:259-269`.
   - In `checkpoint-captures/<id>/`, unlink only the four fixed artifact names, each by identity.
     Then `rmdir` the directory and fsync the parent.
   - An object that is already missing is accepted **only** under this abort intent (the rule in
     `checkpoint-quarantine-disposal-design.md`).
6. Re-check that the store has no trace for the checkpoint ID. Under the manager lock nothing can
   publish, so a trace here means a foreign writer: stop, write no receipt, and return the cause
   `publication_traced`.
7. If the VM is `Paused`, send `Resume` once per grant. Then `Inspect` must show `Running`, the
   runtime isolation must hold, and `CheckpointRuntimeIdentity` must equal the observation's.
8. Run the bounded clock sync and record its outcome.
9. Write `<suspend_op>.suspend-aborted.json`: `SuspendAbortResult{command, class, runtime,
   removed: [...], resume_sent_at, resumed, clock_sync, completed_at}`.
10. Set `m.active.State = "running"`. Guest requests are admitted again.

Steps 2–7 need a valid grant. After the `Resume` is sent, steps 7–9 only record what happened, and
they finish under a fixed bound of 10 s even if the grant expires meanwhile. The CP accepts a
receipt whose `resume_sent_at` is before the grant's expiry. This is the "receipt grant check at
`CompletedAt`" rule from `docs/design/checkpoint-damaged-recovery.md`.

**Lookup.** `checkpoints/suspend-abort-lookup` answers from the journal alone, for the node's one
lookup after a lost response.

### 4.4 Host projection and the second suspend

- The projection reads `.suspend-abort-intent.json`, `.suspend-aborted.json` and
  `.suspend-failed.json`.
  - A suspend intent with an aborted or failed receipt is **settled**. It does not set `active`, and
    it does not count the `2 × (memory + disk + 64)` capture budget
    (`internal/hostruntime/checkpoint_projection.go:639-649`).
  - An abort intent without a receipt sets `active`.
- `sourceSeen` (`:640-642`) allows any number of settled suspends per source and at most one
  unsettled one. `Suspend`'s refusal loop (`persistent_checkpoint_manager.go:114-118`) skips settled
  intents. So **a new suspend of the same running source, with a new checkpoint ID and operation, is
  admitted**.
- `Suspend` and `Publish` refuse any command whose `SuspendOperationID` or `CheckpointID` matches a
  settled one. The aborted ID never publishes.
- `checkpointOpenLocked` and `currentSuspendedCapture` (`checkpoint_projection.go:1116-1170`) ignore
  settled intents.
- **The lifecycle fence cannot stay as it is.** `checkpointLifecycleFence`
  (`checkpoint_lifecycle_fence.go:40-111`) refuses whenever `persistent-checkpoints/` holds any
  entry. No path at the base gives a fenced owner "ordinary rules" unless it is a resumed checkpoint
  owner:
  - `StopAuthorized` falls back to `stopCheckpointAuthorizedLocked` only when the fence reports
    checkpoint ownership (CKP-121, `persistent_shutdown.go:125-126`). That path requires a resume
    record for the operation (`checkpoint_stop.go:58-60`) and refuses with `ErrProfileConflict`
    otherwise. W3″'s owner was its create operation, which has no resume record;
  - the cold `Start`, `Stop`, `Delete`, restart and recovery paths refuse at the fence
    (`persistent.go:107`, `:299`; `persistent_delete.go:40`; `persistent_restart.go:253`;
    `persistent_recovery.go:122`);
  - helper shutdown treats a fenced, running owner without a resume intent as an uncertain suspend:
    it reports `ErrRecoveryRequired` and kills the child (`persistent_checkpoint_shutdown.go:31`,
    `:64-69`).

  So after a settled abort the guest would run but could be neither stopped nor deleted, and the
  next helper restart would report it as recovery-required. S3 must add one shared predicate for
  "every checkpoint record of this owner is a settled suspend" and use it in the fence, in the
  checkpoint stop path and in the shutdown classification. For an owner that was itself resumed,
  the successor projection those paths read must accept the new suffixes too. **S3 must show stop,
  delete, restart and helper shutdown on real settled records**, not on stubs.

### 4.5 Crash consistency, step by step

| Point | State left | What happens next |
| --- | --- | --- |
| Before the abort intent (helper steps 1–3) | as before | a new probe or abort runs; idempotent |
| Helper crash, any step | the VMM is killed with the helper's control group (§1.4); the abort intent may exist | the next probe says **R4**; the abort lookup says `intent_without_result`; the CP moves to `suspend_recovery_required`. The RAM is lost, as it is today after any helper restart |
| Node crash after the intent, before the response | the helper finished or stopped at some step; the node journal has `Intent=true` | a replay with a fresh grant: step 1 returns the receipt; or step 2 re-classifies under its replay exception: the residue left is a subset of the observation, and a missing object is accepted only under the existing abort intent. If the guest is already `Running`, step 7 sends no `Resume` |
| Resume sent, response lost (2 s client cut) | VM `Running` or `Paused` | step 7 decides from `Inspect`. If still `Paused`, no receipt is written, the checkpoint stays `suspend_aborting`, and the next grant sends `Resume` again (a paused VM accepts `Resumed`) |
| Receipt written, CP complete lost | receipt on disk | the node re-posts the same receipt. The CP accepts identical bytes (`sameCheckpointJSON`) and refuses others |
| CP crash during complete | the transaction rolls back | the node retries; exactly-once release |
| Reboot at any point | RAM gone; a new node generation | grants refused before the manager. The inventory sees R4 or a settled triple (§5) |

### 4.6 Wire, migration and skew

**Migration** at the next free number: `0084` at this base, but recheck `migrations/` just before
merge, as #437 and #601 did. It is split by slice: part 1 is `0087` (S1, `suspend_failure`), part
2 is `0091` (S2: `suspend_recovery_required`, `suspend_probe`, `suspend_observation`), and S4 takes
the next free number for the abort states and columns. Together they add:

- `machine_checkpoints.state` values `suspend_aborting`, `suspend_aborted` and
  `suspend_recovery_required`. The current set is at
  `migrations/0052_checkpoint_ordinary_resume_recovery.sql:32`. `machine_checkpoint_active` (`:34`)
  gains `suspend_aborting` and `suspend_recovery_required`;
- columns `suspend_failure`, `suspend_probe`, `suspend_observation`, `suspend_abort_operation_id`
  (unique, references `operations`), `suspend_abort_command` and `suspend_abort_receipt`. They come
  with the pairing CHECKs of 0037, bounded `jsonb` objects of at most 65,536 bytes, and an
  update-guard trigger that keeps the receipt and observation immutable (as in 0049, 0063 and
  0067);
- `CheckpointStates` (`internal/machines/observability.go:301`) mirrors the CHECK, so it gains the
  three values.

**Helper routes:** `suspend-recovery-probe`, `suspend-abort`, `suspend-abort-lookup`,
`suspend-residue-dispose` (R4, S5). Also, the `suspend` 409 carries the existing failure cause
header.

**Node routes to the CP:** `suspend-failure`, `suspend-recovery-probe`, `suspend-recovery-observed`,
`suspend-abort-authorize`, `suspend-abort-complete`, `suspend-residue-authorize`,
`suspend-residue-complete`.

**New DTOs:** `SuspendFailureReport`, `SuspendRecoveryProbe`, `SuspendRecoveryObservation`,
`SuspendAbortCommand`, `SuspendAbortResult`, `SuspendResidueDisposal{Command,Result}`. The bytes of
`SuspendCommand` and `SuspendResult` do not change. `internal/revs3frozen` tests pin that.

**Skew:**

| Combination | Behaviour |
| --- | --- |
| New CP, old node (REV_S3/S4) | The CP hands the new phases only to a node whose heartbeat advertises the capability `checkpoint_suspend_recovery: 1` (the capability map at `internal/nodeclient/client.go:811-824`). Otherwise the CP behaves as today. An old node would refuse an unknown state anyway (`internal/nodeclient/checkpoint.go:739-740`) |
| Old CP, new node | `suspend-failure` and the probe answer 404. The node logs `unsupported` and drops them, as the CKP-12 report does (`internal/nodeclient/checkpoint_resume_failure.go:76-90`). Suspend retries stop on `intent_retained` either way, because they cannot succeed |
| New node, old helper | the helper routes answer 404. The node logs it, and the checkpoint stays held |
| Old helper on new on-disk records (downgrade) | unknown suffixes make the projection refuse (`internal/hostruntime/checkpoint_projection.go:545-546`), and REV_S3's reboot inventory refuses too. Fail closed |
| Old CLI or UI | the new states are unknown strings, and no action is offered |

## 5. Reboot inventory and teardown (CKP-06, CKP-02)

**Reboot inventory.** S5 makes these changes:

- It reads the three new suffixes beside the suspend records (`reboot_inventory_linux.go:658-673`).
- `len(suspends) != len(suspended)` (`:1014`) counts only **unsettled** suspends.
- It accepts a **settled abort**: intent, abort intent, aborted receipt.
  - The receipt's runtime identity must match `prepared` and `launched`, as `:1032-1035` does for a
    source exit.
  - The store must have no entry for the checkpoint ID.
  - Edges: abort intent → suspend intent → source route, and aborted → abort intent (the edge style
    of `:1037-1038`).
  - The owner is then the ordinary owner that was running at the reboot. Existing reboot retirement
    applies.
- It accepts a **settled failure**: intent and `.suspend-failed.json`, with the removed residue
  bound in the receipt. The owner is an ordinary dead owner.
- Any other suspend residue is still refused, but with a typed reason
  `RecoveryRefusalSuspendUnsettled` and the intent path, not the generic "incomplete checkpoint".
  After a reboot, R0/R1 no longer exist: every unsettled case is R4, and R4 can be settled offline
  by the residue disposal (no guest is involved).

**Shutdown.** No change. An uncertain suspend at shutdown still kills the live child and keeps the
intent (`persistent_checkpoint_shutdown.go:64-69`, `:16-24`). After the restart the case is R4.
Once an abort is settled, the owner shuts down like any running owner, but only after S3's settled
predicate (§4.4). At the base, shutdown would classify it as an uncertain suspend.

**Failed-installation teardown.** This design does not change the CKP-02 teardown or the M-C abandon
mode. They act on a whole install. They need the settled records only if they inventory one owner
at a time, and S5 gives them a typed member to accept. The frozen r4 teardown and its abandon
shapes bind exact `persistent-checkpoints/` record lists (for example
`internal/m3teardown/m5_abandon.go:676` and `:730-733`; #788's `w3pp-e4` shape binds exactly one
retained suspend intent). They fail closed on the new suffixes, so the next teardown revision must
bind the settled abort and the settled failure, as CKP-103 requires for its refusal records.

**W3″.** The stuck checkpoint `1189de3d…` on REV_S3 is **not** settled by this design. REV_S3 has
none of it, and the decision is to tear the install down with the abandon mode
(`docs/reports/m5-lab02-w3pp-2026-11-27.md:843`).

## 6. Observability

- **Helper.** `checkpoint_suspend_failure` gains a real stage from a fixed set: `pre_pause`,
  `pause`, `paused_check`, `outputs_absent`, `snapshot_create`, `copy`, `final_paused`,
  `network`, `publish`, `exit`, `receipt`. The refusal at `persistent_checkpoint_manager.go:114-118` gets its own class,
  `intent_retained`, so retries are no longer anonymous. The 409 carries the cause header. Probe,
  abort and disposal each log one bounded event with the class and the operation.
- **Lifecycle lookup.** A new typed answer, `persistent_runtime_suspend_unsettled`, with the class,
  the suspend operation and the checkpoint. It is modelled on `SuspendedRuntimeError`
  (`persistent_suspended_lookup.go:28-35`). The node logs it in place of `helper probe rejected`.
  The answer stays an error, so callers that do not handle it still refuse.
- **Node.** The node reports the typed cause once (`suspend-failure`) and stops calling `suspend`
  after `intent_retained`. That ends the 2 s `Checkpoint reconciliation incomplete` loop of W3″.
  Each phase logs one `helper_call` line with an outcome.
- **CP.** `suspend_failure`, the observation class and the abort receipt are visible in
  `shapebox user checkpoint` and the diagnostics. The checkpoint state gauges cover the new states.
  A new alert, `CheckpointSuspendUnsettled`, fires when a checkpoint stays `suspending` more than
  5 minutes, or `suspend_recovery_required` at all. It goes in `docs/runbooks/alerts.md`, with a
  runbook entry that names the class.
- **Audit.** Admission and completion of `checkpoint.suspend.abort`, and of the operator residue
  disposal.

## 7. Slices

Each slice is its own reviewed PR. Every slice runs:

- real PostgreSQL tests on the lab host (`LABCI_PG=1`);
- Linux-root store and manager tests in the guarded lab-host Docker runner.

Skips on native macOS earn no credit. Real-Firecracker evidence comes from lab02 windows run under a
runbook. Those windows use a frozen release that contains the slice. The fault that makes the
snapshot outlast the grant is the cgroup v2 `io.max` write limit with a lab-only `io` delegation
override (Q3, §8). Evidence from the fallback fault build (`-tags ckp105fault`) counts **only for
S0**: S1–S5 need the `io.max` method on a frozen release. If S0(c) shows that `io.max` cannot hold
the snapshot back, S1–S5 have no fault-path lab evidence until another frozen-release method
exists, and their slices record that gap instead of using the fault build.

| Slice | Content | Tests | Lab evidence |
| --- | --- | --- | --- |
| **S0** facts, test only | `classifySuspendResidue` and its DTOs, unused. A table of **every** return after `persistent_checkpoint_manager.go:210` and `checkpoint_backend_linux.go:170`, each mapped to its expected class. Fake backends extend `TestCheckpointPauseAndSnapshotFailureIsFinalAndNamed` (`internal/hostruntime/checkpoint_backend_linux_test.go:274`). The publication boundaries come from the store's `boundaryFault` points (`internal/checkpoint/store.go:609`, `:633`, `:637`, `:649`, `:654`) → R2 | Each return point gets its class. Mutants: drop the stage check, drop the provenance check, accept `nlink > 1`, treat a readable pidfd as alive, accept a residue name outside the fixed set; each is killed by a named test | Real-Firecracker v1.16.0 pins (lab window, Q3): (a) `Inspect` after a cut `CreateFullSnapshot` answers only after the snapshot finishes; (b) `Paused` → `Resumed` after a completed and after a cut snapshot leaves the same PID and start ticks with the guest `Running`; (c) the `io.max` limit (lab-only `io` delegation override) makes the snapshot outlast the 30 s grant. Only if it cannot, the `-tags ckp105fault` build cuts the create after `Pause`; that evidence counts for S0 alone |
| **S1** typed failure, no state change | helper stages and `intent_retained`; the cause header on suspend 409; the node stops retrying and reports `suspend-failure`; CP column `suspend_failure` (migration part 1), `shapebox` field, alert; typed lifecycle-lookup answer | Unit tests: stage mapping and the header bound. Node tests: no `suspend` call after `intent_retained`; a 404 is dropped. PG tests: the report is recorded once, a second differing one is refused, a different node or project is refused. Skew: old CP, old node | A fault window on lab02 with the `io.max` method on a frozen release (not the fault build): the typed stage `snapshot_create`, one report, no 2 s loop, the alert fires, `helper probe rejected` is replaced by the typed answer |
| **S2** read-only probe (built, §10.2) | helper probe route; node delivery behind the capability; CP probe and observed, the `suspend_recovery_required` transition for R2–R4 and unclassifiable (migration part 2) | Every class from S0 driven through real root records. Stale-challenge, wrong-scope and wrong-node grants refused. Authorization matrix: node B cannot probe node A's checkpoint, and project Y cannot read project X (`internal/httpapi/authz_node_matrix_integration_test.go`). An old helper's 404 is logged and changes nothing | The window from S1 (same `io.max` method), continued: the observation is R1 and its residue lists the two jail outputs. Nothing changes |
| **S3** host abort (built, §10.3) | helper `suspend-abort` and lookup; projection, `Suspend` and `Publish` rules (§4.4); clock sync; the receipt | The crash matrix of §4.5 at every step, with a fake Firecracker for the API and a real root store and journal. Replay returns the receipt. An expired grant is refused before the journal. A stale observation is refused. Residue identity substituted (inode swap, a hard link, a symlink) is refused. A publication trace that appears between probe and abort is refused. A second suspend of the same source is admitted only after the receipt. Stop, delete, restart and helper shutdown of a settled-abort owner, both a create-operation owner and a resumed one, through the settled predicate (§4.4). An old projection refuses the new suffixes. Mutants: resume before removal; removal before the store-trace check; the replay exception applied without an abort intent; removal outside the fixed set; a missing object accepted without the intent; settled intent still counted in `sourceSeen` | — (a host-only slice; its lab evidence comes with S4) |
| **S4** CP abort, end to end | migration states and columns; admission API and `shapebox`, admitted by a project writer only (Q1); authorize with historical authority; complete with exactly-once release, the suspend operation `failed` with its tenant-visible reason (Q2); node flush with the lost-response lookup. No automatic re-suspend: the tenant re-issues it (Q5) | PG state machine. A viewer and a platform operator without project membership are refused admission; the reason on the failed operation carries no host detail. Idempotency (same key, different body → conflict). Concurrent admission and delete or stop. The reservation released once. Machine desired and observed states. Operation statuses. The authorization matrix for every route through real records (the #590 lesson). Skew: no capability → no delivery | lab02 window with the S0 fault: suspend → `suspend_failure` → probe R1 → `abort-suspend` → `suspend_aborted`. The continuity tool (E.2 nonce) shows the **same guest boot ID, PID, start ticks and marker**, and its counter advanced: no resurrection. The jail outputs are absent and the store has no entry. The checkpoint reservation is released. Then a **tenant-issued** ordinary **suspend and resume of the same machine succeeds** (E.4/F.3) |
| **S5** D fallback and reboot | `suspend-residue-dispose` for R4 and `.suspend-failed.json`, admitted by the **platform operator only** (Q6), never by a project member; operator read of R2/R3, with R2 routed to the CKP-10 operator disposal (Q4); after the disposal the `recovery_required` machine leaves service **by delete only** (Q6): delete must accept a disposed R4 checkpoint, and no restart, start or `persistent-recovery` path may return it to service; inventory acceptance of settled triples and failures, and the typed refusal (§5) | Inventory golden tests for each settled shape. The typed refusal for each unsettled shape. Disposal crash between unlinks. Helper restart during an abort → R4 → disposal → dead owner. A project writer is refused the disposal; after it, start and restart are refused and delete succeeds | lab02: an abort window followed by a reboot. Reboot registration accepts the owner. A helper restart during a paused R1 → R4 → operator disposal receipt → the machine is `recovery_required`, its holds are kept until the delete, and the delete settles it |
| **S6** | R3 roll-forward: the helper rebuilds the receipt from the store's ownership proof (Q4, allowed); R2 routed into the CKP-10 operator disposal (Q4). Automatic abort admission is not adopted (Q1) | The rebuilt receipt equals what the lost write would have written, bound to the ownership proof; a missing or foreign proof refuses. R2 reaches CKP-10's disposal and nothing else | R3 needs a receipt-write fault; it has no frozen-release fault method yet (Q3 counts the fault build for S0 only) |

## 8. Owner decisions (2026-12-05)

The owner accepted the proposal of §4 (option B carried out as A, D as the fallback) and answered
Q1–Q6 on 2026-12-05. Q1 and Q3 were proposals in this document. The answers to Q2, Q4, Q5 and Q6,
and the evidence rule of Q3, were the coordinator's recommendations, which the owner accepted as
worded and may still override. The second part of Q6 was asked as a follow-up and answered
"delete only". The record is the [decisions brief, M4](../decisions-brief.md#m5-lab-track).

| Question | Decision | Where it applies |
| --- | --- | --- |
| **Q1. Who may admit the abort?** | A **project writer** (`member(..., true)`), as for the resume abort. No automatic admission, no operator-only rule | §3.2, §4.1, S4 |
| **Q2. What is the tenant told?** | The failed suspend operation carries a **tenant-visible reason**, not a separate event. Its content is the design's proposal for S4 (§4.1), not part of the decision: the fixed reason, the S1 stage and class, and the pause length, with no host detail | §4.1, S4 |
| **Q3. Lab fault method** | cgroup v2 **`io.max`** on the workspace device, applied to the session cgroup, with a temporary **lab-only `io` delegation override** (CKP-32's `KillMode` override is the precedent). Fallback, only if S0(c) shows `io.max` cannot hold the snapshot: the lab-only build `-tags ckp105fault`, never a release artifact. **Evidence from the fault build counts only for S0** | §7 (all lab columns) |
| **Q4. R2 and R3** | R3: the helper **may roll forward** and rebuild the receipt from the store's ownership proof. R2: **no typed collection**; it goes to the **CKP-10 operator disposal** | §3.4, §5, S5, S6 |
| **Q5. Who re-issues the suspend after an abort?** | **The tenant.** The CP never re-admits it | §4.1, S4 |
| **Q6. Who may admit the R4 residue disposal?** | The **platform operator only**. Afterwards the `recovery_required` machine **leaves service by delete only** (the tenant recreates it); no `persistent-recovery`, restart or start path returns it | §3.4, S5 |

The questions as they were asked:

- **Q1.** The default in S4 was a project writer, as for the resume abort. Alternatives: the platform
  operator only; or automatic once the observation is R0/R1. Automatic admission gives the best
  availability, but the CP would revert the tenant's desired state without being asked.
- **Q2.** The guest resumes with a clock jump, and the length of the pause is known. Its network
  sessions may have timed out. Should the failed suspend operation carry a tenant-visible reason, or a
  separate event?
- **Q3.** The helper unit delegates only `cpu memory pids` (`internal/serviceinstall/units.go:73`),
  so `io.max` needs the override. The limit may well not hold: `io.max` throttles block I/O, and
  Firecracker's buffered writes land in the page cache first; they are held back only through cgroup
  v2 writeback dirty throttling, which needs the `memory` and `io` controllers on the same cgroup, and
  only once the dirty limits are reached. S0(c) measures it. A fault build is not a frozen release,
  while §7 says lab windows use one; hence the evidence rule.
- **Q4.** For R3 (source exited, receipt lost), may the helper roll forward and rebuild the receipt
  from the store's ownership proof? For R2 (publication traced), is typed collection of the partial
  publication allowed, or does it go to the CKP-10 operator disposal?
- **Q5.** §3.3 makes a second suspend possible, but the abort sets desired `running`. Does the tenant
  have to ask again, or does the CP re-admit the suspend once?
- **Q6.** The R4 disposal removes the only remaining copies of the lost guest's memory, so it is
  irreversible. Is that a project writer, as for the abort, or the platform operator only? After it,
  which existing path returns the `recovery_required` machine to service?

## 9. Relation to existing designs

- [checkpoint-damaged-recovery.md](checkpoint-damaged-recovery.md) (CKP-10). The same rules apply:
  - a diagnosis that authorizes nothing;
  - a durable intent before the first unlink;
  - removal by identity;
  - a missing object accepted only under the intent;
  - holds released only at the terminal receipt.

  R2 publication traces go to its operator disposal (Q4, decided).
- [multi-generation-reboot-contract.md](multi-generation-reboot-contract.md) and
  [reboot-inventory-remaining-families.md](reboot-inventory-remaining-families.md). §5 adds two
  typed members and one typed refusal. It adds no new straddle class.
- [failed-installation-teardown.md](failed-installation-teardown.md) (CKP-02): unchanged (§5).
- SEC-15 ([report](../reports/sec-15-grant-replay-restart-2026-11-27.md)): the two new scopes join
  the replay matrix, so S2 and S3 extend its tests.

## 10. Implementation status (S0–S5b)

### 10.1 S0 and S1

[#850](https://github.com/Shapehost/shapebox/pull/850) builds S0 and S1 on
`codex/network-retention-integration` at `b70c904d`. It decides none of Q1–Q6.

**S0** (test-only; nothing calls it):

- `classifySuspendResidue` (`internal/hostruntime/checkpoint_suspend_residue.go`) and its
  durable reader (`checkpoint_suspend_residue_linux.go`).
- `checkpoint.Reader.PublicationTrace`. It reads the trace without the store lock and without
  the orphan sweep.
- A table that gives every return after the intent its class. Named tests cover the five
  §7 mutants.
- A process-death test at every Publish boundary.
- `testdata/firecracker-api-serialization.json`, which pins S0(a) to v1.16.0 and the lab
  binary digest. Every Firecracker version the helper accepts must equal the pin, or a
  source-scan test fails.
- The real-Firecracker test [passed S0(a) and S0(b) on lab02](../reports/firecracker-cut-2026-12-14.md).
  A skip gives no credit. S0(c) still needs the Q3 fault method.

**S1:**

- The eleven stages of §6 and the class `intent_retained`.
- The cause header on the suspend 409.
- The typed lookup answer `persistent_runtime_suspend_unsettled`.
- The node stops after a retained cause and reports `suspend-failure` once.
- Migration 0087, the `suspend_failure` column. It was proposed as 0086 and renumbered after
  #821 (CKP-06 D1) took 0086.
- The `shapebox user checkpoint` field. It shows only the stage and class.
- The alert `ShapeboxCheckpointSuspendUnsettled`.

**Differences from the text above:**

- **Retry refusal of a create-operation source.** For such a source, the retained-intent retry
  refused at `transitionSuspendParent` (`persistent_checkpoint_manager.go:95` at `6a969415`), not at
  `:98-101` at `6a969415`, so the refusal was untyped. That is the W3″ path. The retained-intent check now
  runs first. Only the error type changes: every case that refused still refuses.
- **When the node stops retrying.** It stops after any cause that leaves the intent retained:
  any of the eleven stages, or `intent_retained`. §6 says "after `intent_retained`". The
  stricter reading keeps the node from looping on `suspend-authorize`, which fails once
  `runtime_current` expires (W3″ from 16:34Z).
  The node still makes the read-only receipt lookup on each pass, but no authorize request
  and no suspend call. A receipt write whose directory sync failed (stage `receipt`) can
  leave a complete receipt that the lookup adopts (#850 review).
- **Where the node keeps its record.** The node keeps its retained-suspend record in a separate
  directory, `checkpoint-suspend-failures/`. The strictly decoded checkpoint journal is not
  changed.
- **Capture staging ownership.** R1 requires the capture staging to be owned by the helper, not
  by the runtime uid. The helper creates those files.
- **Class in the lookup answer.** The `class` (and `stage`) in the lookup answer is the
  failure cause that this helper process saw. After a helper restart it is `unknown`. The
  residue class comes with the S2 probe.
- **What the alert measures.** It fires when a checkpoint has been `suspending` for more than
  5 minutes, measured from the checkpoint's admission. `suspend_recovery_required` does not
  exist until S2.


### 10.2 S2

[#964](https://github.com/Shapehost/shapebox/pull/964) builds S2 on `codex/network-retention-integration` at `d5f993d2` (merged with `ca91ab36`), after the
owner decisions of §8. It changes no guest and releases nothing.

- **Helper.** `PersistentFleet.ProbeSuspendRecovery` (`internal/hostruntime/checkpoint_suspend_recovery_probe.go`)
  runs under the fleet's checkpoint-activity gate and the manager lock. It never creates a manager
  (a restarted helper's probe borrows the workspace lock, like the resume recovery probe). It reads
  the live owner first (`observeSuspendResidueOwner`: pidfd poll, `CheckpointRuntimeIdentity`, one
  bounded `Inspect`, `checkpoint_suspend_recovery_live_linux.go`), then the durable half (S0), and
  classifies with `classifySuspendResidue`. The route `checkpoints/suspend-recovery-probe` answers
  `SuspendRecoveryObservation`, or 409 `suspend recovery probe undecided` while `Inspect` is
  unanswered. A failed pidfd poll is also undecided, never an exit: the poll retries `EINTR`
  (`pidfdExited`, `internal/hostruntime/pidfd_probe_linux.go`), because reading a pending signal as
  an exit made a live owner look lost ([LNX-23](../security/findings-register.md#lnx-23)).
- **Grant scope** `linux_checkpoint_suspend_recovery_probe`: the probe digest, the node, the
  suspend's node generation and the **suspend** operation. Added to the SEC-15 matrices: the
  executiongrant family matrix, the part 4 helper route matrix (a ninth route), and a part 5 test
  that the probe and suspend grants are disjoint in both directions.
- **CP.** Migration `0091` (proposed as `0089`; #963 took that number, then #957 took `0090`) (state `suspend_recovery_required`, `suspend_probe`,
  `suspend_observation`, pairing CHECKs, guard trigger). Node routes `suspend-recovery-probe` and
  `suspend-recovery-observed`, both in the cross-node authorization matrix. The tenant view gains
  `suspend_observation` (class and time only). The admission, collection and transition-collection
  busy checks count the new state. Alert `ShapeboxCheckpointSuspendRecoveryRequired`.
- **Node.** The heartbeat advertises `checkpoint_suspend_recovery: 1`. Once the S1 report is
  `recorded`, the retained suspend's delivery asks for a probe at most every 30 s per agent, checks
  the grant and probe binding, asks the helper and posts the observation. Every outcome is logged
  (`checkpoint_suspend_recovery_probe`) and none fails the delivery.

**Differences from the text above:**

- **The probe's authority is historical at the helper too.** §3.2 has the helper's
  `checkpointAuthority` compare the current host generation with the suspend's, so that a reboot or
  a helper restart ends the authority. That fits the abort, not the probe: a helper restart changes
  the host generation, and R4 after a restart is exactly what the probe must observe. The probe route
  verifies the grant against the suspend's recorded generation (as `recovery-probe` does) and
  consults no current generation; the probe is read-only. For the same reason the CP does not require
  the node's `reported_generation` to equal the suspend's. The abort (S3/S4) keeps §3.2's rule.
- **The CP issues a probe only after the S1 report.** The checkpoint must be `suspending` with a
  recorded `suspend_failure`, no receipt, the machine still the suspend's source with desired
  `suspended`, no stop row, and both the machine and the checkpoint reservation held; and the node
  must advertise the capability.
- **An abortable observation can be replaced.** §4.2 records "the observation once". A held
  observation (R2, R3, R4, unclassifiable) is final and immutable. An abortable one (R0, R1) stands
  for 5 minutes, after which the CP may issue another probe: the owner can still be lost later (a
  helper restart turns R1 into R4), and S4 needs a fresh observation anyway. One probe has at most one
  observation.
- **Unaccountable state is answered, as unclassifiable.** S0 refuses to classify when the journal
  is unreadable or holds a foreign record, or when the session is not this suspend's source. The probe
  answers `unclassifiable` instead of no answer, so the CP moves the checkpoint to the held state: the
  CP already holds the typed failure, and a silent probe would leave the case unnamed.
- **Runtime identity.** The observation names the runtime identity and VM state only for R0/R1 (and
  R2 with a live owner); never for R3, R4 or unclassifiable.
- **Events and audit.** The held transition writes one `machine.runtime_observed` outbox event whose
  payload is the class and time only (the residue, store trace and runtime are host detail kept in the
  record), and no audit event: §6 audits the abort and the disposal, not an observation.
- **The node's retained-suspend record stays.** A held checkpoint is no longer delivered, but the
  node's journal record of the suspend (S1) stays until S4/S5 settle it, as it did after S1.
- **Old helper.** No `revs3frozen` fixture covers helper routes; the node test pins that a 404 from
  an older helper is logged and changes nothing.
- **Lab evidence** for S2 is not part of the PR (no lab02 window).

### 10.3 S3

[#982](https://github.com/Shapehost/shapebox/pull/982) builds S3 on
`codex/network-retention-integration` at `4b79667b`. It is host-only, as §7 says: no migration,
no CP route and no node delivery. Until S4 issues the command nothing reaches the abort, so the
slice changes no running system.

- **Helper.** `PersistentFleet.AbortSuspendReceipt` (`internal/hostruntime/checkpoint_suspend_abort.go`)
  runs §4.3 under the fleet's checkpoint-activity gate and the manager lock: receipt replay,
  re-classification against the command's observation (with the replay exception), the store-trace
  check, the `O_EXCL` abort intent, removal by identity (`removeSuspendResidue`,
  `checkpoint_suspend_abort_linux.go`), the second trace check, one `Resume`, the running and
  identity check, the bounded clock sync and the receipt. `LookupSuspendAbort` answers from the
  journal: the receipt, or `intent` without a result. The probe, the abort and the lookup share one
  fleet binding (`suspendRecoveryManager`), which never creates a manager.
- **Routes** `checkpoints/suspend-abort` and `checkpoints/suspend-abort-lookup`
  (`internal/localhelper/runtime_checkpoint_suspend_abort.go`). The refusals are typed 409 texts
  (`suspend abort observation stale`, `… publication traced`, `… owner lost`, `… undecided`), and
  the node's client maps them to typed errors.
- **Grant scope** `linux_checkpoint_suspend_abort`: the command digest, the node, the suspend's node
  generation and the **abort** operation; the helper also requires its current host generation to
  equal the suspend's (`checkpointAuthority`), so a reboot or a helper restart ends it before the
  manager. Added to the SEC-15 matrices: the executiongrant family matrix, the part 4 helper route
  matrix (a tenth route, a current-generation one), and a part 5 test that the abort, suspend and
  probe grants are disjoint in every direction.
- **Projection.** It reads the two new records (§4.4). A suspend with an abort receipt is settled:
  it leaves `suspends` (no capture budget, no compute, not in `sourceSeen`), its operation and
  checkpoint ID can never be reused, and a journal of settled suspends alone is no checkpoint
  history (`present` false). `Suspend` refuses an aborted operation or checkpoint
  (`ErrSuspendAborted`) and admits a new pair.
- **The settled predicate** (`settledSuspendJournal`) is the lifecycle fence's: a journal holding
  only complete, bound triples (intent, abort intent, receipt) passes it. The checkpoint stop path
  and the helper shutdown classification both start from the fence, so a create-operation owner
  stops, deletes, restarts and shuts down as an ordinary owner, and a resumed owner keeps the
  checkpoint stop path with the settled records beside it.

**Differences from the text above:**

- **The command embeds the observation**, not only its digest: the helper keeps no observation and
  must compare class, runtime and residue with it. `ObservationSHA256()` is derived. The command
  does not expire; the grant gives freshness, and the command must be issued within 5 minutes of
  the observation (S2's life of an abortable observation).
- **Where the receipt binds its grant.** At `resume_sent_at` when this attempt sent the `Resume`,
  else at `completed_at`; a replay binds at entry (CKP-100). After the send the steps run under
  their own 10 s bound.
- **The receipt has no `resumed` field**: a receipt exists only when the guest runs. `resume_sent_at`
  is set exactly when this attempt found the guest paused, so after an attempt that resumed and
  crashed before its receipt, the replay's receipt has class R0, no `resume_sent_at`, and still a
  clock sync (the observation was R1). `removed` is always the observed residue, all of it absent.
- **A missing object is accepted only under an intent an earlier attempt wrote.** An object that
  disappears during the attempt that wrote the intent refuses; the replay then accepts it.
- **`Publish` is not changed.** The refusal of an aborted ID is in `Suspend`, before any
  publication; the store has no journal to consult.
- **Reboot inventory and teardown are unchanged** (S5). A settled abort makes both refuse the owner
  (they know neither record name), so S5's inventory acceptance must land before or with S4. Before
  S4 no record can exist. An older helper refuses the names the same way (§4.6 downgrade row).
- **Firecracker serialization.** The abort relies on S0(a) as the probe does; S0's real-Firecracker
  test passed in isolation. Repeat it in the S4 window before enabling a lab abort.
- **No migration.** The CP's states and columns are S4's; the next free number is not used here.
- **Lab evidence:** none (§7: it comes with S4).

### 10.4 S5a

S5 as §7 lists it is the R4 residue disposal (helper, CP admission by the platform operator only,
migration, node delivery, delete only afterwards) **and** the reboot inventory and teardown
acceptance of settled records. That is more than one reviewable PR, and only the second half
blocks S4: until it lands, the reboot inventory, the teardown tools and older helpers all refuse an
owner with a completed abort (§10.3). So S5 is split:

- **S5a** ([#986](https://github.com/Shapehost/shapebox/pull/986), this section): host recognition of a **settled abort** (intent, abort intent,
  abort receipt) and the typed refusal of every unsettled suspend. It must land before or with S4.
- **S5b** (§10.5): the R4 disposal `suspend-residue-dispose` and `.suspend-failed.json`, its
  platform-operator admission, audit, grant scope, migration and node delivery; delete accepting a
  disposed R4 checkpoint and nothing else returning the machine to service (Q6); and the
  recognition of a **settled failure** by the same three consumers. Until S5b, a settled failure
  record does not exist, and every consumer below refuses any record name it does not know.

S5a was built on #982's branch and merged with the base after #982 merged. It adds no migration, route, grant scope or DTO, and changes no
writer: it only teaches three read-only consumers the records S3 writes.

- **Reboot inventory** (`reboot_inventory_suspend_abort_linux.go`). The persistent-checkpoints
  parser reads `.suspend-abort-intent.json` and `.suspend-aborted.json` with the projection's own
  validation. `inspectSuspendAborts` binds each abort to its exact retained intent (same digest, no
  `.suspended.json`), its receipt (`ValidFor`), the source route of this owner, and the source's
  prepared and launched runtime (`inventoryRuntimeMatches`, as §5 asks: the edge style of the source
  exit). The store must hold no entry for the checkpoint ID (no `<id>/`, `<id>.*`) and no capture
  staging may remain; the checkpoint ID is used by no other suspend and named by no resume. Edges:
  intent → source route, abort intent → intent, receipt → abort intent. The settled suspend then
  leaves `suspends`, so `len(suspends) != len(suspended)` counts only unsettled ones. Every other
  suspend residue refuses with the typed reason **`suspend_unsettled`** and the intent's path (a
  suspend intent without receipt or settled abort, or an abort intent without its receipt); a record
  that does not validate refuses `suspend_abort_record`, an unbound triple `suspend_abort_binding`.
- **Deleted owner.** A settled abort lifts the lifecycle fence, so the ordinary delete runs on the
  owner (S3). The deleted-owner adapter's family allowlist (decision B) now admits
  `persistent-checkpoints`, `checkpoint-captures` and `checkpoint-artifacts` exactly when the
  journal holds whole settled triples by name and nothing else, and the two roots are empty; the
  records are still bound by `inspectSuspendAborts`. Anything else beside a delete still refuses
  `deleted_owner_history`.
- **Drain** (`VerifySettledSuspendHistory`, `checkpoint_suspend_settled_drain.go`). The drain walk
  that `m3teardown`, the M5 teardown, `nodeteardown` (through `VerifyRuntimeWorkspaceDrained`) and
  `shapebox node network-recover` all call refused any owner with `persistent-checkpoints/` but no
  checkpoint cleanup. For an owner with no cleanup of any kind it now runs the new read-only
  verifier: the journal is whole settled triples (the projection reads them, `present` false), each
  bound to this owner, every removed jail output absent, the capture and store roots empty, and no
  other checkpoint family. Such an owner has no checkpoint history: its routes, runtimes, disks and
  guest files are judged by the ordinary rules, and only those three families are skipped.
  `VerifyCompletedShutdownHistory` dispatches the same way. A settled abort beside a lineage that
  later published is judged by the collected, ordinary-cleaned or transition-cleaned verifier as
  before; their projection already reads the settled records (S3).
- **`nodeteardown`** uses the inventory reader and the drain verifier above, and needs no change
  of its own.

**Differences from the text above:**

- **The frozen r4 teardown abandon shapes are unchanged.** §5 says the next teardown revision must
  bind the settled abort. The M5 runbook and its pinned teardown inputs are historical records
  since the M5 lab track completed (2026-12-06), so the abandon modes (`m5_abandon*.go`) keep their
  exact record lists and still refuse the new names. The non-abandon teardown drains through the
  walk above and accepts them.
- **A jail output left behind is refused, not typed.** The inventory refuses it as an unconsumed
  file (the generic reason), the drain verifier as a non-empty owner; neither names it.

**Tests** (Linux root, real records written by S3's record shapes, production `StopAuthorized`
and `Delete`): inventory acceptance of one and two settled aborts, a stopped and a deleted settled
owner, and a settled abort beside a **published** (store `Publish`, provenance, ownership),
source-exited and resumed checkpoint; typed refusals for an intent alone, an abort without receipt,
a receipt without abort, an abort of another checkpoint, a receipt of another abort, a tampered
receipt, a foreign runtime, a store entry or stage directory, remaining capture staging, a remaining
jail output, a reused checkpoint, and look-alikes beside a delete. Drain: the settled verifier, the
shutdown verifier and, through the serviceinstall test binary, the installed drain walk and upgrade
preflight over a stopped and a deleted settled owner and a control; look-alikes refused; a settled
abort beside a collected history accepted by the collected verifier and refused once unsettled.

**Lab evidence:** none (host-only; the S4 window covers it).


### 10.5 S5b

S5b ([#989](https://github.com/Shapehost/shapebox/pull/989), this section) builds the second half of S5 as §10.4
split it, on `codex/network-retention-integration` after S5a ([#986](https://github.com/Shapehost/shapebox/pull/986)) and CKP-10 S1
([#988](https://github.com/Shapehost/shapebox/pull/988), migration `0093`) merged: the R4 residue disposal end to end, its
platform-operator admission (Q6), and the recognition of a **settled failure** by the three
consumers S5a taught the settled abort. Nothing returns the machine to service: it leaves by delete
only.

- **Helper.** `PersistentFleet.DisposeSuspendResidueReceipt`
  (`internal/hostruntime/checkpoint_suspend_residue_disposal.go`) runs under the fleet's
  checkpoint-activity gate and the manager lock, through S3's `suspendRecoveryManager` (it never
  creates a manager): receipt replay; refusal of a suspend an abort settled; re-classification (a
  live exact owner refuses `owner live`: R0/R1 go to the abort); the store-trace check before
  anything is written (R2 refuses `publication traced`: the capture staging is CKP-10's input,
  Q4); the class must be R4 and the residue equal to the observation (a subset only under this
  command's earlier intent); the `O_EXCL` intent `<suspend>.suspend-dispose-intent.json`; removal by
  identity with S3's `removeSuspendResidue` (fixed names only, `AT_SYMLINK_NOFOLLOW`, regular file,
  device, inode, size, `nlink == 1`, owner; a missing object only under an earlier attempt's
  intent; the capture directory is removed only when empty); the second trace check; the receipt
  `<suspend>.suspend-failed.json`. No guest action. `LookupSuspendResidueDisposal` answers from the
  journal: the receipt, or `intent` without a result.
- **The dead owner's jail.** After a helper restart there is no session, so S2's probe never named
  the jail outputs of an R4 owner, although they are on disk. `openSuspendSourceJail`
  (`checkpoint_suspend_residue_disposal_linux.go`) opens
  `persistent-disks/<start>/jails/firecracker/<start>/root` beneath the workspace descriptor, one
  `O_NOFOLLOW|O_DIRECTORY` component at a time, and requires the directory the source's prepared
  ownership record pinned (device and inode); a missing tree is "no jail", a link, a substituted
  directory or a missing record beside an existing jail refuses. The probe (no session) and the
  disposal both use it, so the R4 observation now names the jail outputs and the disposal removes
  exactly what it names.
- **Route and grant.** `checkpoints/suspend-residue-dispose` and `…-lookup`
  (`internal/localhelper/runtime_checkpoint_suspend_residue_disposal.go`), typed 409 texts (`…
  observation stale`, `… publication traced`, `… owner live`). Grant scope
  `linux_checkpoint_suspend_residue_disposal`: the command digest, the node, the suspend's node
  generation and the **disposal** operation. Its authority is **historical**, like the probe's
  (§10.2): R4 is exactly the owner a helper restart or a reboot lost, and no guest is involved, so
  the helper consults no current generation. A fresh receipt binds the grant at its completion, a
  replay at entry (CKP-100). Added to the SEC-15 matrices: the executiongrant family matrix, the
  part 4 helper route matrix (an eleventh, historical route), and a test that no suspend, probe,
  abort, resume-abort or cleanup grant reaches the disposal and the disposal grant reaches neither
  the abort nor the probe.
- **Settled failure.** A suspend intent with a disposal intent and its receipt (and possibly the
  abort intent a helper crash left, §4.5) is settled (`settledSuspendShape`). The projection moves
  it to `settledSuspends`; a journal of settled suspends alone is no checkpoint history.
  `checkpointLifecycleFence` keeps refusing an owner with a settled failure (start, restart, stop,
  cold paths, shutdown classification); the new `checkpointRetirementFence` admits it for the two
  paths that take a dead owner out of service, the operator's dead-owner retirement
  (`RecoverStopped`, `shapebox node runtime-recover`) and `Delete`.
- **Reboot inventory, deleted owner, drain.** `inspectSuspendAborts` binds each settled failure to
  its exact retained intent, its receipt, this owner's source route and a store and capture staging
  without any entry for its checkpoint (typed `suspend_disposal_record`, `suspend_disposal_binding`;
  an unfinished disposal is `suspend_unsettled`). The deleted-owner allowlist and
  `VerifySettledSuspendHistory` accept the settled-failure shapes beside the settled abort.
- **CP.** Migration `0094`: the table `checkpoint_suspend_residue_disposals` (issuer, command,
  receipt; guards refuse any change but the first receipt, DELETE and TRUNCATE) and the terminal
  state `suspend_disposed` (in `machine_checkpoint_active`; entered only from
  `suspend_recovery_required` with a completed disposal, never left). Admission
  `POST /v1/projects/{p}/machines/{m}/checkpoint-suspend-residue-dispose` (`GET` reads it), step-up
  sensitive: a **platform operator** with write membership of the project, as every checkpoint
  operator family; a project writer who is not one gets the typed `403
  platform_operator_required` (`ErrPlatformOperatorRequired`), anyone else the unknown answer. It
  needs the held `owner_lost` observation of the machine's source (historical authority as in
  §10.2), both holds, no stop row, and a node advertising `checkpoint_suspend_residue_disposal`;
  one disposal per checkpoint, idempotent by key. SEC-07: the admission records
  `checkpoint.dispose` with family `machine.checkpoint.suspend-residue-dispose`. Node routes
  `suspend-residue-next`, `suspend-residue-authorize` (issuer re-checked) and
  `suspend-residue-complete`, all in the cross-node authorization matrix. Completion, once (identical
  bytes replay): the checkpoint becomes `suspend_disposed`, the disposal operation `succeeded`, the
  suspend operation `failed` with reason `suspend_residue_disposed`. **Nothing is released**: the
  machine stays `recovery_required` with both reservations.
- **Delete only.** The ordinary `Delete` admits a `recovery_required` machine whose checkpoint is
  `suspend_disposed` with its receipt, bound to the current source, when that checkpoint's
  reservation is the machine's only checkpoint hold; no stop row is created (nothing runs).
  `AuthorizeDelete` and `CompleteDelete` accept it; the completion binds the delete receipt to the
  suspend source's profile and to a time after the disposal, and releases the machine reservation
  and the checkpoint reservation (proof `kind=checkpoint_suspend_residue_disposal`). Start, resume,
  suspend, stop and the checkpoint delete stay refused.
- **Node.** `ReconcileSuspendResidueDisposals` runs in the resume-disposal worker: next, a journal
  record in `checkpoint-suspend-disposals/` (the checkpoint journal is unchanged), the grant
  binding check, the durable intent before the helper call, one lookup after a lost response, the
  receipt posted once; a record is removed once the CP acknowledged its receipt, so the 64-record
  bound limits retained work, not the node's lifetime number of disposals (review of #989). The heartbeat advertises the capability when the helper disposal and lookup
  are installed.

**Differences from the text above:**

- **The operator acts in the project.** Q6 says "platform operator only". As every other checkpoint
  operator route, the admission needs both the platform-operator flag and write membership; a
  platform operator outside the project gets the unknown answer.
- **The dead owner is retired by the existing operator path.** The disposal does not stop or retire
  the owner. The host delete needs a stopped record, which a lost owner gets from
  `shapebox node runtime-recover`; the retirement fence admits it beside a settled failure. The control
  plane ignores the stopped observation (a `recovery_required` machine is sticky), so the retirement
  does not return the machine to service.
- **No completion audit event.** Like the other operator families, only the admission is audited;
  their completion events wait for the written rule of the audit design §8 (SEC-07).
- **The node's retained-suspend records stay.** The S1 record of the suspend and its checkpoint
  journal record are not pruned by the disposal (as after S2).
- **Lab evidence:** none (no lab02 window).
- **A held observation that no longer matches has no exit (review of #989).** The CP probes a
  checkpoint only while it is `suspending` (S2), so a held `owner_lost` observation is final, and
  the disposal needs the residue to equal it. If the residue changed after the observation was
  recorded, every disposal refuses `observation stale` and the machine stays `recovery_required`
  with both holds. Known causes: an observation recorded by an S2 helper, which named no jail
  outputs of a lost owner, while those outputs are still on disk; a device number of the jail or
  capture filesystem that changed across a reboot; anyone removing a residue file by hand. This is
  the same gap as S4's refused abort: a re-probe of a held checkpoint, or an operator path out of
  it, is left to S6 or a later slice. Nothing runs in production yet, so no checkpoint is in
  this state.

### 10.6 S4

S4 ([#990](https://github.com/Shapehost/shapebox/pull/990)) builds the control-plane abort of §4.1 and §4.3 on `codex/network-retention-integration` at
`e4043325` (#986 merged), merged with the base at `e65da236` (#988). The owner decisions apply as worded: a project writer admits it (Q1);
the failed suspend operation carries the tenant-visible reason (Q2); the tenant re-issues the
suspend (Q5).

**Disabled by default.** The helper's abort (S3) relies on S0(a): that Firecracker v1.16.0 serves
one API request at a time, so an answered `Inspect` proves a cut `CreateFullSnapshot` has
finished and cannot re-create its outputs after the abort removed them. S0's real-Firecracker test
passed in isolation (§10.1). The control plane admits no abort, signs no abort grant and hands out no
admitted abort unless its configuration sets `"checkpoint_suspend_abort": true`
(`internal/config/config.go`; `Store.SetCheckpointSuspendAbort`). The operator guide
([failed suspend abort](../operator/checkpoint-suspend-abort.md)) says to keep it off outside a lab
pending installed recovery evidence. Re-pin after every Firecracker upgrade.
The tests enable it. An abort admitted while it was on stays `suspend_aborting`, with every hold,
if it is turned off; a receipt or refusal the node already holds is still accepted.

- **Migration** `0094_checkpoint_suspend_abort.sql`: the next contiguous number at commit time,
  after #988 took 0093 (proposed as 0093). S5b ([#989](https://github.com/Shapehost/shapebox/pull/989))
  also claims 0094; whichever merges second renumbers. States
  `suspend_aborting` (in `machine_checkpoint_active`) and `suspend_aborted` (terminal, not in it);
  columns `suspend_abort_operation_id` (unique, references `operations`), `suspend_abort_command`,
  `suspend_abort_receipt`, `suspend_abort_refusal`, `suspend_abort_refused_at`; pairing CHECKs, among
  them that the command embeds the recorded `suspend_observation` exactly; the 0091 held-state CHECK
  also admits a refused abort; and an update guard that makes command, receipt and refusal
  write-once, keeps a settled abort settled, admits the abort only from `suspending` and lets
  `suspend_aborting` leave only by its receipt or refusal. `CheckpointStates` gains both states.
- **Admission** `POST /v1/projects/{p}/machines/{m}/checkpoint-suspend-abort` with a key
  (`AbortCheckpointSuspend`, `internal/machines/checkpoint_suspend_abort.go`); `shapebox user
  checkpoint-suspend-abort` (the flat verb style of `checkpoint-abort`, not §4.3's `checkpoint
  abort-suspend`); the web UI's **Cancel failed suspend and resume**, offered when the machine list's
  derived `suspend_abortable` is true. Order: project writer (`member(..., true)`), the machine in
  the project, the key's advisory lock and replay, the flag, the project quota row, the node row
  under `lockAdmissionNode` (CKP-104: a revoked node refuses), the machine row, the reboot fence,
  the `suspending` checkpoint, the historical authority below, the node capability
  `checkpoint_suspend_abort`, and a recorded abortable observation no older than
  `SuspendAbortObservationLife` (5 min). It writes the operation
  `machine.checkpoint.suspend_abort`, `SuspendAbortCommand{operation, observation, issued_at}` and
  the audit event `checkpoint.suspend.abort`. Typed refusals keep the 409 class with a reason:
  `suspend_abort_disabled`, `suspend_abort_node_unsupported`, `suspend_abort_observation_expired`.
- **Historical authority** (`checkpointSuspendAbortCurrent`, §3.2): the recorded failure and no
  suspend receipt; the machine still the suspend's source (operation, assignment, epoch,
  generation), desired `suspended`, observed `running` or `recovery_required`; no stop row; machine
  and checkpoint reservations held; the node not revoked and reporting the suspend's node
  generation. No qualification freshness, `runtime_current` or `observed_at`.
- **Grant** `suspend-abort-authorize`: the same authority, the flag and the capability; scope
  `linux_checkpoint_suspend_abort`, the command digest, the node, the suspend's node generation and
  the abort operation, 30 s.
- **Delivery.** `checkpoints/next` hands out `suspend_aborting` first (with cleanup and the other
  releases) and only while the flag is on and the node advertises the capability. The node
  (`internal/nodeclient/checkpoint_suspend_abort.go`) journals the phase `suspend-abort`, looks the
  abort up once, checks the grant's binding, journals its intent, calls the helper and journals the
  receipt or the typed refusal before telling the CP; after a lost response it adopts only a
  receipt of exactly this command. On the acknowledgement it drops the retained suspend's own
  journal record (and with it the S1 failure record).
- **Completion** `suspend-abort-complete` (`CompleteCheckpointSuspendAbort`), once; an identical
  receipt replays, any other conflicts. In one transaction: `suspend_aborted`; the checkpoint
  reservation released with the proof kind `checkpoint_suspend_abort`; the suspend operation
  `failed` and the abort operation `succeeded`, both with the tenant-visible reason; the machine
  desired and observed `running` with a fresh observation; idle-wake fields cleared; the node's
  completion audit event. The machine reservation stays. The completion does not re-check the
  node generation: the receipt is a durable host fact, and a reboot after it must not strand it.
- **Tenant-visible reason** (`CheckpointSuspendAbortReason`): `reason` `suspend_aborted`, the S1
  `stage` and `class`, `guest_paused`, `paused_at_most_seconds` (from the suspend command's issue to
  the resume, an upper bound) and `clock_sync`. No residue, runtime identity, errno or message. The
  tenant view of the checkpoint (`TenantView`) drops the command and receipt and keeps the summary
  `suspend_abort{operation_id, admitted_at, outcome, refusal, reason}`.
- **Refusal** `suspend-abort-refuse` (`RefuseCheckpointSuspendAbort`): S3's typed final answers
  `observation_stale`, `publication_traced` and `owner_lost`. The checkpoint becomes
  `suspend_recovery_required`, the machine `recovery_required`, the abort operation `failed` with
  the class; every hold and the suspend operation stay. `undecided` and every other error are
  retried with a fresh grant.
- **Competing writers.** While `suspend_aborting`: suspend, collect and transition collect count it
  busy; delete is refused by the held checkpoint reservation; checkpoint delete by the missing
  suspend receipt; stop by the desired state. A settled `suspend_aborted` checkpoint is skipped like
  a canceled discovery by checkpoint cleanup, transition cleanup, ordinary-recovery accounting,
  reboot ownership, reboot retirement and collection busy checks, the cleaned-owner check and the
  maintenance plan. The review of #990 (rv990) found two more readers that counted it: the transition
  cleanup delivery's lineage count (`transitionCleanupLineage`), which refused every cleanup grant
  after an abort, re-suspend and transition; and the deleted-owner reboot registration and
  collection (`rebootDeletedOwnerRead` and the 0086 trigger `require_deleted_reboot_collection`,
  replaced in this migration), which refused a deleted machine with a completed abort as
  checkpoint history (`deleted_owner_scope`). Both now skip a settled abort whose checkpoint
  reservation is released, as the host side (S5a) already does.

**Differences from the text above:**

- **A stale observation is held, not re-probed.** §4.3 has the helper refuse a stale observation
  and the node probe again. The CP keeps one abort per checkpoint (one command column, write-once),
  so S4 treats every typed helper refusal as final and holds the checkpoint; a stale abortable
  residue is unexpected under the manager lock (§10.3) and is routed with the held classes.
  Review of #990: this fails closed (every hold stays, alert `ShapeboxCheckpointSuspendRecoveryRequired`)
  but leaves the checkpoint without a product exit, for every refusal class: the recorded observation
  stays the abortable one, so the probe is not issued again (it needs `suspending`) and the R4 disposal
  of S5b ([#989](https://github.com/Shapehost/shapebox/pull/989)), which admits an `owner_lost`
  observation only, does not take it. Accepted for a feature that is off by default and lab-only; S5b
  or S6 must admit a refused abort (at least `owner_lost`) before the key is turned on outside a lab.
  An admitted abort whose node is revoked or reports another generation before it settles is stuck
  `suspend_aborting` the same way; alert `ShapeboxCheckpointSuspendAbortStuck` covers it, since
  `ShapeboxCheckpointSuspendUnsettled` counts only `suspending`.
- **The abort command carries `issued_at` no earlier than the observation**, because the helper may
  stamp its observation up to 5 s ahead of the CP clock (S2) and the command must not predate it.
- **The suspend-recovery probe is not re-issued** once an abort is admitted: its authority requires
  `suspending`.

**Tests.** PostgreSQL (`internal/machines/checkpoint_suspend_abort_integration_test.go`): end to
end with refusals while disabled, to a viewer, to a platform administrator without membership and
without the capability, nothing written; admission, audit, replay; delivery only while enabled;
grant binding and its refusal to another node and after a node generation change; exactly-once
completion, release and reason with no host detail; tenant view; immutability; the tenant's new
suspend. R0 reason. Refusal holds. Races: concurrent admissions admit one; delete, checkpoint
delete, stop and suspend refused while aborting; delete after; revoked node at admission, grant and
completion; expired and held observations. Schema pairs. Migration test
`migrations/checkpoint_suspend_abort_integration_test.go`. Node: delivery and intent before the
helper call, lost response and adoption, a foreign lookup refused, refusal journaled and its lost
acknowledgement replayed, undecided retried, every grant mismatch, journal validity. The
authorization matrices: the tenant route, and the three node routes in the cross-node matrix.
SEC-15: the abort scope was added to the matrices by S3; S4 adds no scope.

**Installed S4 evidence:** none. The S4 window of §7 (fault, probe R1, abort, continuity, the tenant's new
suspend) must also run S0's real-Firecracker test first, and only then may an installation turn
`checkpoint_suspend_abort` on.
