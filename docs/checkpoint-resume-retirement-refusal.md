# Resume retirement refusal settlement (CKP-103)

The original settlement has unit, Linux helper and lab-host PostgreSQL
coverage. The [S6 decision](decisions-brief.md#storage-and-retention)
adds one refusal reason for a missing provenance match. Neither the
original settlement nor this extension has installed acceptance evidence.

## Problem

`RetireCheckpointResume` moves a checkpoint to `resume_retiring` when it admits the retirement of a claimed resume attempt. The helper's preparation then compares several things against its own state:

- the command's operator-supplied `ExpectedOwnership` against the protected store ownership (`sameOwnership`);
- the command's historical helper and provenance digests against its configured retirement policy;
- the machine's manager session against the retained exited source session.

Without a typed outcome, a permanent mismatch leaves the retirement unsettled.

- A second retirement is refused.
- Checkpoint collect, reboot retirement and reboot collection all refuse.
- The attempt's copy budget and the checkpoint reservation stay charged.

Before this change, the only exit was the installation-wide r4 abandon teardown.

## Settlement

A helper can publish a durable **refusal** before any retirement history
of the attempt exists. The control plane can settle the retirement back
to `resuming` only if no execution row exists and the receipt meets the
[settlement checks](#control-plane).

The checkpoint then looks exactly as it did before admission:

- the same claimed attempt and resume command;
- the same copy budget;
- the same machine and checkpoint reservations;
- no released compute.

A corrected retirement of the same attempt can then be admitted within the refusal limit. It must pass all preparation and execution checks.

The settlement releases nothing. In particular, it never releases a copy that a retirement intent might reference. Once such an intent may exist, the completion path is the only exit.

### Typed refusals

The helper decides a refusal under the manager lock and the checkpoint abort lock, which it already holds for preparation. A retirement session holds the manager lock for its whole life, so no session or execution of this checkpoint is in progress, and none can start until the refusal is durable.

| Reason | Condition |
|---|---|
| `historical_policy_mismatch` | A configured and audited policy names other historical helper or provenance digests than the command. A missing or unaudited policy is not typed. |
| `historical_provenance_not_found` | Under policy version 2, the helper verifies a nonempty protected capture history and finds no capture matching the supplied provenance digest (R2a). |
| `expected_ownership_mismatch` | The store ownership record is readable and differs from `ExpectedOwnership`. This is `checkpoint.ErrOwnershipMismatch`, which still matches `ErrConflict`. A missing or unreadable record is not typed. |
| `active_session` | The manager holds a live session other than the retained exited source session of this checkpoint. This is the W3c shape before #555. |

Any other preparation error is returned as before.

The refusal is written only when none of the following exist for the attempt:

- the retirement intent;
- the retirement receipt;
- the disposal receipt;
- the quarantine plan;
- the quarantined tree;
- the disposal intent.

Every existing parent directory must be a trusted directory. If any of these exist, the original error is returned and no refusal is written.

### Provenance no-match under policy version 2

Only a verified negative result in [current provenance preparation](../internal/hostruntime/checkpoint_resume_retirement_current_linux.go)
qualifies. The bounded directory must contain complete capture and
acceptance pairs. The helper validates the protected capture data and
the issuer and node bindings of each acceptance. It requires a successful
directory sync and stable directory identity and change time.

An empty or unreadable directory, orphan record, malformed entry,
invalid acceptance or failed durability check cannot establish a no-match.
A generic `ErrNotFound` is insufficient. A matching capture that fails
the helper, generation, compatibility or time checks cannot produce this
reason either. The existing [no-history gate](../internal/hostruntime/checkpoint_resume_retirement_refusal_linux.go)
still applies.

A missing match can reflect either a wrong command digest or a lost
capture pair. Check independent qualification evidence before admitting
a new retirement. Use the correct digest only if the matching capture
and acceptance are retained. If the required evidence is gone, preserve
the journals and escalate. Repeating guesses consumes the refusal budget
and cannot reconstruct a capture.

### Durable receipt

The refusal follows the receipt pattern of #654, #656 and #658:

- **Stamp.** The deadline is decided once, by `receiptCompletionTime`, before the receipt. No check follows the stamp.
- **Location.** The receipt is `checkpoint-resume-retirement-refusals/<retirement operation>.json`. The file is root-owned and 0600; the directory is 0700. It is published by a no-replace rename from staging in the same directory, and fsynced.
- **Tombstone.** It is read before any other check of a later preparation of the same command. A refused command stays refused, even if the policy later names its digests. Execution also refuses a command that has a refusal, before it drops the retained source or writes the intent. A refusal read back from disk is replayed or reported by lookup only after its directory is fsynced again, because the writer's rename may have outlived a failed or skipped directory fsync.
- **Replay marker.** A replay is returned with `ExecutedReceipt.ExistingResultSHA256`. Only the executor sets it, from its own disk, and it never crosses the wire.
- **Handler.**
  - The entry check is unchanged.
  - A fresh refusal must be stamped under exactly this preparation request, at or after the grant's issue time and before the preparation's expiry. The grant is then re-verified at the refusal's stamp, so a response built after the grant expires is still decided by its receipt.
  - A marked replay is verified at entry.
  - A marker that does not name the returned refusal is refused.
  - The answer is `409` with `{"version":1,"refusal":…}`.
- **Lookup.** `resume-retirement-refusal-lookup` binds the node, lock-free, before the executor takes any lock. Another node's command is answered `403`, the same as the existing retirement lookup.
- **Node.**
  - It adopts a typed refusal that binds its command.
  - After any other preparation error, it does exactly one refusal lookup in that delivery.
  - It never adopts a refusal once it has obtained execution authority (`Intent`).
  - The refusal is journaled before it is posted. A lost ACK is replayed every pass without calling the helper.
  - A refused ACK never blocks other pending completions.

### Control plane

`/v1/nodes/checkpoints/resume-retirement-refuse` (`RefuseCheckpointResumeRetirement`) works as follows.

**Node binding.** The route uses `checkpointNode`:
- an unlocked node pre-check runs before any lock;
- another node's checkpoint and an unknown checkpoint get the same `403`.

The cross-node matrix row reaches the node binding: the victim's own certificate gets `409`, and another node gets `403`.

**What it accepts.** A refusal is accepted only when all of these hold:
- it binds the current retirement command of the checkpoint;
- the retirement has **no execution row**. The control plane therefore never signed an execution grant for it, and no helper could have executed it;
- the retirement has a stored preparation request, and the refusal is bound to it:
  - stamped under that request, inside its window; or
  - stamped before that request was issued, which is a replay of an earlier request's refusal;
- the stamp is not in the future.

**What it changes.** In one transaction:
- the retirement row records `refusal` and `completed_at`;
- the checkpoint returns to `resuming`;
- the retirement operation becomes `failed`.

The claimed resume operation, the machine, the reservations and the attempt row are unchanged. An exact replay answers `replayed: true`. A different refusal, or a refusal of a completed retirement, is a conflict.

**Bound.** At most 16 refused retirements per attempt are kept. The 17th admission is refused.

**Migration `0075`** is unavoidable, because `resume_operation_id` was `UNIQUE` and the retirement row is immutable: a corrected retirement of the same attempt could not be inserted. The migration:
- adds a `refusal` column;
- requires exactly one outcome per settled row (`completed_at` with `result` or `refusal`);
- replaces the unique constraint with a unique index on `resume_operation_id` restricted to rows `WHERE refusal IS NULL`;
- keeps refused rows immutable;
- refuses a refusal beside an execution row, in its trigger.

Upgrade changes no existing row. The current view (`checkpointColumns`), the machine list (`Store.List`), the resume replay, the disposal-reference reads and the reboot busy queries all ignore refused rows.

## Interaction with existing paths

- **Typed resume disposal (#213/#215).** It needs a completed retirement. A refused retirement has no receipt, so its disposal admission is refused as before. After a corrected retirement completes, disposal works unchanged and releases the copy once, at its own receipt. This is tested after a refusal.
- **Reboot retirement and collection.** A `resuming` checkpoint is unfinished machine authority, so both still refuse until the attempt is retired or resolved. This is the pre-admission behaviour. Refused rows no longer count as unfinished retirements.
- **Reboot inventory.** It accepts the refusal family only as root-owned 0600 files under a 0700 directory, named by a retirement operation. Each file must be a valid refusal of a claimed resume command of the same owner, and never of a command that has a retirement intent. Each is registered as a `result` node. The graph's node kinds are a registration contract, so they are unchanged. Reboot collection removes it with the owner's storage.
- **r4 abandon teardown, frozen REV_S3 tooling.** It is not changed. `internal/m3teardown/m5_abandon.go:11` still says "the CP has no cancel for resume_retiring", which is accurate for the REV_S3 control plane it binds. On an installation that has used this settlement, it fails closed:
  - A refused row has `completed_at` set, so it is not an incomplete retirement. It is listed in `retirements_of_open_checkpoints` with `result_recorded=false`, which no abandon spec binds.
  - The helper-side teardown inventory does not know the refusal family.

  The next teardown revision should bind both.

## Compatibility

The original #674 compatibility matrix describes pairings with REV_S3.

| Pairing | Behaviour |
|---|---|
| REV_S3 node, this helper | The node ignores the 409 body. The tombstone keeps later preparations refused, which is still a refusal. |
| This node, REV_S3 helper | The node gets a plain 409. Its one lookup fails on the unrouted path, and the preparation error is kept. |
| This node, REV_S3 control plane | The refuse route is unrouted (`403 invalid_origin`). The journaled refusal is retried every pass without blocking other work. |
| REV_S3 node, this control plane | The node never posts a refusal. |

A control plane predating migration `0075` cannot start against that
upgraded database. The Q8 reason adds no further migration. Policy
version 2 still uses a version 1 command and a version 1 refusal.
The [reason validator](../internal/hostruntime/checkpoint_resume_retirement_refusal.go)
is shared across components.

**Rollout for Q8.** Verify support in the control plane, node, helper and
reboot inventory reader before relying on this reason. A helper without
Q8 leaves a missing match untyped. A node without Q8 rejects an unknown
reason in the response or lookup. A control plane with migration `0075`
but without Q8 rejects the settlement even though the schema is compatible.
Preserve the journaled refusal for replay on compatible components.

Before rollback, account for [node journals](../internal/nodeclient/checkpoint_resume_retirement.go),
[helper tombstones](../internal/hostruntime/checkpoint_resume_retirement_refusal_linux.go)
and [reboot inventory](../internal/hostruntime/reboot_inventory_resume_retirement_linux.go).
Older readers can reject the new reason even after settlement. Never
remove or rewrite these records to force a downgrade. Replacing a running
helper can itself break the historical executable identity required by
policy version 2. A rollout cannot guarantee recovery of an existing claim.

## Remainder (CKP-103 partial)

- **A retirement with an execution row.** If execution authority was granted and the helper then refuses permanently before any intent, the retirement still has no exit. This is fail-closed and the copy is still held.

  The tombstone makes this case permanent. Before this change, such a retirement could still complete if the refusing condition went away: the operator restores the policy, or the helper restart drops a stray session. Now the helper's refusal tombstone refuses every later preparation of that command, so only the r4 teardown is left. Reaching this case needs execution authority to be granted, the execution not to run inside that preparation session, and a typed mismatch to appear before the next preparation. The review of #674 judged this rare and fail-closed, and recorded it here.

  Helper locking would make a refusal safe here too: a refusal holds the manager lock that every session holds, and a tombstoned command cannot get a new session. The owner retained the control plane’s own never-granted requirement in S6.
- **Permanent preparation failures that are not typed.** These include a missing or unaudited policy, incomplete version 2 evidence, a matched capture with incompatible bindings, a compatibility change, and network residue. They still need the r4 teardown.
- **Destructive abandon.** Releasing a claimed attempt's copy without a helper receipt would need a new destructive operator action. That is deliberately not implemented; see below.

### For the human: destructive abandon (not implemented)

The register's alternative was a typed abandon that releases the claimed attempt's copy after a helper receipt proving that no retirement intent exists. Its safe form is exactly this refusal plus a release.

Releasing the copy safely also needs a disposal of the staged `persistent-disks/<attempt>` tree. Without one, the budget would no longer match bytes on disk. That is new destructive helper work: deleting copies that have no retirement plan. This change stops at the refusal, which releases nothing.

The [owner decision](decisions-brief.md#storage-and-retention) retains
teardown as the only destructive exit for beta. The [abandon design](design/checkpoint-resume-retirement-abandon.md)
proposes a separately fenced operation before GA. It still needs
implementation and review. A refusal grants no teardown authority.
