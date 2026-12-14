# Abandoning an unretired claimed resume copy (design, CKP-103 remainder)

**Destructive abandon remains proposed.** The [S6 decision](../decisions-brief.md#storage-and-retention)
of 5 December 2026 keeps the no-execution-row requirement (Q1),
defers destructive abandon until before GA (Q2) and selects only a verified
provenance no-match for additional refusal typing (Q8). See the
[settlement contract](../checkpoint-resume-retirement-refusal.md#provenance-no-match-under-policy-version-2)
for that non-destructive change. Sections 3–6 describe future work.
The **HUMAN** markers identify choices that need owner review. The
recorded decisions in §7 supersede earlier recommendations.

Base: `codex/network-retention-integration` at `ad7f4000`. Citations were written
against that commit. Unpinned `path:line` citations name current lines (re-mapped since 2026-12-06 with `scripts/ci/doc_citations.py` and by hand); a citation written `path:N` at `<commit>` keeps that commit.

Finding: [CKP-103](../security/findings-register.md#ckp-103) (medium), "An admitted resume
retirement that never completes has no cancel". [#674](https://github.com/Shapehost/shapebox/pull/674)
added a typed refusal settlement ([design](../checkpoint-resume-retirement-refusal.md)). This
document covers what #674 left.

## Summary

- After #674, an admitted resume retirement ends in one of two ways. It completes, or it
  has no execution row and the helper refuses it with a typed reason, which settles it
  back to `resuming`.
- Every other permanent preparation failure still holds the attempt's copy budget, the
  checkpoint reservation and the attempt's compute. It also blocks collect, reboot
  retirement and reboot collection, until installation teardown.
- **Finding (§2).** Typing more preparation failures (S6 item 2) gives none of them an
  exit, except a wrong provenance digest in the command (R2a). A refusal settles the
  checkpoint back to `resuming`. The only way out of `resuming` for a claimed attempt is
  a retirement of that same attempt. Every such retirement hits the same failure, because
  the failure comes from the helper's configuration or build, or from the immutable resume
  command. It does not come from the retirement command, which is the only thing an
  operator can correct. After 16 refusals, admission refuses too
  (`internal/machines/checkpoint_resume_retirement.go:96`).
- So the real question is S6 item 3: should there be a destructive abandon? §3–§6 propose
  one. It fences the attempt and quarantines its staged copy under a weaker proof than
  retirement's no-launch proof. Then it follows the existing typed-disposal pattern, with
  exactly one control-plane release at the disposal receipt.
- **Owner decision (§7 Q2).** For beta, retain teardown as the only
  destructive exit. Before GA, implement a fenced abandon with a 30-day
  forensic hold and two administrators. No teardown is authorized here.

## 1. What #674 settles

| Retirement state | Exit under #674 |
|---|---|
| Preparation succeeds, execution completes | Completion (`resume_retryable`), then typed disposal releases the copy once |
| No execution row, typed mismatch (`historical_policy_mismatch`, `expected_ownership_mismatch`, `active_session`), no retirement history on the helper | #674 refusal back to `resuming`. A corrected retirement of the same attempt can then complete |
| Anything else that fails permanently | **None** except the installation-wide r4 abandon teardown (`internal/m3teardown/m5_abandon.go:11`) |

The control plane accepts a refusal only when the retirement has no execution row
(`internal/machines/checkpoint_resume_retirement_refusal.go:73-78`). The helper decides a
refusal only while the attempt has no retirement history (`retirementHistoryAbsent`,
`internal/hostruntime/checkpoint_resume_retirement_refusal_linux.go:61`).

The Q8 extension uses that settlement for
`historical_provenance_not_found` under policy version 2. The table above
retains the original #674 reasons.

## 2. The remainder, class by class

During [preparation](../../internal/hostruntime/checkpoint_resume_retirement_linux.go)
the helper checks policy, refusal
tombstone, policy match, live session, retirement absence, network absence,
compatibility, historical helper bytes, the version 2 current proof, tree inventory,
prior receipt, and then store ownership. For a transient preparation error without a
durable refusal the [node](../../internal/nodeclient/checkpoint_resume_retirement.go)
can retry the same retirement. A refusal permanently blocks that command.

| Class | Where | Permanent? | Does a typed refusal give an exit? |
|---|---|---|---|
| **R0** no policy configured | `checkpoint_resume_retirement_linux.go:164`; `checkpoint_resume_retirement_current_linux.go:54` | No. Once an audited policy is loaded (a helper configuration change; the policy is set once per helper process, `checkpoint_resume_retirement_policy.go:31`), the same retirement prepares again and can complete | Not needed |
| **R1** a policy is configured but not audited: a version 1 policy whose helper digest is not the pinned audited one (`checkpoint_resume_retirement_linux.go:130-132`), or an invalid version 2 policy | `:164` | Yes, for this helper build and configuration | **No.** The policy is helper configuration, not part of the command. A corrected retirement hits the same check. The fix that would help (an audited policy) also lets the original retirement complete without a refusal |
| **R2a** policy version 2, no digest match in a nonempty verified inventory | [Capture lookup](../../internal/hostruntime/checkpoint_resume_retirement_current_linux.go) | The supplied digest is part of the immutable retirement command. A missing match alone cannot distinguish a wrong digest from lost evidence. | **Yes, under Q8**, if the correct capture and acceptance remain. A new retirement can name the right digest after settlement. Empty, incomplete or untrusted evidence cannot establish R2a. Stop if evidence is missing. |
| **R2b** version 2: the running helper is not the historical helper (any helper upgrade or handoff since the claim), or the capture does not bind the resume's node generation or manifest time | [Current proof](../../internal/hostruntime/checkpoint_resume_retirement_current_linux.go) | Yes. It is bound to the helper build and to the immutable resume command | **No.** Every retirement of the attempt embeds the same resume command and meets the same running binary |
| **R3** compatibility changed: architecture, host or boot ID, kernel, CPU or microcode, Firecracker or jailer version, device layout (`internal/checkpoint/manifest.go:63-73`) | `checkpoint_resume_retirement_linux.go:216` against `Resume.CurrentCompatibility`, which the control plane copies from the manifest (`internal/machines/checkpoint_resume.go:243`) | Yes. A host reboot alone causes it | **No.** The value is part of the immutable resume command. After a reboot, reboot retirement and reboot collection also refuse, because the checkpoint is not `running`, `suspended` or `retired` (`internal/machines/reboot_retirement.go:329`, `internal/machines/reboot_collection.go:167`) |
| **R4** network residue: an unreleased pool entry or network objects named by the attempt | [Network absence](../../internal/hostruntime/checkpoint_resume_retirement_linux.go) | Yes. No product path removes an unlaunched ordinary resume attempt's network (the CKP-108 unspawned settlement, `persistent_unspawned_linux.go:23`, covers guarded transition boots only) | **No.** It is bound to the attempt ID. It is also a launch-path signal, which weakens the no-launch assumption (§3) |
| **R5** execution row exists, then a typed mismatch appears before the next preparation | `internal/machines/checkpoint_resume_retirement_refusal.go:76` | Yes. Since #674 the helper's tombstone refuses every later preparation of that command | Typing is irrelevant here. This is S6 item 1. If the control plane accepted that refusal, a corrected retirement could complete, as in §1 |

Other untyped `ErrRecoveryRequired` outcomes (an unexpected tree object, a foreign quarantine
entry, a broken store) are integrity signals. They belong with the damaged-checkpoint
classes of [CKP-10](checkpoint-damaged-recovery.md), not here.

**Conclusion.** Only R2a and R5 can gain a non-destructive exit from more refusal typing
or from a refusal beside an execution row. R1, R2b, R3 and R4 have no exit except
teardown, unless the copy can be released without a completed retirement. That release
is the destructive abandon below.

"No exit" means that no retirement command, corrected or not, can complete. An
out-of-band change to the helper can still clear R1 (configure an audited policy that
names the command's digests) or R2b (reinstall the historical helper build, if it can
still be qualified). Neither is a refusal, and a refusal adds nothing to either.

## 3. What retirement proves, and what an abandon must still prove

A completed retirement establishes three things before the control plane releases anything:

- **P1, no launch.** The retirement policy's contract (`prepare-ownership-before-start-v1`,
  or version 2's `current-qualified-helper-before-start-v1`,
  `internal/hostruntime/checkpoint_resume_retirement_policy.go:11-28`) says the
  historical helper writes ownership before it starts anything. So `resume_claimed`
  ownership with no runtime, checked against the audited historical helper bytes and
  provenance, proves that the attempt never ran guest code.
- **P2, a permanent fence.** The ownership records the retired attempt
  (`WithUnlaunchedRetirement`, `internal/checkpoint/ownership_retry.go:136`), so the attempt
  can never claim or launch again.
- **P3, exact inventory.** The quarantine plan records the copy tree by identity. The
  typed disposal then deletes only recorded objects, and the control plane releases the
  copy budget once at its receipt, classified as the initial or a retry copy
  ([disposal design](../checkpoint-quarantine-disposal-design.md)).

R1, R2b, R3 and R4 (and R2a once the capture is gone) are exactly the cases where
**P1 is not available**: preparation stops before the historical helper and provenance
checks that establish it. An abandon keeps P2
and P3 and replaces P1 with a weaker **P1′, "not running now, and never again"**:

- under the manager lock and the checkpoint abort lock, the machine has no session except
  the retained exited source session (the `active_session` check);
- no process or cgroup carries the attempt's runtime identity;
- the helper has no prepared or launched record of the attempt. If one exists, the
  attempt belongs to [ordinary launched resume recovery](../ordinary-resume-recovery.md),
  not to the abandon;
- the abandon fence (§4.3) is durable before the tree is touched. Every later resume,
  retirement preparation and retirement execution of the attempt checks it first, as
  they check the #674 tombstone today.

**Residual risk under Q3.** It cannot show that the attempt never ran guest
code in the past. If it did, the copy may hold guest writes that are newer than the
checkpoint, and deleting the copy loses them. The checkpoint artifacts and the source
disk pair are not touched.

## 4. Proposed shape

This follows the operator-disposal pattern of
[CKP-10 §5](checkpoint-damaged-recovery.md#5-safety-rules-for-the-new-destructive-operator-action):
admission, then a read-only plan, then an apply bound to the plan digest, then a durable
receipt before any release.

### 4.1 Admission (control plane)

A new action, `machine.checkpoint.resume-abandon`:

- **Actor.** A platform administrator with a bounded reason and current project write
  membership, as for retirement. A second, distinct administrator must approve the
  exact plan hash (Q4).
- **State.** The checkpoint is `resume_retiring` and its current retirement has no
  result and no refusal. Or the checkpoint is `resuming` and its claimed attempt has at
  least one refused retirement. A minimum unsettled age applies (**HUMAN**, Q5; proposed:
  1 hour, the `ShapeboxCheckpointRetirementStuck` threshold).
- **No live execution authority.** Every execution grant of the current retirement has
  expired. Grants last at most 30 seconds
  (`internal/machines/checkpoint_resume_retirement_delivery.go:135`), so admission refuses
  until then. Admission moves the checkpoint to a new state, `resume_abandoning`.
  `retirementCurrent` requires `resume_retiring`
  (`internal/machines/checkpoint_resume_retirement.go:182`), so from that point the
  control plane signs no new retirement preparation or execution grant.
- **Storage.** A migration (the next free number at merge time) adds an abandon table:
  command, plan, approvals, at most 16 grants and the receipt. It also adds the new state,
  and a trigger change that lets an abandon receipt settle the unsettled retirement row
  without a `result` or a `refusal`.

### 4.2 Plan (helper, read-only)

The plan runs under the manager lock and the checkpoint abort lock:

1. Check P1′ (§3).
2. If the attempt has any retirement history (intent, plan, quarantine, receipt or
   disposal), **refuse the abandon**. Completion or repair of that retirement is the exit.
   This is the #674 rule turned around: a refusal is written only when no history
   exists, and an abandon proceeds only when no history exists.
3. If the attempt has network residue (R4: an unreleased pool entry or network objects
   named by the attempt), **refuse the abandon** (proposed). The abandon releases no
   network allocation, and releasing the disk copy beside a held allocation would leave
   the reboot inventory and the network drain verifier refusing the host. So R4 stays
   with the teardown unless the owner extends the abandon with a drain of the attempt's
   network, which is a second destructive action (**HUMAN**, Q7).
4. Record the `persistent-disks/<attempt>` tree by identity (device, inode, size, mode,
   owner, link count and content digest), as the retirement plan does.
5. Return `CheckpointResumeAbandonPlan` with a domain-separated `PlanSHA256` and a short
   expiry (proposed: 15 minutes, as CKP-10 Q4(c)).

### 4.3 Apply (helper, grant of at most 30 seconds, bound to the plan hash)

1. Take the inventory again. It must match the plan exactly.
2. Publish and fsync the abandon fence
   (`checkpoint-resume-abandons/<attempt>.json`: root-owned, mode 0600, in a 0700
   directory, published by a no-replace rename).
3. Rename the tree into `checkpoint-resume-quarantine/<attempt>`, as retirement does.
4. Publish the abandon receipt after the parent directory fsync.

A lost response is answered by exactly one lookup in the same delivery (the CKP-100
pattern). A crash replays from the fence and never infers anything from absence.

### 4.4 Disposal and release

- The existing typed resume disposal gets a command variant that names an abandon receipt
  instead of a retirement receipt. It deletes only the recorded objects, and the control
  plane releases the copy budget exactly once at its receipt. The release uses the same
  initial-copy or retry-copy classification as today.
- Attempt compute is released at abandon completion, as retirement completion does
  (`internal/machines/checkpoint_resume_retirement.go:272`).
- Disposal admission waits for the 30-day forensic hold (Q3). Keep the copy budget
  charged until the disposal receipt.

### 4.5 The checkpoint after an abandon

Proposed (**HUMAN**, Q6): the checkpoint leaves warm resume for good. It becomes
`resume_abandoned`, and the machine is suspended with an observed `resume_abandoned`
state. The tenant's exit is delete. Checkpoint collect must accept the abandon-disposal
proof in place of a retirement-disposal proof. A warm retry would need a new kind of
ownership entry for an abandoned attempt, which is an on-disk format change. The existing
cold boot starts from `aborted` (`internal/machines/checkpoint_cold.go:160-163`).
Extending it to this state is out of scope. Reboot retirement and reboot collection keep
refusing the machine, because `resume_abandoned` is not `running`, `suspended` or
`retired` (§2, R3), until the tenant deletes it.

### 4.6 Reboot, inventory, teardown and compatibility

- The abandon fence and receipt are a new helper family. The reboot inventory refuses an
  owner that holds an unknown family, so until it registers this one
  ([reader](../reboot-inventory-reader.md)), an abandoned owner fails closed across a
  reboot. The next teardown revision binds the family as well.
- The reboot subclass of R3 is not admitted: the helper's same-boot checks refuse it. It
  stays with the [multi-generation reboot contract](multi-generation-reboot-contract.md)
  (**HUMAN**, Q7).
- An older helper or node does not know the new scopes, so admission stays pending and
  nothing is released.

## 5. Required evidence (if built)

- No release before the disposal receipt, exactly one release, the right initial or
  retry classification, and an exact replay.
- The abandon is refused when a retirement intent or other history exists, when a
  prepared or launched record exists, when a live session or attempt cgroup exists, or
  when an execution grant is still valid.
- Races: a late execution grant against the fence. The fence wins when it is durable
  first; otherwise the abandon refuses and the retirement completes.
- The #674 refusal tombstone and the abandon fence coexist (R5).
- Crash points around the fence, the rename and the receipt.
- A cross-node matrix row that reaches the node binding. The node check runs before any
  lock.
- PostgreSQL: the migration upgrade, the state machine, and collect after abandon and
  disposal.

## 6. Slices (only after the owner approves Q2)

Q2 places these proposed slices before GA. They remain outside the beta
settlement and depend on the remaining decisions in §7.

- **AB0.** Control-plane admission, the state and the migration, with no helper change.
  Admissions stay pending.
- **AB1.** Helper plan and apply: the fence and the quarantine rename.
- **AB2.** The disposal variant and the single release.
- **AB3.** Reboot-inventory family registration and teardown binding.
- **AB4.** Audit events, metrics, runbook and tenant visibility.

## 7. Owner decisions and remaining questions

Under [S6](../decisions-brief.md#storage-and-retention), Q1–Q4 and Q8
have the following decisions. Q5–Q7 remain design questions.

1. **Refusal beside an execution row** (S6 item 1, R5). **No.**
   The control plane retains its own proof that it never granted execution.
2. **Destructive abandon** (S6 item 3). The owner chose **(a)** for beta,
   with teardown as the only destructive exit, and **(b)** before GA,
   a fenced abandon with P1′. The narrower R5-only alternative (c) was
   not selected.
3. **Data loss and forensic hold.** Keep a root-only forensic copy for
   30 days before disposal. The copy budget stays charged during the hold.
4. **Two-person rule.** A second, distinct platform administrator must
   approve the exact plan hash.
5. **Admission conditions and tenant notice.** What minimum unsettled age is needed?
   What does the tenant see? Recommended: **1 hour** (the stuck-retirement alert
   threshold), and the resume `failed` with reason `abandoned_by_operator` and the
   disposal receipt hash, as CKP-10 Q1.
6. **After an abandon.** Should the checkpoint be resume-terminal, with delete as the only
   exit, or retryable? Retryable needs an ownership entry for an abandoned attempt, which
   is an on-disk format change. Recommended: **resume-terminal**.
7. **Scope: reboot subclass and network residue.** Should the abandon stay same-boot only
   and leave R3 after a reboot to the multi-generation reboot contract? Should it refuse
   an attempt with network residue (R4), or also drain that network? Recommended:
   **same-boot only, and refuse R4** in the first version. Draining an unlaunched
   attempt's network is a separate destructive action with its own evidence.
8. **More refusal typing** (S6 item 2). **R2a only.** A version 2
   preparation may durably refuse the retirement command after a verified
   no-match. Keep every other class under the existing restrictions.
   The [compatibility guidance](../checkpoint-resume-retirement-refusal.md#compatibility)
   applies to the new reason, including replay of durable records.
