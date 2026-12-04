# Release path for checkpoint holds on a revoked node (CKP-104)

Status: **Proposed.** C7 of the [M5 exit-gate audit](../reports/m5-exit-gate-audit-2026-11-30.md)
asks for the CKP-104 release path to be written down. This page does that. One part needs no owner
decision and is built: checkpoint admissions that only a node receipt can complete are refused for
a machine on a revoked node (§3; the resume disposal in [#851](https://github.com/ccycv/agents-cloud/pull/851),
seven admissions in [#898](https://github.com/ccycv/agents-cloud/pull/898), the recovery, repair,
cleanup and transition admissions after it). Every other part below waits for the owner (§5).

Base: `codex/network-retention-integration` at `65500b6f` (§3 updated at `35b915d0` and `9f1ef4db`).

## 1. The finding

[CKP-104](../security/findings-register.md#ckp-104): `Revoke` only marks the node `Revoked`
(`internal/enrollment/store.go`, `RevokeWithReason`). Every checkpoint release completes only on a
receipt the node delivers with its certificate, and a revoked node can deliver none. Those releases
are typed resume disposal, ordinary and transition disposals, cleanup, collect and reboot
collection. So these holds stay charged to the project after the revoke:
- a retained retired-attempt copy;
- its `machine_checkpoint_reservations` row;
- the node's other checkpoint holds.

Nothing is deleted, so the failure is closed. The cost is a quota leak bounded by one node's
checkpoints.

## 2. The release path today

| Node at revoke time | Path | Where |
| --- | --- | --- |
| Alive, its agent able to deliver receipts | **Typed workload teardown first, then revoke.** Every hold is released by its own typed receipt before the revoke | [nodes.md](../operator/nodes.md), "Re-using a revoked host" step 1; [uninstall](../operator/uninstall.md#order-typed-workload-teardown-first) |
| Already dead (certificate expired, agent cannot restart), as on lab02 in M-B | **Installation teardown only.** The reviewed dead-node abandon form of `m3teardown` checks the dead unit and the CP's revoked row read-only, then tears down the installation and its schema. The holds go with the control plane's schema, not through a product release | `internal/m3teardown/m5_dead_node.go` (header) |
| Revoked while holds remain, on a control plane that stays in service | **No path.** The holds stay charged until the owner picks §4 option A or B | — |

The third row is the gap. In a lab, the control plane is torn down with the node, so the second row
covers it. A production control plane outlives its nodes.

## 3. Built: refuse admissions that can never complete

[#851](https://github.com/ccycv/agents-cloud/pull/851) found that `DisposeCheckpointResume` locked
the node row but did not check its state, so it admitted a disposal that a revoked node could never
deliver. It now refuses with `ErrConflict` (HTTP 409) (test `TestResumeDisposalRefusedOnRevokedNode`).

A follow-up reviewed the other checkpoint admission files that a `grep` found with no `revoked_at`
or `runtime_current` reference. Each admission below creates an operation that only a node receipt,
delivered with the node's certificate, can complete. A revoked node can deliver none, so each is
now refused for a machine on a revoked node:

| File | Admission | Before |
| --- | --- | --- |
| `checkpoint.go` | `Suspend` (also the idle and max-runtime suspend) | refused as 409 `no_capacity` by the readiness check of `execRuntime` |
| `checkpoint_collect.go` | `CollectCheckpoint` | admitted |
| `checkpoint_cold.go` | `ColdRecoverCheckpoint` | refused as 409 `no_capacity` by `checkpointColdEligible` |
| `checkpoint_cold_disposal.go` | `DisposeCheckpointCold` | admitted |
| `checkpoint_resume_retirement.go` | `RetireCheckpointResume` | admitted |
| `checkpoint_ordinary_resume_disposal.go` | `DisposeOrdinaryResume` | admitted |
| `checkpoint_prelaunch.go` | `AbortCheckpointResume` | admitted |
| `checkpoint_cleanup.go` | `DeleteCheckpointMachine` | **unchanged**: machine deletion waits on the owner's answer to Q4 (§5), as does `Delete` (`deletion.go`) |

All of them use one helper, `lockAdmissionNode` (`internal/machines/checkpoint_revoked.go`). It
reads `revoked_at` in the same statement that takes the node row lock `Revoke` takes
(`SELECT … FOR UPDATE`), at the point where each admission already took that lock, and refuses with
`ErrConflict` (HTTP 409 `conflict`). A revoke that commits first is seen, and one that comes later
waits for the admission to commit. An admission that was admitted before the revoke still replays,
because the idempotent replay path runs before the node lock. A refused admission writes no row. The
change is CP-only, so a node of any version sees nothing new.

`TestCheckpointAdmissionsRefusedOnRevokedNode` drives each of the seven admissions and the resume
disposal from a state where it is admissible. Each one is refused when the revoke committed first,
and also when the revoke commits while the admission waits for the node row. Both times it writes
nothing. With the revoke undone, the same request (same key) is admitted.

### Second slice: the admissions the first review did not cover

[#898](https://github.com/ccycv/agents-cloud/pull/898) and its review listed thirteen more admission
files that lock the node row with no revocation check in the file. Each was read for one question:
can the operation it creates ever complete without a receipt from the node?

| File | Admission | Completed by | Before | Now |
| --- | --- | --- | --- | --- |
| `checkpoint_cold_launch_recovery.go` | `RecoverCheckpointColdLaunch` | node receipt (`CompleteCheckpointColdLaunchRecovery`) | admitted | refused |
| `checkpoint_cold_contained_recovery.go` | `RecoverCheckpointColdContained` | node receipt (`CompleteCheckpointColdContainedRecovery`) | admitted | refused |
| `checkpoint_ordinary_recovery.go` | `RequestOrdinaryResumeRecovery` | node receipt (`CompleteOrdinaryResumeRecovery`) | admitted | refused |
| `checkpoint_ordinary_recovery_repair.go` | `RequestOrdinaryResumeRecoveryRepair` | node receipt (a new grant to the same node) | admitted | refused |
| `checkpoint_ordinary_disposal_repair.go` | `RepairOrdinaryResumeDisposal` | node receipt (a new grant to the same node) | admitted | refused |
| `checkpoint_ordinary_cleanup_repair.go` | `RepairOrdinaryResumeCleanup` | node receipt (a new grant to the same node) | admitted | refused |
| `checkpoint_ordinary_resume_cleanup.go` | `CleanupOrdinaryResume` | node receipt (`CompleteOrdinaryResumeCleanup`) | admitted | refused |
| `checkpoint_transition_admission.go` | `AdmitCheckpointTransition` | node launch receipt; `CancelCheckpointTransition` only undoes it | refused as 409 `no_capacity` by the readiness check of `transitionPreparationFresh` | refused |
| `checkpoint_transition_ambiguous.go` | `RequestCheckpointTransitionAmbiguous` | node receipt | **already refused** as 409 `conflict` | unchanged |
| `checkpoint_transition_ambiguous_disposal.go` | `RequestCheckpointTransitionAmbiguousDisposal` | node receipt | **already refused** | unchanged |
| `checkpoint_transition_disposal.go` | `RequestCheckpointTransitionDisposal` | node receipt | **already refused** | unchanged |
| `checkpoint_transition_predecessor_disposal.go` | `RequestCheckpointTransitionPredecessorDisposal` | node receipt | **already refused** | unchanged |
| `checkpoint_transition_observation.go` | `RequestCheckpointTransitionOwnershipObservation` | node receipt | **already refused** | unchanged |

None of them can complete without the node. The eight that were not refused now call
`lockAdmissionNode` where each already took the node row lock, after the project quota row and before
the machine row, so the lock order is unchanged. Each answers 409 `conflict`. The five transition
lifecycle admissions were already refused the same way. The check lives in a shared helper,
`transitionRecoveryCurrent` (`checkpoint_transition_terminal.go`), which requires `n.revoked_at IS
NULL`. Each of the five calls it after taking the node row lock, so a revoke that commits while the
admission waits is seen. The file-by-file `grep` missed this because the check is not in their files.
A comment there now names CKP-104.

`TestCheckpointRecoveryAdmissionsRefusedOnRevokedNode` drives each of the thirteen from a state where
it is admissible, with the same four steps as `TestCheckpointAdmissionsRefusedOnRevokedNode`:
- refused, with no row written, when the revoke committed first;
- refused, with no row written, when the revoke commits while the admission waits for the node row;
- admitted once the revoke is undone, with the same request (same key);
- still replayed after a second revoke.

The ownership observation has no idempotency key (each request issues a new challenge), so it has no
replay step.

**Stay allowed.** Two releases are completed by the control plane alone from its own rows, so they
are how holds on a revoked node are given back, and must not be refused:
- `CancelCheckpointDiscovery` (`checkpoint_cancel.go`) releases the checkpoint reservation of a
  discovery that has no suspend command yet.
- `CancelCheckpointTransition` (`checkpoint_transition_cancel.go`) settles an admitted transition that
  never obtained launch authority and releases its copy debt.

`TestCheckpointControlPlaneReleasesAllowedOnRevokedNode` runs each one while a revoke holds the node
row, and checks that it waits for the revoke and then succeeds.

**Outside the list, unchanged.** Three more checkpoint admissions lock the node row without reading
`revoked_at`: `ResumeCheckpoint`, `PrepareCheckpointTransition` and `RefreshCheckpointDiscovery`. Each
already refuses a node that is not `Ready`, and so a revoked one, as 409 `no_capacity` by its
readiness check, as `Suspend` did before #898. Moving them to `conflict` is left for a later slice.

**Suspend lock order.** The #898 review found that no test pinned the order in which `Suspend` takes
its locks: project quota row, then node row. A mutant that took the node row first survived.
`TestCheckpointSuspendLocksQuotaBeforeNode` queues a cold `Start` of another machine of the project
on the same node, then a `Suspend`, behind a held quota row, and releases it. Both succeed. With the
node row taken first, the two deadlock.

## 4. The release path: two options for the owner

**Option A: a typed CP-only release, with the node's storage declared lost.** This is the shape the
reboot path already uses for storage that can never be proven (`AdmitRebootCollection` with
`--acknowledge-storage-loss`, [checkpoint-reboot-retirement.md](../checkpoint-reboot-retirement.md)).
1. **Admission.** A platform administrator, with a bounded reason, runs
   a new administrator command (for example `vmctl user node-storage-loss --node <id> --acknowledge-storage-loss`). Preconditions:
   - the node is `Revoked` with `revoked_at` set;
   - every certificate the CP issued for it has expired, the check the dead-node form already makes;
   - there is no unconsumed certificate recovery ticket.

   No agent can then ever deliver a receipt for this node.
2. **Plan.** The CP lists every unreleased hold bound to the node, together with the open operations
   that bind it:
   - `machine_reservations` (compute and disk);
   - `machine_checkpoint_reservations`;
   - retry-copy and quarantine-copy holds;
   - open checkpoint, cold, transition and disposal operations without a receipt.

   It stores the plan immutably with a `PlanSHA256`.
3. **Apply.** The administrator names the plan hash. In one transaction the CP writes an immutable
   `node_storage_loss` receipt that binds the plan, then:
   - closes each open operation with a typed terminal `storage_lost` result (no node receipt);
   - releases each hold exactly once, by reference to that receipt;
   - moves each affected machine to a tenant-visible lost state.

   That state could be CKP-10's `checkpoint_lost`, or a new `node_lost` state (Q3).
4. **Records.** Nothing is written on the host, because no host can be reached. The receipt says the
   bytes may still exist on the revoked host's disk. Reusing that host needs the installation
   teardown in §2 anyway.

The cost is a migration (receipt and plan tables, the lost state, and update-guard triggers), a new
admin route and its cross-node and cross-project authorization rows, and a decision about what the
tenant sees. The benefit is that the third row of §2 gets a path, and the quota is returned.

**Option B: accept and document.** Keep the third row of §2 with no path. State in
[nodes.md](../operator/nodes.md) and the operator runbooks that revoking a node with checkpoint holds
leaks them until the control plane is torn down. Make `vmctl user node-revoke` (`POST /v1/nodes/{id}/revoke`) refuse while
checkpoint holds remain, unless the administrator passes an explicit
`--accept-checkpoint-hold-leak`. That refusal is a CP-only change and needs no migration.

**The proposal is B now and A after M5.** The audit counts CKP-104 as an M5 register row that must be
fixed or accepted by a named human. B is enough to accept it, because it is documented and the
operator has to opt in. A belongs with the M5-06 fencing design (C1), which needs the same
"this node will never answer again" proof for cross-host recovery.

## 5. Questions for the owner

1. **A or B** for M5 exit? If B, who accepts the residual risk in the register?
2. **Proof of death for A.** Are expired certificates plus `Revoked` enough to declare a node's
   storage lost, or does it also need operator-attested power-off, as the M5-06 fencing evidence
   model (C1) may require?
3. **Tenant state.** Should a machine whose checkpoint was lost with its node become CKP-10's
   `checkpoint_lost` (with delete, and maybe reset), or a separate `node_lost`? Must the tenant be
   told (CKP-10 Q1)?
4. **Quota.** Should option B's refusal on revoke also count holds on machines that are already
   `deleting`, or only live checkpoint holds? Linked to that: should machine deletion (`Delete`,
   `DeleteCheckpointMachine`) of a machine on a revoked node be refused with 409, so the machine
   stays visible with its holds, or stay admitted as today? §3 leaves deletion unchanged until this
   is answered, and does not review whether a deletion admitted on a revoked node can complete.
