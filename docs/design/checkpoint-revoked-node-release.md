# Release path for checkpoint holds on a revoked node (CKP-104)

Status: **Proposed.** C7 of the [M5 exit-gate audit](../reports/m5-exit-gate-audit-2026-11-30.md)
asks for the CKP-104 release path to be written down. This page does that. One part needs no owner
decision, and the same PR builds it: a new resume disposal is refused for a machine on a revoked
node (§3). Every other part below waits for the owner (§5).

Base: `codex/network-retention-integration` at `65500b6f`.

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

## 3. Built in this PR: refuse admissions that can never complete

`DisposeCheckpointResume` locked the node row but did not check its state, so it admitted a disposal
that a revoked node could never deliver. It now reads `revoked_at` under the same node row lock and
refuses with `ErrConflict` (HTTP 409). A disposal admitted before the revoke still replays, because
the idempotent replay path runs before the node lock. The refusal adds no operation row and no
disposal row (`internal/machines/checkpoint_resume_disposal.go`; test
`TestResumeDisposalRefusedOnRevokedNode`). This is a CP-only change, so a node of any version sees
nothing new.

**The same shape exists elsewhere, and this PR does not change it.** These checkpoint admission files
have no `revoked_at` or `runtime_current` reference (a `grep` on this base, not a per-path review):
- `checkpoint.go` (suspend);
- `checkpoint_cleanup.go`;
- `checkpoint_collect.go`;
- `checkpoint_cold.go`;
- `checkpoint_cold_disposal.go`;
- `checkpoint_resume_retirement.go`;
- `checkpoint_ordinary_resume_disposal.go`;
- `checkpoint_prelaunch.go`.

Some of them may be refused for a revoked node by another check (for example node freshness). One
follow-up slice should review each and refuse where the admission can never complete. That slice
needs no owner decision.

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
   `deleting`, or only live checkpoint holds?
