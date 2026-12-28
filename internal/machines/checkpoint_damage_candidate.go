package machines

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Fence support alone cannot deliver a recovered machine. No installed
// client advertises recovery until both execution and lookup are available.
const CheckpointDamageRecoveryCapability = "checkpoint_damage_recovery"

// Only the operation ID from the tenant view crosses the request boundary.
// Resolve the immutable receipt and disk evidence inside the transaction.
type damageRecoveryRequest struct {
	MachineID              string `json:"machine_id"`
	FenceOperationID       string `json:"fence_operation_id"`
	Source                 string `json:"source"`
	AcknowledgeProcessLoss bool   `json:"acknowledge_process_loss"`
}

// checkpointDamageCandidate checks evidence inside a caller-owned transaction.
// Lock in cold admission order, then read the current fence and capture.
// This neither grants admission on a cordoned node nor reserves compute.
// A future admission must repeat policy and capacity checks in its transaction.
func checkpointDamageCandidate(ctx context.Context, tx *sql.Tx, actor, project string, request damageRecoveryRequest) (hostruntime.CheckpointDamageCandidate, error) {
	var zero hostruntime.CheckpointDamageCandidate
	if err := authorizeDamageRequest(ctx, tx, actor, project, request); err != nil {
		return zero, err
	}
	return lockedDamageCandidate(ctx, tx, project, request)
}

func authorizeDamageRequest(ctx context.Context, tx *sql.Tx, actor, project string, request damageRecoveryRequest) error {
	machine, source := request.MachineID, request.Source
	if !request.AcknowledgeProcessLoss || !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !commandID.MatchString(request.FenceOperationID) || (source != checkpoint.DamageSourceOwnerDisks && source != checkpoint.DamageSourceCheckpointDisks) {
		return ErrInvalid
	}
	if err := idleLock(ctx, tx, machine); err != nil {
		return err
	}
	if err := member(ctx, tx, actor, project, true); err != nil {
		return err
	}
	if err := machineInProject(ctx, tx, project, machine); err != nil {
		return err
	}
	return nil
}

func lockedDamageCandidate(ctx context.Context, tx *sql.Tx, project string, request damageRecoveryRequest) (hostruntime.CheckpointDamageCandidate, error) {
	return validateDamageCandidate(ctx, tx, project, request, nil)
}

// Admission and delivery share the same lock order and evidence. Delivery
// reuses the saved identity and verifies the already charged reservation.
func validateDamageCandidate(ctx context.Context, tx *sql.Tx, project string, request damageRecoveryRequest, pending *pendingDamageRecovery) (hostruntime.CheckpointDamageCandidate, error) {
	var zero hostruntime.CheckpointDamageCandidate
	machine, source := request.MachineID, request.Source
	var node string
	var quota Quota
	var capacity Capacity
	if err := tx.QueryRowContext(ctx, `SELECT vcpus,memory_mib,disk_mib FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&quota.VCPUs, &quota.MemoryMiB, &quota.DiskMiB); err != nil {
		return zero, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node); err != nil {
		return zero, err
	}
	var expected string
	if pending != nil {
		if err := authenticate(ctx, tx, pending.leaf, node); err != nil {
			return zero, err
		}
		expected = pending.envelope.Machine.OperationID
		if !commandID.MatchString(expected) {
			return zero, ErrConflict
		}
	}
	if err := lockAdmissionNode(ctx, tx, node); err != nil {
		return zero, err
	}
	var capable bool
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(capabilities->($2::text)='1'::jsonb,false) FROM nodes WHERE id=$1`, node, CheckpointDamageRecoveryCapability).Scan(&capable); err != nil {
		return zero, err
	}
	if !capable {
		return zero, ErrNoCapacity
	}
	var maintenance, drain bool
	if err := tx.QueryRowContext(ctx, `SELECT maintenance,drain_only,vcpus,memory_mib,disk_mib FROM node_capacities WHERE node_id=$1 FOR UPDATE`, node).Scan(&maintenance, &drain, &capacity.VCPUs, &capacity.MemoryMiB, &capacity.DiskMiB); err != nil {
		return zero, err
	}
	m, err := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 AND project_id=$2 FOR UPDATE`, machine, project))
	if err != nil {
		return zero, err
	}
	if m.NodeID != node || m.DesiredState != "suspended" || m.ObservedState != "checkpoint_damaged" || m.Generation >= 1024 {
		return zero, ErrConflict
	}
	f, err := scanCheckpointDamageFence(tx.QueryRowContext(ctx, `SELECT `+checkpointDamageFenceColumns+` FROM checkpoint_damage_fences WHERE machine_id=$1 AND resume_operation_id=$2 AND recovery_result IS NULL FOR UPDATE`, m.ID, m.CurrentOperationID))
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrConflict
	}
	if err != nil {
		return zero, err
	}
	if f.Result == nil || f.OperationID != request.FenceOperationID || f.Deletion != "" || f.recoveryOperation != expected || !f.Notice.DiskDataPreserved {
		return zero, ErrConflict
	}
	r, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 FOR UPDATE`, f.CheckpointID))
	if err != nil {
		return zero, err
	}
	if err = checkpointDamageFenceBound(ctx, tx, r, f); err != nil {
		return zero, err
	}
	if _, err = checkpointDamageHistory(ctx, tx, f); err != nil {
		return zero, err
	}
	if r.State != "damage_fenced" || r.MachineID != m.ID || r.ProjectID != m.ProjectID || r.NodeID != m.NodeID || !damageResumeAssigned(m, r.ResumeCommand) ||
		r.ResumeReceipt != nil || r.AbortCommand != nil || r.AbortReceipt != nil || r.RefusalObservation != nil || r.CleanupCommand != nil || r.CleanupReceipt != nil ||
		r.SuspendCommand == nil || r.SuspendReceipt == nil || !r.SuspendReceipt.ValidFor(*r.SuspendCommand) ||
		!checkpoint.DamageSourceExitMatches(f.Result.Diagnosis, r.SuspendReceipt.Manifest, r.SuspendReceipt.SourceExit) {
		return zero, ErrConflict
	}
	var generation string
	if err = tx.QueryRowContext(ctx, `SELECT reported_generation FROM nodes WHERE id=$1`, m.NodeID).Scan(&generation); err != nil {
		return zero, err
	}
	if generation != m.NodeGenerationSHA256 {
		return zero, ErrConflict
	}
	if err = checkpointColdSameBoot(ctx, tx, m.NodeID, r.SuspendReceipt.Manifest.Compatibility); err != nil {
		return zero, err
	}
	if err = lockCheckpointReservations(ctx, tx, r, *r.ResumeCommand, pending != nil); err != nil {
		return zero, err
	}
	var busy bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries WHERE machine_id=$1) OR EXISTS(SELECT 1 FROM file_transfers WHERE machine_id=$1 AND body->>'phase' NOT IN('released','committed','canceled'))`, machine).Scan(&busy); err != nil {
		return zero, err
	}
	if busy {
		return zero, ErrConflict
	}
	if err = snapshotCaptureAbsent(ctx, tx, machine); err != nil {
		return zero, err
	}
	// Compute was released at the fence. The source and checkpoint disk
	// holds remain charged while a complete new owner is materialized.
	pu, err := usage(ctx, tx, "project_id", project)
	if err != nil {
		return zero, err
	}
	nu, err := usage(ctx, tx, "node_id", node)
	if err != nil {
		return zero, err
	}
	old := *r.ResumeCommand
	extra := Quota{VCPUs: old.ReservedVCPUs, MemoryMiB: old.ReservedMemoryMiB, DiskMiB: old.ReservedDiskMiB}
	if pending != nil {
		extra = Quota{}
	}
	if extra.VCPUs > quota.VCPUs-pu.VCPUs || extra.MemoryMiB > quota.MemoryMiB-pu.MemoryMiB || extra.DiskMiB > quota.DiskMiB-pu.DiskMiB {
		return zero, ErrQuotaExceeded
	}
	if extra.VCPUs > capacity.VCPUs-nu.VCPUs || extra.MemoryMiB > capacity.MemoryMiB-nu.MemoryMiB || extra.DiskMiB > capacity.DiskMiB-nu.DiskMiB {
		return zero, ErrNoCapacity
	}
	var candidate hostruntime.CheckpointDamageCandidate
	if pending != nil {
		candidate = pending.envelope.Recovery.Candidate
		if !pending.envelope.validFor(old) || candidate.Identity.MachineGeneration != m.Generation+1 || candidate.Identity.NodeGenerationSHA256 != generation || candidate.FenceSHA256 != f.Result.SHA256() || candidate.Source != source {
			return zero, ErrConflict
		}
	} else {
		op, err := id()
		if err != nil {
			return zero, err
		}
		assignment, err := id()
		if err != nil {
			return zero, err
		}
		var now time.Time
		if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return zero, err
		}
		candidate = hostruntime.CheckpointDamageCandidate{
			Version: 1, Fence: *f.Result, FenceSHA256: f.Result.SHA256(), Source: source, IssuedAt: now.UTC(),
			ProcessLossAcknowledged: request.AcknowledgeProcessLoss, DiskConsistency: hostruntime.CheckpointColdDiskConsistency,
			Identity: checkpoint.ResumeIdentity{OperationID: op, AssignmentID: assignment, AssignmentEpoch: 1, MachineGeneration: m.Generation + 1, NodeGenerationSHA256: generation},
		}
	}
	if _, err = damageRecoveryFor(old, candidate); err != nil {
		return zero, err
	}
	if maintenance {
		if drain || source != checkpoint.DamageSourceOwnerDisks {
			return zero, ErrNoCapacity
		}
		if err = checkpointIncidentCordonCurrent(ctx, tx, f); err != nil {
			return zero, err
		}
		if err = checkpointIncidentQualified(ctx, tx, old); err != nil {
			return zero, err
		}
	} else if err = checkpointLaunchEligible(ctx, tx, old, false); err != nil {
		return zero, err
	}
	return candidate, nil
}

// The caller holds the node, capacity and completed fence locks. Never
// inherit an unrelated cordon, even for the same requester and node.
func checkpointIncidentCordonCurrent(ctx context.Context, tx *sql.Tx, f CheckpointDamageFenceOperation) error {
	var current bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (
 SELECT 1 FROM checkpoint_damage_fences f
 JOIN node_maintenance_transitions t ON t.node_id=f.node_id AND t.sequence=f.incident_sequence
 WHERE f.operation_id=$1 AND f.node_id=$2 AND f.checkpoint_id=$3 AND f.receipt IS NOT NULL
 AND f.deletion_operation_id IS NULL AND f.class IN ($4,$5)
 AND t.from_mode='active' AND t.to_mode='cordoned' AND t.source=$6 AND t.actor_id=f.requested_by
 AND NOT EXISTS (SELECT 1 FROM node_maintenance_transitions newer WHERE newer.node_id=t.node_id AND newer.sequence>t.sequence)
)`, f.OperationID, f.NodeID, f.CheckpointID, checkpoint.DamageD4, checkpoint.DamageD7, maintenanceSourceCheckpointDamage).Scan(&current)
	if err != nil {
		return err
	}
	if !current {
		return ErrNoCapacity
	}
	return nil
}

// Match checkpointLaunchEligible on the locked incident node. This
// path requires a hard cordon and never grants a drain exception.
func checkpointIncidentQualified(ctx context.Context, tx *sql.Tx, c Command) error {
	var generation string
	err := tx.QueryRowContext(ctx, `SELECT n.reported_generation FROM nodes n
 JOIN node_inventory v ON v.id=n.id
 JOIN node_qualifications q ON q.id=n.qualification_id
 JOIN node_artifact_policies p ON p.id=$2
 JOIN node_capacities cap ON cap.node_id=n.id
 JOIN project_quotas quota ON quota.project_id=$5
 WHERE n.id=$1 AND n.pool=$3 AND quota.pool=$3 AND cap.maintenance AND NOT cap.drain_only
 AND v.state='Ready' AND v.readiness_scope='linux_microvm' AND p.revoked_at IS NULL
 AND p.manifest=$4::jsonb AND q.receipt->'host_generation'->'artifacts'=p.manifest
 FOR SHARE OF p`, c.NodeID, c.Template.ArtifactPolicyID, c.Template.Pool, string(c.Artifacts), c.CheckpointResume.Manifest.Source.ProjectID).Scan(&generation)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoCapacity
	}
	if err != nil {
		return err
	}
	if generation != c.NodeGeneration {
		return ErrNoCapacity
	}
	if err = qualifiedRuntimeProfile(ctx, tx, c.NodeID, c.Template); err != nil {
		return err
	}
	if err = qualifiedNetwork(ctx, tx, c.NodeID, c.Template.NetworkMode); err != nil {
		return err
	}
	return checkpointNetworkQualified(ctx, tx, c)
}
