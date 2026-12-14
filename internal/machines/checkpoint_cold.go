package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"time"
)

type CheckpointColdOperation struct {
	ContainedRecoveryCommand *hostruntime.CheckpointColdContainedRecoveryCommand `json:"contained_recovery_command,omitempty"`
	ContainedRecoveryReceipt *hostruntime.CheckpointColdContainedRecoveryResult  `json:"contained_recovery_receipt,omitempty"`
	LaunchRecoveryCommand    *hostruntime.CheckpointColdLaunchRecoveryCommand    `json:"launch_recovery_command,omitempty"`
	LaunchRecoveryReceipt    *hostruntime.CheckpointColdLaunchRecoveryResult     `json:"launch_recovery_receipt,omitempty"`
	DisposalCommand          *hostruntime.CheckpointColdDisposalCommand          `json:"disposal_command,omitempty"`
	DisposalReceipt          *hostruntime.CheckpointColdDisposalResult           `json:"disposal_receipt,omitempty"`
	OperationID              string                                              `json:"operation_id"`
	CheckpointID             string                                              `json:"checkpoint_id"`
	ProjectID                string                                              `json:"project_id"`
	MachineID                string                                              `json:"machine_id"`
	NodeID                   string                                              `json:"node_id"`
	IssuerID                 string                                              `json:"-"`
	Command                  Command                                             `json:"command"`
	Receipt                  *hostruntime.CheckpointColdRecoveryResult           `json:"receipt,omitempty"`
	SourceDiskMiB            int64                                               `json:"source_disk_mib"`
	SourceCleanupReceipt     *hostruntime.CheckpointCleanupResult                `json:"source_cleanup_receipt,omitempty"`
}

const coldColumns = `operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command,receipt,source_disk_mib,source_cleanup_receipt,disposal_command,disposal_receipt,launch_recovery_command,launch_recovery_receipt,contained_recovery_command,contained_recovery_receipt`

func scanCold(row scanner) (CheckpointColdOperation, error) {
	var r CheckpointColdOperation
	var command, receipt, cleanup, disposal, disposed, recovery, recovered, containment, contained []byte
	if e := row.Scan(&r.OperationID, &r.CheckpointID, &r.ProjectID, &r.MachineID, &r.NodeID, &r.IssuerID, &command, &receipt, &r.SourceDiskMiB, &cleanup, &disposal, &disposed, &recovery, &recovered, &containment, &contained); e != nil {
		return r, e
	}
	if json.Unmarshal(command, &r.Command) != nil || !r.Command.Valid() || r.Command.Version != 6 {
		return r, ErrConflict
	}
	if len(receipt) > 0 && (json.Unmarshal(receipt, &r.Receipt) != nil || r.Receipt == nil || !r.Receipt.ValidFor(*r.Command.CheckpointColdRecovery)) {
		return r, ErrConflict
	}
	if len(cleanup) > 0 && json.Unmarshal(cleanup, &r.SourceCleanupReceipt) != nil {
		return r, ErrConflict
	}
	if len(disposal) > 0 && (json.Unmarshal(disposal, &r.DisposalCommand) != nil || r.DisposalCommand == nil || !r.DisposalCommand.Valid() || r.DisposalCommand.Cold.SHA256() != r.Command.CheckpointColdRecovery.SHA256()) {
		return r, ErrConflict
	}
	if len(disposed) > 0 && (r.DisposalCommand == nil || json.Unmarshal(disposed, &r.DisposalReceipt) != nil || r.DisposalReceipt == nil || !r.DisposalReceipt.ValidFor(*r.DisposalCommand)) {
		return r, ErrConflict
	}
	if len(recovery) > 0 && (json.Unmarshal(recovery, &r.LaunchRecoveryCommand) != nil || r.LaunchRecoveryCommand == nil || !r.LaunchRecoveryCommand.Valid() || r.LaunchRecoveryCommand.Cold.SHA256() != r.Command.CheckpointColdRecovery.SHA256()) {
		return r, ErrConflict
	}
	if len(recovered) > 0 && (r.LaunchRecoveryCommand == nil || json.Unmarshal(recovered, &r.LaunchRecoveryReceipt) != nil || r.LaunchRecoveryReceipt == nil || !r.LaunchRecoveryReceipt.ValidFor(*r.LaunchRecoveryCommand)) {
		return r, ErrConflict
	}
	if len(containment) > 0 && (json.Unmarshal(containment, &r.ContainedRecoveryCommand) != nil || r.ContainedRecoveryCommand == nil || !r.ContainedRecoveryCommand.Valid() || r.ContainedRecoveryCommand.Cold.SHA256() != r.Command.CheckpointColdRecovery.SHA256()) {
		return r, ErrConflict
	}
	if len(contained) > 0 && (r.ContainedRecoveryCommand == nil || json.Unmarshal(contained, &r.ContainedRecoveryReceipt) != nil || r.ContainedRecoveryReceipt == nil || !r.ContainedRecoveryReceipt.ValidFor(*r.ContainedRecoveryCommand)) {
		return r, ErrConflict
	}
	return r, nil
}
func (s *Store) GetCheckpointColdRecovery(ctx context.Context, actor, project, machine string) (CheckpointColdOperation, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return CheckpointColdOperation{}, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, false); e != nil {
		return CheckpointColdOperation{}, e
	}
	r, e := scanCold(tx.QueryRowContext(ctx, `SELECT `+coldColumns+` FROM machine_checkpoint_cold_recoveries WHERE project_id=$1 AND machine_id=$2`, project, machine))
	if errors.Is(e, sql.ErrNoRows) {
		e = ErrUnauthorized
	}
	if e != nil {
		return CheckpointColdOperation{}, e
	}
	return confirmedResult(r, tx.Commit())
}
func (s *Store) ColdRecoverCheckpoint(ctx context.Context, actor, project, machine, key string, acknowledge bool) (_ CheckpointColdOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var empty CheckpointColdOperation
	if !acknowledge || !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) {
		return empty, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	if e = idleLock(ctx, tx, machine); e != nil {
		return empty, false, e
	}
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, false, e
	}
	raw, _ := json.Marshal(struct {
		Machine     string `json:"machine_id"`
		Acknowledge bool   `json:"acknowledge_process_loss"`
	}{machine, true})
	hash := sha256.Sum256(raw)
	if e = machineInProject(ctx, tx, project, machine); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "checkpoint-cold:"+project+":"+key); e != nil {
		return empty, false, e
	}
	var operation string
	var prior []byte
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint.cold-recover' AND idempotency_key=$2`, project, key).Scan(&operation, &prior)
	if e == nil {
		if !bytes.Equal(prior, hash[:]) {
			return empty, false, ErrConflict
		}
		r, e := scanCold(tx.QueryRowContext(ctx, `SELECT `+coldColumns+` FROM machine_checkpoint_cold_recoveries WHERE operation_id=$1`, operation))
		if e != nil {
			return empty, false, e
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, false, e
	}
	var q Quota
	if e = tx.QueryRowContext(ctx, `SELECT machines,vcpus,memory_mib,disk_mib,pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&q.Machines, &q.VCPUs, &q.MemoryMiB, &q.DiskMiB, &q.Pool); e != nil {
		return empty, false, e
	}
	var node, currentGeneration string
	if e = tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node); errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrUnauthorized
	} else if e != nil {
		return empty, false, e
	}
	// CKP-104: refused as a conflict before the readiness check below would
	// refuse it as no_capacity.
	if e = lockAdmissionNode(ctx, tx, node); e != nil {
		return empty, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT reported_generation FROM nodes WHERE id=$1`, node).Scan(&currentGeneration); e != nil {
		return empty, false, e
	}
	var cap Capacity
	if e = tx.QueryRowContext(ctx, `SELECT vcpus,memory_mib,disk_mib,maintenance FROM node_capacities WHERE node_id=$1 FOR UPDATE`, node).Scan(&cap.VCPUs, &cap.MemoryMiB, &cap.DiskMiB, &cap.Maintenance); e != nil {
		return empty, false, e
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 FOR UPDATE`, machine))
	if e != nil {
		return empty, false, e
	}
	if m.DesiredState != "suspended" || m.ObservedState != "resume_refused" || m.Generation >= 1024 {
		return empty, false, ErrConflict
	}
	r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1 AND state='aborted' FOR UPDATE`, machine))
	if e != nil {
		return empty, false, ErrConflict
	}
	if r.AbortCommand == nil || r.AbortReceipt == nil || !r.AbortReceipt.ValidFor(*r.AbortCommand) || r.ResumeCommand == nil || r.ResumeCommand.OperationID != m.CurrentOperationID || r.CleanupCommand != nil {
		return empty, false, ErrConflict
	}
	if e = checkpointColdSameBoot(ctx, tx, node, r.AbortReceipt.Command.Resume.Manifest.Compatibility); e != nil {
		return empty, false, e
	}
	var busy bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries WHERE machine_id=$1) OR EXISTS(SELECT 1 FROM file_transfers WHERE machine_id=$1 AND body->>'phase' NOT IN('released','committed','canceled'))`, machine).Scan(&busy); e != nil {
		return empty, false, e
	}
	if busy {
		return empty, false, ErrConflict
	}
	if e = snapshotCaptureAbsent(ctx, tx, machine); e != nil {
		return empty, false, e
	}
	old := *r.ResumeCommand
	var held bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND released_at IS NULL AND compute_released_at IS NOT NULL AND disk_mib=$2)`, machine, old.ReservedDiskMiB).Scan(&held); e != nil {
		return empty, false, e
	}
	if !held {
		return empty, false, ErrConflict
	}
	pu, e := usage(ctx, tx, "project_id", project)
	if e != nil {
		return empty, false, e
	}
	nu, e := usage(ctx, tx, "node_id", node)
	if e != nil {
		return empty, false, e
	}
	if old.ReservedVCPUs > q.VCPUs-pu.VCPUs || old.ReservedMemoryMiB > q.MemoryMiB-pu.MemoryMiB || old.ReservedDiskMiB > q.DiskMiB-pu.DiskMiB {
		return empty, false, ErrQuotaExceeded
	}
	if cap.Maintenance || old.ReservedVCPUs > cap.VCPUs-nu.VCPUs || old.ReservedMemoryMiB > cap.MemoryMiB-nu.MemoryMiB || old.ReservedDiskMiB > cap.DiskMiB-nu.DiskMiB {
		return empty, false, ErrNoCapacity
	}
	operation, e = id()
	if e != nil {
		return empty, false, e
	}
	assignment, e := id()
	if e != nil {
		return empty, false, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, false, e
	}
	now = now.UTC()
	c := old
	c.Version = 6
	c.Action = "machine.checkpoint.cold-recover"
	c.CheckpointResume = nil
	c.OperationID = operation
	c.AssignmentID = assignment
	c.Generation = m.Generation + 1
	c.NodeGeneration = currentGeneration
	c.DiskOwnerOperationID = operation
	c.PreviousOperationID = old.OperationID
	c.PreviousCommandSHA256 = old.SHA256()
	cold := hostruntime.CheckpointColdRecoveryCommand{Version: 1, Abort: *r.AbortReceipt, Identity: checkpoint.ResumeIdentity{OperationID: operation, AssignmentID: assignment, AssignmentEpoch: 1, MachineGeneration: c.Generation, NodeGenerationSHA256: currentGeneration}, IssuedAt: now, ProcessLossAcknowledged: true, DiskConsistency: hostruntime.CheckpointColdDiskConsistency}
	c.CheckpointColdRecovery = &cold
	cold.MachineCommandSHA256 = c.MachineCommandPreimageSHA256()
	if !c.Valid() {
		return empty, false, ErrConflict
	}
	if e = checkpointColdEligible(ctx, tx, c); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint.cold-recover',$3,$4,$5)`, operation, project, key, hash[:], string(raw)); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256,previous_operation_id) VALUES($1,$2,$3,$4,$5,1,$6,$7)`, operation, machine, node, assignment, c.Generation, currentGeneration, old.OperationID); e != nil {
		return empty, false, e
	}
	body, _ := json.Marshal(c)
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_checkpoint_cold_recoveries(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command,source_disk_mib) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, operation, r.ID, project, machine, node, actor, string(body), c.ReservedDiskMiB); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machines SET current_operation_id=$2,assignment_id=$3,generation=$4,node_generation_sha256=$5,desired_state='running',desired_revision=desired_revision+1,observed_state='pending',observed_at=NULL,runtime_started_at=NULL,runtime_stopped_at=NULL WHERE id=$1`, machine, operation, assignment, c.Generation, currentGeneration); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_reservations SET compute_released_at=NULL WHERE machine_id=$1 AND released_at IS NULL`, machine); e != nil {
		return empty, false, e
	}
	if e = observationEvent(ctx, tx, operation, "operation.requested", 0, body); e != nil {
		return empty, false, e
	}
	out := CheckpointColdOperation{OperationID: operation, CheckpointID: r.ID, ProjectID: project, MachineID: machine, NodeID: node, IssuerID: actor, Command: c, SourceDiskMiB: c.ReservedDiskMiB}
	return confirmedRelease(out, false, audit.RecordAndCommit(ctx, tx, operatorEvent(actor, false, "checkpoint.cold_recover", "machine.checkpoint.cold-recover", project, machine, operation)))
}
func checkpointColdEligible(ctx context.Context, tx *sql.Tx, c Command) error {
	// Reuse the strict qualification policy with a temporary source wrapper only;
	// this does not sign or dispatch a warm resume command.
	if c.CheckpointColdRecovery == nil {
		return ErrConflict
	}
	source := c.CheckpointColdRecovery.Abort.Command.Resume
	c.CheckpointResume = &source
	return checkpointLaunchEligible(ctx, tx, c, false)
}
