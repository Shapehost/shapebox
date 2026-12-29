package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Private until the helper, stop and cleanup paths support this owner.
// The accepted startup is historical. Never refresh its observation time
// or release the damaged checkpoint, source disks or successor charges.
func (s *Store) reconcileDamageStartup(ctx context.Context, project, op, digest string) (bool, error) {
	if !commandID.MatchString(op) || !commandHash.MatchString(digest) {
		return false, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var node string
	err = tx.QueryRowContext(ctx, `SELECT node_id FROM checkpoint_damage_fences WHERE project_id=$1 AND recovery_operation_id=$2 AND recovery_sha256=$3 AND recovery_result IS NOT NULL`, project, op, digest).Scan(&node)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrConflict
	}
	if err != nil {
		return false, err
	}
	// Serialize first application and retry before reading terminal status.
	// Revocation prevents first application in lockDamageStartupLineage.
	// It cannot erase an already accepted historical result.
	var locked string
	if err = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&locked); err != nil {
		return false, err
	}
	var status string
	if err = tx.QueryRowContext(ctx, `SELECT status FROM operations WHERE project_id=$1 AND id=$2 AND action='machine.checkpoint.damage-recover'`, project, op).Scan(&status); err != nil {
		return false, err
	}
	switch status {
	case "pending":
		if err = applyDamageStartup(ctx, tx, project, op, digest); err != nil {
			return false, err
		}
	case "succeeded":
	default:
		return false, ErrConflict
	}
	if err = verifyDamageApplication(ctx, tx, project, op, digest); err != nil {
		return false, err
	}
	return confirmedResult(status == "succeeded", tx.Commit())
}

func damageStartupNotice(r hostruntime.CheckpointDamageRecoveryResult) []byte {
	m := r.Command.Candidate.Fence.Command.Resume().Manifest
	body, _ := json.Marshal(map[string]any{"machine_id": m.Source.MachineID, "checkpoint_id": m.CheckpointID, "state": "running", "process_state_lost": true, "disk_consistency": r.Command.Candidate.DiskConsistency})
	return body
}

func damageStartupObservation(r hostruntime.CheckpointDamageRecoveryResult, recorded time.Time) ([]byte, []byte, error) {
	c := r.Command
	op, h := c.Candidate.Identity.OperationID, c.SHA256()
	source := c.Candidate.Fence.Command.Resume().Manifest.Source
	report, err := json.Marshal(RuntimeObservation{ReportKey: op, OperationID: op, CommandSHA256: h, ObservedAt: r.CompletedAt, Status: r.Status})
	if err != nil {
		return nil, nil, err
	}
	receipt, err := json.Marshal(ObservationReceipt{ReportKey: op, OperationID: op, MachineID: source.MachineID, NodeID: source.NodeID, CommandSHA: h, ReportedState: "running", ObservedState: "running", Applied: true, ReceivedAt: recorded.UTC(), ReservationsHeld: true})
	return report, receipt, err
}

func applyDamageStartup(ctx context.Context, tx *sql.Tx, project, op, digest string) error {
	v, err := lockDamageStartupLineage(ctx, tx, project, op)
	if err != nil {
		return err
	}
	next := v.successor.Machine
	if v.successor.Recovery.SHA256() != digest {
		return ErrConflict
	}
	var generation string
	err = tx.QueryRowContext(ctx, `SELECT n.reported_generation FROM nodes n JOIN node_inventory v ON v.id=n.id JOIN node_qualifications q ON q.id=n.qualification_id
 WHERE n.id=$1 AND v.state='Ready' AND v.readiness_scope='linux_microvm' AND q.node_id=n.id
 AND q.generation_sha256=n.reported_generation AND q.accepted_at IS NOT NULL`, next.NodeID).Scan(&generation)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoCapacity
	}
	if err != nil {
		return err
	}
	if generation != next.NodeGeneration {
		return ErrConflict
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256,previous_operation_id) VALUES($1,$2,$3,$4,$5,1,$6,$7)`, op, next.MachineID, next.NodeID, next.AssignmentID, next.Generation, generation, next.PreviousOperationID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO machine_command_receipts(operation_id,machine_id,assignment_id,node_id,command_sha256,received_at) VALUES($1,$2,$3,$4,$5,$6)`, op, next.MachineID, next.AssignmentID, next.NodeID, digest, v.recorded); err != nil {
		return err
	}
	var rev int64
	err = tx.QueryRowContext(ctx, `UPDATE machines SET current_operation_id=$2,assignment_id=$3,generation=$4,node_generation_sha256=$5,
 desired_state='running',desired_revision=desired_revision+1,observed_state='running',observed_revision=observed_revision+1,
 observed_at=$6,runtime_started_at=$7,runtime_stopped_at=NULL
 WHERE id=$1 AND current_operation_id=$8 AND observed_state='checkpoint_damaged' AND desired_state='suspended' RETURNING observed_revision`,
		next.MachineID, op, next.AssignmentID, next.Generation, generation, v.result.CompletedAt, v.result.Status.StartedAt, v.source.CurrentOperationID).Scan(&rev)
	if err != nil {
		return err
	}
	var interval int64
	err = tx.QueryRowContext(ctx, `INSERT INTO machine_running_intervals(machine_id,generation) VALUES($1,$2)
    ON CONFLICT(machine_id) DO UPDATE SET generation=EXCLUDED.generation,accepted_at=clock_timestamp()
    WHERE machine_running_intervals.generation<EXCLUDED.generation RETURNING generation`, next.MachineID, next.Generation).Scan(&interval)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	report, receipt, err := damageStartupObservation(v.result, v.recorded)
	if err != nil {
		return err
	}
	hash := sha256.Sum256(report)
	if _, err = tx.ExecContext(ctx, `INSERT INTO machine_runtime_observations(operation_id,report_key,machine_id,node_id,request_sha256,report,receipt,applied_revision,received_at)
 VALUES($1,$1,$2,$3,$4,$5,$6,$7,$8)`, op, next.MachineID, next.NodeID, hash[:], string(report), string(receipt), rev, v.recorded); err != nil {
		return err
	}
	notice := damageStartupNotice(v.result)
	var revision int64
	if err = tx.QueryRowContext(ctx, `UPDATE operations SET status='succeeded',revision=revision+1,observed_state=$2 WHERE id=$1 AND status='pending' RETURNING revision`, op, string(notice)).Scan(&revision); err != nil {
		return err
	}
	return observationEvent(ctx, tx, op, "operation.transitioned", revision, notice)
}

// Read only durable history. Later lifecycle operations may have replaced
// the current machine assignment and running interval.
func verifyDamageApplication(ctx context.Context, tx *sql.Tx, project, op, digest string) error {
	var result, hash, report, receipt, notice []byte
	var recorded time.Time
	err := tx.QueryRowContext(ctx, `SELECT f.recovery_result,f.recovery_recorded_at,r.request_sha256,r.report,r.receipt,o.observed_state
 FROM checkpoint_damage_fences f JOIN operations o ON o.id=f.recovery_operation_id AND o.project_id=f.project_id
 JOIN machine_incarnations i ON i.operation_id=o.id AND i.machine_id=f.machine_id AND i.node_id=f.node_id
 JOIN machine_command_receipts c ON c.operation_id=i.operation_id AND c.assignment_id=i.assignment_id AND c.command_sha256=f.recovery_sha256
 JOIN machine_runtime_observations r ON r.operation_id=i.operation_id AND r.report_key=i.operation_id AND r.applied_revision IS NOT NULL
 WHERE f.project_id=$1 AND o.id=$2 AND f.recovery_sha256=$3 AND o.status='succeeded' AND o.action='machine.checkpoint.damage-recover'
 AND i.previous_operation_id=f.resume_operation_id AND i.transition_canceled_at IS NULL
 AND i.assignment_id=f.recovery_command #>> '{machine,assignment_id}'
 AND i.generation::text=f.recovery_command #>> '{machine,generation}'
 AND i.node_generation_sha256=f.recovery_command #>> '{machine,node_generation_sha256}'
 AND c.received_at=f.recovery_recorded_at AND r.received_at=f.recovery_recorded_at`, project, op, digest).Scan(&result, &recorded, &hash, &report, &receipt, &notice)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	var r hostruntime.CheckpointDamageRecoveryResult
	if decodeStrictJSON(result, &r) != nil || !r.ValidFor(r.Command) || r.Command.SHA256() != digest {
		return ErrConflict
	}
	expected, ack, err := damageStartupObservation(r, recorded)
	if err != nil {
		return err
	}
	h := sha256.Sum256(expected)
	if !bytes.Equal(h[:], hash) {
		return ErrConflict
	}
	var same bool
	if err = tx.QueryRowContext(ctx, `SELECT $1::jsonb=$2::jsonb AND $3::jsonb=$4::jsonb AND $5::jsonb=$6::jsonb`, string(report), string(expected), string(receipt), string(ack), string(notice), string(damageStartupNotice(r))).Scan(&same); err != nil {
		return err
	}
	if !same {
		return ErrConflict
	}
	return nil
}
