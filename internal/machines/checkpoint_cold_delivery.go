package machines

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"time"
)

func coldNode(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, operation string) (CheckpointColdOperation, error) {
	var r CheckpointColdOperation
	var checkpoint string
	if e := tx.QueryRowContext(ctx, `SELECT checkpoint_id FROM machine_checkpoint_cold_recoveries WHERE operation_id=$1`, operation).Scan(&checkpoint); e != nil {
		return r, nodeRecord(e)
	}
	if _, e := checkpointNode(ctx, tx, leaf, checkpoint); e != nil {
		return r, e
	}
	return scanCold(tx.QueryRowContext(ctx, `SELECT `+coldColumns+` FROM machine_checkpoint_cold_recoveries WHERE operation_id=$1 FOR UPDATE`, operation))
}
func (s *Store) NextCheckpointCold(ctx context.Context, leaf *x509.Certificate) (*CheckpointColdOperation, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return nil, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return nil, e
	}
	r, e := scanCold(tx.QueryRowContext(ctx, `SELECT `+coldColumns+` FROM machine_checkpoint_cold_recoveries WHERE node_id=$1 AND receipt IS NULL AND disposal_receipt IS NULL AND launch_recovery_receipt IS NULL AND contained_recovery_receipt IS NULL ORDER BY CASE WHEN launch_recovery_command IS NOT NULL THEN -2 WHEN contained_recovery_command IS NOT NULL THEN -1 WHEN disposal_command IS NOT NULL THEN 0 ELSE 1 END,created_at,operation_id LIMIT 1`, node))
	if e == sql.ErrNoRows {
		return nil, tx.Commit()
	}
	if e != nil {
		return nil, e
	}
	return confirmedResult(&r, tx.Commit())
}
func (s *Store) AuthorizeCheckpointCold(ctx context.Context, leaf *x509.Certificate, operation, hash string) (executiongrant.Grant, error) {
	var empty executiongrant.Grant
	if s.signer == nil {
		return empty, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	r, e := coldNode(ctx, tx, leaf, operation)
	if e != nil {
		return empty, e
	}
	if r.Receipt != nil || r.DisposalCommand != nil || r.LaunchRecoveryCommand != nil || r.ContainedRecoveryCommand != nil || r.Command.SHA256() != hash {
		return empty, ErrConflict
	}
	if e = member(ctx, tx, r.IssuerID, r.ProjectID, true); e != nil {
		return empty, e
	}
	var current, desired string
	if e = tx.QueryRowContext(ctx, `SELECT current_operation_id,desired_state FROM machines WHERE id=$1`, r.MachineID).Scan(&current, &desired); e != nil {
		return empty, e
	}
	if current != operation || desired != "running" {
		return empty, ErrConflict
	}
	if e = checkpointColdEligible(ctx, tx, r.Command); e != nil {
		return empty, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, e
	}
	now = now.UTC()
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_command_receipts(operation_id,machine_id,assignment_id,node_id,command_sha256) VALUES($1,$2,$3,$4,$5) ON CONFLICT(operation_id) DO NOTHING`, operation, r.MachineID, r.Command.AssignmentID, r.NodeID, hash); e != nil {
		return empty, e
	}
	g, e := s.signer.SignCheckpoint(executiongrant.CheckpointColdRecoveryScope, hash, r.NodeID, r.Command.NodeGeneration, operation, now, now.Add(30*time.Second))
	if e != nil {
		return empty, e
	}
	return confirmedResult(g, tx.Commit())
}
func (s *Store) CompleteCheckpointCold(ctx context.Context, leaf *x509.Certificate, input hostruntime.CheckpointColdRecoveryResult) (CheckpointColdOperation, bool, error) {
	var empty CheckpointColdOperation
	if !input.ValidFor(input.Command) {
		return empty, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	r, e := coldNode(ctx, tx, leaf, input.Command.Identity.OperationID)
	if e != nil {
		return empty, false, e
	}
	if r.DisposalReceipt != nil || r.LaunchRecoveryReceipt != nil || r.ContainedRecoveryReceipt != nil || !input.ValidFor(*r.Command.CheckpointColdRecovery) {
		return empty, false, ErrConflict
	}
	if r.Receipt != nil {
		if !sameCheckpointJSON(r.Receipt, input) {
			return empty, false, ErrConflict
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	var current, desired string
	if e = tx.QueryRowContext(ctx, `SELECT current_operation_id,desired_state FROM machines WHERE id=$1`, r.MachineID).Scan(&current, &desired); e != nil {
		return empty, false, e
	}
	if current != r.OperationID || desired != "running" {
		return empty, false, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, false, e
	}
	now = now.UTC()
	if input.CompletedAt.After(now.Add(5 * time.Second)) {
		return empty, false, ErrInvalid
	}
	var receivedHash string
	if e = tx.QueryRowContext(ctx, `SELECT command_sha256 FROM machine_command_receipts WHERE operation_id=$1 AND assignment_id=$2 AND node_id=$3`, r.OperationID, r.Command.AssignmentID, r.NodeID).Scan(&receivedHash); e != nil {
		return empty, false, e
	}
	if receivedHash != r.Command.SHA256() {
		return empty, false, ErrConflict
	}
	raw, _ := json.Marshal(input)
	if r.DisposalCommand != nil {
		var rev int64
		if e = tx.QueryRowContext(ctx, `UPDATE operations SET status='failed',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, r.DisposalCommand.OperationID, string(raw)).Scan(&rev); e != nil {
			return empty, false, e
		}
		if e = observationEvent(ctx, tx, r.DisposalCommand.OperationID, "operation.transitioned", rev, raw); e != nil {
			return empty, false, e
		}
	}
	if r.LaunchRecoveryCommand != nil {
		var rev int64
		if e = tx.QueryRowContext(ctx, `UPDATE operations SET status='failed',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, r.LaunchRecoveryCommand.OperationID, string(raw)).Scan(&rev); e != nil {
			return empty, false, e
		}
		if e = observationEvent(ctx, tx, r.LaunchRecoveryCommand.OperationID, "operation.transitioned", rev, raw); e != nil {
			return empty, false, e
		}
	}
	if r.ContainedRecoveryCommand != nil {
		var rev int64
		if e = tx.QueryRowContext(ctx, `UPDATE operations SET status='failed',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, r.ContainedRecoveryCommand.OperationID, string(raw)).Scan(&rev); e != nil {
			return empty, false, e
		}
		if e = observationEvent(ctx, tx, r.ContainedRecoveryCommand.OperationID, "operation.transitioned", rev, raw); e != nil {
			return empty, false, e
		}
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoint_cold_recoveries SET receipt=$2 WHERE operation_id=$1`, r.OperationID, string(raw)); e != nil {
		return empty, false, e
	}
	if e = recordRunningInterval(ctx, tx, r.MachineID, r.Command.Generation); e != nil {
		return empty, false, e
	}
	var observedRevision int64
	if e = tx.QueryRowContext(ctx, `UPDATE machines SET observed_state='running',observed_at=$3,observed_revision=observed_revision+1,runtime_started_at=$2 WHERE id=$1 RETURNING observed_revision`, r.MachineID, input.Status.StartedAt, input.CompletedAt).Scan(&observedRevision); e != nil {
		return empty, false, e
	}
	observation := RuntimeObservation{ReportKey: r.OperationID, OperationID: r.OperationID, CommandSHA256: r.Command.SHA256(), ObservedAt: input.CompletedAt, Status: input.Status}
	report, _ := json.Marshal(observation)
	reportHash := sha256.Sum256(report)
	receipt := ObservationReceipt{ReportKey: r.OperationID, OperationID: r.OperationID, MachineID: r.MachineID, NodeID: r.NodeID, CommandSHA: r.Command.SHA256(), ReportedState: "running", ObservedState: "running", Applied: true, ReceivedAt: now, ReservationsHeld: true}
	observedReceipt, _ := json.Marshal(receipt)
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_runtime_observations(operation_id,report_key,machine_id,node_id,request_sha256,report,receipt,applied_revision) VALUES($1,$1,$2,$3,$4,$5,$6,$7)`, r.OperationID, r.MachineID, r.NodeID, reportHash[:], string(report), string(observedReceipt), observedRevision); e != nil {
		return empty, false, e
	}
	var rev int64
	if e = tx.QueryRowContext(ctx, `UPDATE operations SET status='succeeded',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, r.OperationID, string(raw)).Scan(&rev); e != nil {
		return empty, false, e
	}
	if e = observationEvent(ctx, tx, r.OperationID, "operation.transitioned", rev, raw); e != nil {
		return empty, false, e
	}
	r.Receipt = &input
	return confirmedRelease(r, false, tx.Commit())
}
