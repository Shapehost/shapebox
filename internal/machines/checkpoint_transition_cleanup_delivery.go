package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"time"
)

func transitionCleanupNode(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, operation string) (CheckpointOperation, TransitionCleanupOperation, error) {
	op, err := readTransitionCleanup(ctx, tx, operation)
	if err != nil {
		return CheckpointOperation{}, op, nodeRecord(err)
	}
	cp, err := checkpointNode(ctx, tx, leaf, op.CheckpointID)
	if err != nil {
		return cp, op, err
	}
	op, err = readTransitionCleanup(ctx, tx, operation)
	return cp, op, err
}
func transitionCleanupLineage(ctx context.Context, tx *sql.Tx, cp CheckpointOperation, op TransitionCleanupOperation) error {
	c := op.Command
	if cp.State != "transition_cleaning" || cp.MachineID != c.MachineID || cp.NodeID != c.NodeID {
		return ErrConflict
	}
	var current, assignment, generationSHA string
	var generation int64
	if err := tx.QueryRowContext(ctx, `SELECT current_operation_id,assignment_id,generation,node_generation_sha256 FROM machines WHERE id=$1 AND desired_state='deleted'`, cp.MachineID).Scan(&current, &assignment, &generation, &generationSHA); err != nil {
		return err
	}
	command, err := loadCommand(ctx, tx, cp.NodeID, current)
	if err != nil || !command.Valid() {
		return ErrConflict
	}
	if command.NodeGeneration != c.NodeGenerationSHA256 || generationSHA != command.NodeGeneration || assignment != command.AssignmentID || generation != command.Generation {
		return ErrConflict
	}
	if command.OperationID != c.StartOperationID || command.SHA256() != c.StartCommandSHA256 {
		match := false
		for _, edge := range c.Transitions {
			if edge.Resume.Identity.OperationID == current && edge.Ownership.ResumeExit == nil && edge.Resume.Manifest.Source.StartOperationID == c.StartOperationID && edge.Resume.Manifest.Source.StartCommandSHA256 == c.StartCommandSHA256 {
				match = true
			}
		}
		if !match {
			return ErrConflict
		}
	}
	// CKP-105 S4: a settled suspend abort pins nothing; admission
	// (requestTransitionCleanup) skips it, so the lineage count does too.
	var count int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM machine_checkpoints WHERE machine_id=$1 AND state<>'suspend_aborted'`, cp.MachineID).Scan(&count); err != nil {
		return err
	}
	if count != len(c.Checkpoints) {
		return ErrConflict
	}
	edges := map[string]hostruntime.TransitionCleanupEdge{}
	for _, e := range c.Transitions {
		edges[e.Resume.Manifest.CheckpointID] = e
	}
	for _, pin := range c.Checkpoints {
		p, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 AND machine_id=$2`, pin.CheckpointID, cp.MachineID))
		if err != nil {
			return err
		}
		if p.SuspendReceipt == nil || p.SuspendReceipt.Manifest.SHA256() != pin.ManifestSHA256 {
			return ErrConflict
		}
		if expected, ok := edges[p.ID]; ok {
			actual, err := transitionCleanupEdge(ctx, tx, p)
			if err != nil || !sameCheckpointJSON(expected, actual) {
				return ErrConflict
			}
		}
	}
	return nil
}
func (s *Store) authorizeTransitionCleanup(ctx context.Context, leaf *x509.Certificate, operation, hash string) (hostruntime.TransitionCleanupExecution, executiongrant.Grant, error) {
	var e hostruntime.TransitionCleanupExecution
	var g executiongrant.Grant
	if !commandID.MatchString(operation) || !commandHash.MatchString(hash) {
		return e, g, ErrInvalid
	}
	if s.signer == nil {
		return e, g, ErrNoCapacity
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return e, g, err
	}
	defer tx.Rollback()
	cp, op, err := transitionCleanupNode(ctx, tx, leaf, operation)
	if err != nil {
		return e, g, err
	}
	if op.Result != nil || op.Command.SHA256() != hash {
		return e, g, ErrConflict
	}
	if err = admin(ctx, tx, op.IssuerID); err != nil {
		return e, g, err
	}
	if err = member(ctx, tx, op.IssuerID, cp.ProjectID, true); err != nil {
		return e, g, err
	}
	if err = transitionCleanupLineage(ctx, tx, cp, op); err != nil {
		return e, g, err
	}
	var current bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machines m JOIN nodes n ON n.id=m.node_id JOIN project_quotas q ON q.project_id=m.project_id WHERE m.id=$1 AND m.node_generation_sha256=$2 AND n.reported_generation=$2 AND n.pool=q.pool AND n.revoked_at IS NULL)`, cp.MachineID, op.Command.NodeGenerationSHA256).Scan(&current); err != nil || !current {
		return e, g, ErrConflict
	}
	delivery, err := id()
	if err != nil {
		return e, g, err
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return e, g, err
	}
	now = now.UTC()
	e = hostruntime.TransitionCleanupExecution{Version: 1, Command: op.Command, DeliveryID: delivery, IssuedAt: now, ExpiresAt: now.Add(30 * time.Second)}
	if !e.Valid() {
		return e, g, ErrConflict
	}
	g, err = s.signTransitionLifecycle(ctx, tx, executiongrant.CheckpointTransitionCleanupScope, cp.NodeID, op.Command.NodeGenerationSHA256, operation, e.SHA256(), e, now, e.ExpiresAt)
	if err != nil {
		return e, g, err
	}
	if err = tx.Commit(); err != nil {
		return hostruntime.TransitionCleanupExecution{}, executiongrant.Grant{}, err
	}
	return e, g, nil
}
func (s *Store) completeTransitionCleanup(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionCleanupResult) (TransitionCleanupOperation, bool, error) {
	var zero TransitionCleanupOperation
	if !input.ValidFor(input.Command) {
		return zero, false, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, false, err
	}
	defer tx.Rollback()
	cp, op, err := transitionCleanupNode(ctx, tx, leaf, input.Command.OperationID)
	if err != nil {
		return zero, false, err
	}
	if op.Command.SHA256() != input.Command.SHA256() {
		return zero, false, ErrConflict
	}
	if op.Result != nil {
		if !sameCheckpointJSON(op.Result, input) {
			return zero, false, ErrConflict
		}
		return confirmedRelease(op, true, tx.Commit())
	}
	if err = transitionCleanupLineage(ctx, tx, cp, op); err != nil {
		return zero, false, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT execution FROM checkpoint_transition_execution_grants WHERE operation_id=$1`, op.Command.OperationID)
	if err != nil {
		return zero, false, err
	}
	accepted := false
	count := 0
	for rows.Next() {
		count++
		var raw []byte
		if err = rows.Scan(&raw); err != nil {
			rows.Close()
			return zero, false, err
		}
		var e hostruntime.TransitionCleanupExecution
		if json.Unmarshal(raw, &e) != nil || !e.Valid() {
			rows.Close()
			return zero, false, ErrConflict
		}
		accepted = accepted || e.AcceptsResult(input)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return zero, false, err
	}
	if !accepted || count > 16 {
		return zero, false, ErrConflict
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return zero, false, err
	}
	if input.CompletedAt.After(now.Add(5 * time.Second)) {
		return zero, false, ErrConflict
	}
	body, _ := json.Marshal(input)
	// The exact whole-lineage physical deletion receipt releases every remaining
	// copy and capture, including ordinary successors. Already released rows keep
	// their original immutable receipts.
	for _, pin := range op.Command.Checkpoints {
		if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_resume_copy_releases(resume_operation_id,checkpoint_id,release_operation_id,copy_disk_mib,receipt,completed_at) SELECT a.operation_id,a.checkpoint_id,$2,a.additional_disk_mib,$3,$4 FROM checkpoint_resume_attempts a WHERE a.checkpoint_id=$1 AND a.additional_disk_mib>0 AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases x WHERE x.resume_operation_id=a.operation_id)`, pin.CheckpointID, op.Command.OperationID, string(body), input.CompletedAt); err != nil {
			return zero, false, err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE machine_checkpoint_reservations SET released_at=$3,release_receipt=$2 WHERE checkpoint_id=$1 AND released_at IS NULL`, pin.CheckpointID, string(body), input.CompletedAt); err != nil {
			return zero, false, err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='retired' WHERE id=$1`, pin.CheckpointID); err != nil {
			return zero, false, err
		}
	}
	if _, err = tx.ExecContext(ctx, `UPDATE machine_reservations SET compute_released_at=COALESCE(compute_released_at,$2),disk_released_at=COALESCE(disk_released_at,$2),released_at=$2 WHERE machine_id=$1 AND released_at IS NULL`, cp.MachineID, input.CompletedAt); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE machines SET observed_state='deleted',observed_at=$2,observed_revision=observed_revision+1 WHERE id=$1`, cp.MachineID, input.CompletedAt); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE checkpoint_transition_lifecycle SET result=$2,completed_at=$3 WHERE operation_id=$1`, op.Command.OperationID, string(body), input.CompletedAt); err != nil {
		return zero, false, err
	}
	var revision int64
	if err = tx.QueryRowContext(ctx, `UPDATE operations SET status='succeeded',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, op.Command.OperationID, string(body)).Scan(&revision); err != nil {
		return zero, false, err
	}
	if err = observationEvent(ctx, tx, op.Command.OperationID, "operation.transitioned", revision, body); err != nil {
		return zero, false, err
	}
	op.Result = &input
	return confirmedRelease(op, false, tx.Commit())
}
