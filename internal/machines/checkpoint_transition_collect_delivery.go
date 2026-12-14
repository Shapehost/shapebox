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

func transitionCollectNode(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, id string) (CheckpointOperation, TransitionCollectOperation, error) {
	op, err := readTransitionCollect(ctx, tx, id)
	if err != nil {
		return CheckpointOperation{}, op, nodeRecord(err)
	}
	cp, err := checkpointNode(ctx, tx, leaf, op.CheckpointID)
	if err != nil {
		return cp, op, err
	}
	op, err = readTransitionCollect(ctx, tx, id)
	return cp, op, err
}
func transitionCollectionLineage(ctx context.Context, tx *sql.Tx, cp CheckpointOperation, op TransitionCollectOperation) error {
	c := op.Command
	if cp.State != "collecting" || cp.ResumeCommand == nil || cp.ResumeCommand.SHA256() != c.Resume.Command.SHA256() {
		return ErrConflict
	}
	r, err := readTransitionOperation(ctx, tx, c.Resume.Command.Identity.OperationID)
	if err != nil {
		return err
	}
	if r.Result == nil || !sameCheckpointJSON(r.Result, c.Resume) {
		return ErrConflict
	}
	var raw []byte
	if err = tx.QueryRowContext(ctx, `SELECT suspend_receipt FROM machine_checkpoints WHERE id=$1 AND machine_id=$2 AND source_operation_id=$3`, c.Successor.Manifest.CheckpointID, cp.MachineID, c.Resume.Command.Identity.OperationID).Scan(&raw); err != nil {
		return err
	}
	var successor hostruntime.SuspendResult
	if json.Unmarshal(raw, &successor) != nil || !sameCheckpointJSON(successor, c.Successor) {
		return ErrConflict
	}
	budget := c.Resume.Command.Manifest.Resources
	return transitionCopyHeld(ctx, tx, cp, c.Resume.Command.Identity.OperationID, budget.MemoryMiB+budget.DiskMiB+64)
}
func (s *Store) authorizeTransitionCollect(ctx context.Context, leaf *x509.Certificate, id, hash string) (hostruntime.TransitionCollectExecution, executiongrant.Grant, error) {
	var e hostruntime.TransitionCollectExecution
	var g executiongrant.Grant
	if !commandID.MatchString(id) || !commandHash.MatchString(hash) {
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
	cp, op, err := transitionCollectNode(ctx, tx, leaf, id)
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
	if err = transitionCollectionLineage(ctx, tx, cp, op); err != nil {
		return e, g, err
	}
	var current bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM nodes n JOIN project_quotas q ON q.project_id=$1 JOIN machines m ON m.project_id=q.project_id WHERE m.id=$2 AND m.node_id=n.id AND n.id=$3 AND n.pool=q.pool AND n.reported_generation=$4 AND n.revoked_at IS NULL AND m.desired_state IN ('running','suspended') AND m.observed_state IN ('running','suspended'))`, cp.ProjectID, cp.MachineID, cp.NodeID, op.Command.Resume.Command.Identity.NodeGenerationSHA256).Scan(&current); err != nil || !current {
		return e, g, ErrConflict
	}
	delivery, err := newTransitionDeliveryID()
	if err != nil {
		return e, g, err
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return e, g, err
	}
	now = now.UTC()
	e = hostruntime.TransitionCollectExecution{Version: 1, Command: op.Command, DeliveryID: delivery, IssuedAt: now, ExpiresAt: now.Add(30 * time.Second)}
	if !e.Valid() {
		return e, g, ErrConflict
	}
	g, err = s.signTransitionLifecycle(ctx, tx, executiongrant.CheckpointTransitionCollectScope, cp.NodeID, op.Command.Resume.Command.Identity.NodeGenerationSHA256, id, e.SHA256(), e, now, e.ExpiresAt)
	if err != nil {
		return e, g, err
	}
	if err = tx.Commit(); err != nil {
		return hostruntime.TransitionCollectExecution{}, executiongrant.Grant{}, err
	}
	return e, g, nil
}
func newTransitionDeliveryID() (string, error) { return id() }
func (s *Store) completeTransitionCollect(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionCollectResult) (TransitionCollectOperation, bool, error) {
	var zero TransitionCollectOperation
	if !input.ValidFor(input.Command) {
		return zero, false, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, false, err
	}
	defer tx.Rollback()
	cp, op, err := transitionCollectNode(ctx, tx, leaf, input.Command.OperationID)
	if err != nil {
		return zero, false, err
	}
	if !input.ValidFor(op.Command) {
		return zero, false, ErrConflict
	}
	if op.Result != nil {
		if !sameCheckpointJSON(op.Result, input) {
			return zero, false, ErrConflict
		}
		return confirmedRelease(op, true, tx.Commit())
	}
	if err = transitionCollectionLineage(ctx, tx, cp, op); err != nil {
		return zero, false, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT execution,authorized_at,expires_at FROM checkpoint_transition_execution_grants WHERE operation_id=$1 ORDER BY authorized_at LIMIT 17`, op.Command.OperationID)
	if err != nil {
		return zero, false, err
	}
	accepted := false
	count := 0
	for rows.Next() {
		var raw []byte
		var at, until time.Time
		if err = rows.Scan(&raw, &at, &until); err != nil {
			rows.Close()
			return zero, false, err
		}
		count++
		var e hostruntime.TransitionCollectExecution
		if json.Unmarshal(raw, &e) == nil && e.AcceptsResult(input) && e.IssuedAt.Equal(at) && e.ExpiresAt.Equal(until) {
			accepted = true
		}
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
	budget := input.Command.Resume.Command.Manifest.Resources
	if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_resume_copy_releases(resume_operation_id,checkpoint_id,release_operation_id,copy_disk_mib,receipt,completed_at) VALUES($1,$2,$3,$4,$5,$6)`, input.Command.Resume.Command.Identity.OperationID, cp.ID, op.Command.OperationID, budget.MemoryMiB+budget.DiskMiB+64, string(body), input.CompletedAt); err != nil {
		return zero, false, err
	}
	changed, err := tx.ExecContext(ctx, `UPDATE machine_checkpoint_reservations SET released_at=$3,release_receipt=$2 WHERE checkpoint_id=$1 AND released_at IS NULL`, cp.ID, string(body), input.CompletedAt)
	if err != nil {
		return zero, false, err
	}
	n, err := changed.RowsAffected()
	if err != nil || n != 1 {
		return zero, false, ErrConflict
	}
	if _, err = tx.ExecContext(ctx, `UPDATE checkpoint_transition_lifecycle SET result=$2,completed_at=$3 WHERE operation_id=$1 AND result IS NULL`, op.Command.OperationID, string(body), input.CompletedAt); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='retired' WHERE id=$1`, cp.ID); err != nil {
		return zero, false, err
	}
	var revision int64
	if err = tx.QueryRowContext(ctx, `UPDATE operations SET status='succeeded',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, op.Command.OperationID, string(body)).Scan(&revision); err != nil {
		return zero, false, err
	}
	if err = observationEvent(ctx, tx, op.Command.OperationID, "operation.transitioned", revision, body); err != nil {
		return zero, false, err
	}
	// Collection releases only the consumed checkpoint and target backing copy.
	// The current machine and successor reservations are unchanged.
	op.Result = &input
	return confirmedRelease(op, false, tx.Commit())
}
