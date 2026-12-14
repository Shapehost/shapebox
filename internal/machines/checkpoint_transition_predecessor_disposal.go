package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"time"
)

type TransitionPredecessorDisposalOperation struct {
	CheckpointID string                                           `json:"checkpoint_id"`
	IssuerID     string                                           `json:"-"`
	Command      hostruntime.TransitionPredecessorDisposalCommand `json:"command"`
	Result       *hostruntime.TransitionPredecessorDisposalResult `json:"result,omitempty"`
}

func readTransitionPredecessorDisposal(ctx context.Context, tx *sql.Tx, operation string) (TransitionPredecessorDisposalOperation, error) {
	var out TransitionPredecessorDisposalOperation
	var raw, result []byte
	err := tx.QueryRowContext(ctx, `SELECT a.checkpoint_id,l.issuer_id,l.command,l.result FROM checkpoint_transition_lifecycle l JOIN checkpoint_resume_attempts a ON a.operation_id=l.resume_operation_id WHERE l.operation_id=$1 AND l.kind='predecessor_disposal'`, operation).Scan(&out.CheckpointID, &out.IssuerID, &raw, &result)
	if err != nil {
		return out, err
	}
	if json.Unmarshal(raw, &out.Command) != nil || !out.Command.Valid() || out.Command.OperationID != operation || out.Command.Retirement.Command.Resume.Manifest.CheckpointID != out.CheckpointID {
		return out, ErrConflict
	}
	if len(result) > 0 && (json.Unmarshal(result, &out.Result) != nil || out.Result == nil || !out.Result.ValidFor(out.Command)) {
		return out, ErrConflict
	}
	return out, nil
}
func readTransitionPredecessorRetirement(ctx context.Context, tx *sql.Tx, id string) (string, *hostruntime.CheckpointResumeRetirementResult, error) {
	var cp string
	var raw []byte
	err := tx.QueryRowContext(ctx, `SELECT checkpoint_id,result FROM checkpoint_resume_retirements WHERE operation_id=$1`, id).Scan(&cp, &raw)
	if err != nil {
		return cp, nil, err
	}
	var r hostruntime.CheckpointResumeRetirementResult
	if json.Unmarshal(raw, &r) != nil || !r.ValidFor(r.Command) || r.Command.OperationID != id || r.Command.Resume.Manifest.CheckpointID != cp {
		return cp, nil, ErrConflict
	}
	return cp, &r, nil
}
func transitionPredecessorAllocation(ctx context.Context, tx *sql.Tx, cp CheckpointOperation, c hostruntime.TransitionPredecessorDisposalCommand) (string, int64, error) {
	_, retirement, err := readTransitionPredecessorRetirement(ctx, tx, c.Retirement.Command.OperationID)
	if err != nil {
		return "", 0, err
	}
	if !sameCheckpointJSON(retirement, c.Retirement) {
		return "", 0, ErrConflict
	}
	var released bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases WHERE resume_operation_id=$1) OR EXISTS(SELECT 1 FROM checkpoint_resume_disposals WHERE resume_operation_id=$1 AND result IS NOT NULL)`, c.Retirement.Command.Resume.Identity.OperationID).Scan(&released); err != nil {
		return "", 0, err
	}
	if released {
		return "", 0, ErrConflict
	}
	kind, budget, err := resumeDisposalAllocation(ctx, tx, cp, c.Retirement)
	if err != nil {
		return "", 0, err
	}
	if budget != c.CopyBudgetMiB() {
		return "", 0, ErrConflict
	}
	return kind, budget, nil
}
func transitionPredecessorDisposalPending(ctx context.Context, tx *sql.Tx, cp CheckpointOperation, op TransitionPredecessorDisposalOperation) (TransitionOperation, error) {
	r, err := transitionRecoveryCurrent(ctx, tx, cp, op.IssuerID)
	if err != nil {
		return r, err
	}
	if op.Result != nil || (cp.State != "transitioning" && cp.State != "transition_running" && cp.State != "transition_terminal") || r.Command.SHA256() != op.Command.Transition.SHA256() {
		return r, ErrConflict
	}
	previous, err := transitionPredecessorPreviousDisposal(ctx, tx, op.Command.Retirement)
	if err != nil {
		return r, err
	}
	if !sameCheckpointJSON(previous, op.Command.PreviousDisposal) {
		return r, ErrConflict
	}
	_, _, err = transitionPredecessorAllocation(ctx, tx, cp, op.Command)
	return r, err
}
func (s *Store) requestTransitionPredecessorDisposal(ctx context.Context, actor, project, machine, key, terminalID string) (TransitionPredecessorDisposalOperation, bool, error) {
	var zero TransitionPredecessorDisposalOperation
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !commandID.MatchString(terminalID) || !text(key, 256) {
		return zero, false, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, false, err
	}
	defer tx.Rollback()
	if err = admin(ctx, tx, actor); err != nil {
		return zero, false, err
	}
	if err = member(ctx, tx, actor, project, true); err != nil {
		return zero, false, err
	}
	raw, _ := json.Marshal(struct{ Machine, Terminal string }{machine, terminalID})
	hash := sha256.Sum256(raw)
	if err = machineInProject(ctx, tx, project, machine); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "transition-predecessor-disposal:"+project+":"+key); err != nil {
		return zero, false, err
	}
	var old string
	var oldHash []byte
	err = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint-transition-predecessor-disposal' AND idempotency_key=$2`, project, key).Scan(&old, &oldHash)
	if err == nil {
		if !bytes.Equal(hash[:], oldHash) {
			return zero, false, ErrConflict
		}
		out, e := readTransitionPredecessorDisposal(ctx, tx, old)
		if e != nil {
			return zero, false, e
		}
		return confirmedRelease(out, true, tx.Commit())
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return zero, false, err
	}
	var pool, node string
	if err = tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&pool); err != nil {
		return zero, false, err
	}
	if err = tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node); err != nil {
		return zero, false, ErrUnauthorized
	}
	if err = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&node); err != nil {
		return zero, false, err
	}
	if err = tx.QueryRowContext(ctx, `SELECT id FROM machines WHERE id=$1 FOR UPDATE`, machine).Scan(&machine); err != nil {
		return zero, false, err
	}
	if err = bodyRecordOwned(ctx, tx, ownedResumeRetirement, terminalID, machine, project); err != nil {
		return zero, false, err
	}
	checkpointID, retirement, err := readTransitionPredecessorRetirement(ctx, tx, terminalID)
	if err != nil {
		return zero, false, err
	}
	cp, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 AND machine_id=$2 AND project_id=$3 FOR UPDATE`, checkpointID, machine, project))
	if err != nil {
		return zero, false, err
	}
	operation, err := id()
	if err != nil {
		return zero, false, err
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return zero, false, err
	}
	if cp.ResumeCommand == nil || cp.ResumeCommand.CheckpointTransition == nil {
		return zero, false, ErrConflict
	}
	c := hostruntime.TransitionPredecessorDisposalCommand{Version: 1, OperationID: operation, Retirement: *retirement, Transition: *cp.ResumeCommand.CheckpointTransition, IssuedAt: now.UTC()}
	c.PreviousDisposal, err = transitionPredecessorPreviousDisposal(ctx, tx, *retirement)
	if err != nil {
		return zero, false, err
	}
	if !c.Valid() {
		return zero, false, ErrConflict
	}
	op := TransitionPredecessorDisposalOperation{CheckpointID: cp.ID, IssuerID: actor, Command: c}
	if _, err = transitionPredecessorDisposalPending(ctx, tx, cp, op); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint-transition-predecessor-disposal',$3,$4,$5)`, operation, project, key, hash[:], string(raw)); err != nil {
		return zero, false, err
	}
	command, _ := json.Marshal(c)
	if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_transition_lifecycle(operation_id,resume_operation_id,kind,issuer_id,command,retired_resume_operation_id) VALUES($1,$2,'predecessor_disposal',$3,$4,$5)`, operation, cp.ResumeCommand.OperationID, actor, string(command), retirement.Command.Resume.Identity.OperationID); err != nil {
		return zero, false, err
	}
	if err = observationEvent(ctx, tx, operation, "operation.requested", 0, command); err != nil {
		return zero, false, err
	}
	return confirmedRelease(op, false, audit.RecordAndCommit(ctx, tx, operatorEvent(actor, true, "checkpoint.transition", "machine.checkpoint-transition-predecessor-disposal", project, machine, operation)))
}

func transitionPredecessorPreviousDisposal(ctx context.Context, tx *sql.Tx, retirement hostruntime.CheckpointResumeRetirementResult) (*hostruntime.CheckpointResumeDisposalCommand, error) {
	prior, err := scanResumeDisposal(tx.QueryRowContext(ctx, `SELECT `+disposalColumns+` FROM checkpoint_resume_disposals WHERE retirement_operation_id=$1`, retirement.Command.OperationID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if prior.Result != nil || prior.Command.Retirement.SHA256() != retirement.SHA256() {
		return nil, ErrConflict
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT execution FROM checkpoint_resume_disposal_executions WHERE disposal_operation_id=$1 ORDER BY sequence LIMIT 17`, prior.OperationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var raw []byte
		if err = rows.Scan(&raw); err != nil {
			return nil, err
		}
		count++
		var e hostruntime.CheckpointResumeDisposalExecution
		if json.Unmarshal(raw, &e) != nil || !e.Valid() || e.Command.SHA256() != prior.Command.SHA256() || e.Preparation.ExpiresAt.After(now) {
			return nil, ErrConflict
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if count > 16 {
		return nil, ErrConflict
	}
	if count == 0 {
		return nil, nil
	}
	return &prior.Command, nil
}

// An interrupted old disposal may survive the generation change, but no old
// execution interval may still be live. Its immutable retirement must occur in
// the exact approved prior ownership; physical debt is retained until a typed
// current-generation disposal receipt arrives.
func transitionPendingPredecessorDisposals(ctx context.Context, tx *sql.Tx, cp CheckpointOperation) error {
	rows, err := tx.QueryContext(ctx, `SELECT retirement_operation_id FROM checkpoint_resume_disposals WHERE checkpoint_id=$1 AND completed_at IS NULL LIMIT 17`, cp.ID)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if len(ids) > 16 || cp.RetryOwnership == nil {
		return ErrConflict
	}
	for _, id := range ids {
		checkpointID, r, err := readTransitionPredecessorRetirement(ctx, tx, id)
		if err != nil {
			return err
		}
		if checkpointID != cp.ID || cp.SuspendReceipt == nil || r.Command.Resume.ManifestSHA256 != cp.SuspendReceipt.Manifest.SHA256() {
			return ErrConflict
		}
		found := false
		for _, old := range cp.RetryOwnership.RetiredAttempts {
			if old == r.StoreRetirement() {
				found = true
				break
			}
		}
		if !found {
			return ErrConflict
		}
		if _, err = transitionPredecessorPreviousDisposal(ctx, tx, *r); err != nil {
			return err
		}
	}
	return nil
}
