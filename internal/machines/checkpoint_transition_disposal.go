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

type TransitionDisposalOperation struct {
	CheckpointID string                                `json:"checkpoint_id"`
	IssuerID     string                                `json:"-"`
	Command      hostruntime.TransitionDisposalCommand `json:"command"`
	Result       *hostruntime.TransitionDisposalResult `json:"result,omitempty"`
}

func readTransitionDisposal(ctx context.Context, tx *sql.Tx, operation string) (TransitionDisposalOperation, error) {
	var out TransitionDisposalOperation
	var raw, result []byte
	err := tx.QueryRowContext(ctx, `SELECT a.checkpoint_id,l.issuer_id,l.command,l.result FROM checkpoint_transition_lifecycle l JOIN checkpoint_resume_attempts a ON a.operation_id=l.resume_operation_id WHERE l.operation_id=$1 AND l.kind='disposal'`, operation).Scan(&out.CheckpointID, &out.IssuerID, &raw, &result)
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
func transitionCopyHeld(ctx context.Context, tx *sql.Tx, cp CheckpointOperation, resume string, budget int64) error {
	var held bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_resume_attempts a WHERE a.operation_id=$1 AND a.checkpoint_id=$2 AND a.machine_id=$3 AND a.additional_disk_mib=$4 AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases r WHERE r.resume_operation_id=a.operation_id))`, resume, cp.ID, cp.MachineID, budget).Scan(&held)
	if err != nil {
		return err
	}
	if !held {
		return ErrConflict
	}
	return nil
}
func transitionDisposalPending(ctx context.Context, tx *sql.Tx, cp CheckpointOperation, op TransitionDisposalOperation) (TransitionOperation, error) {
	r, err := transitionRecoveryCurrent(ctx, tx, cp, op.IssuerID)
	if err != nil {
		return r, err
	}
	if cp.State != "transition_terminal" || op.Result != nil || r.Command.SHA256() != op.Command.Retirement.Command.Resume.SHA256() {
		return r, ErrConflict
	}
	terminal, err := readTransitionTerminal(ctx, tx, op.Command.Retirement.Command.OperationID)
	if err != nil {
		return r, err
	}
	if terminal.Result == nil || !sameCheckpointJSON(terminal.Result, op.Command.Retirement) {
		return r, ErrConflict
	}
	return r, transitionCopyHeld(ctx, tx, cp, r.Command.OperationID, op.Command.CopyBudgetMiB())
}
func (s *Store) requestTransitionDisposal(ctx context.Context, actor, project, machine, key, terminalID string) (TransitionDisposalOperation, bool, error) {
	var zero TransitionDisposalOperation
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
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "transition-disposal:"+project+":"+key); err != nil {
		return zero, false, err
	}
	var old string
	var oldHash []byte
	err = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint-transition-disposal' AND idempotency_key=$2`, project, key).Scan(&old, &oldHash)
	if err == nil {
		if !bytes.Equal(hash[:], oldHash) {
			return zero, false, ErrConflict
		}
		out, e := readTransitionDisposal(ctx, tx, old)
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
	if err = bodyRecordOwned(ctx, tx, ownedTransitionLifecycle, terminalID, machine, project); err != nil {
		return zero, false, err
	}
	terminal, err := readTransitionTerminal(ctx, tx, terminalID)
	if err != nil {
		return zero, false, err
	}
	if terminal.Result == nil || terminal.Command.Kind != "never_launched" {
		return zero, false, ErrConflict
	}
	cp, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 AND machine_id=$2 AND project_id=$3 FOR UPDATE`, terminal.CheckpointID, machine, project))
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
	c := hostruntime.TransitionDisposalCommand{Version: 1, OperationID: operation, Retirement: *terminal.Result, IssuedAt: now.UTC()}
	if !c.Valid() {
		return zero, false, ErrConflict
	}
	op := TransitionDisposalOperation{CheckpointID: cp.ID, IssuerID: actor, Command: c}
	if _, err = transitionDisposalPending(ctx, tx, cp, op); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint-transition-disposal',$3,$4,$5)`, operation, project, key, hash[:], string(raw)); err != nil {
		return zero, false, err
	}
	command, _ := json.Marshal(c)
	if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_transition_lifecycle(operation_id,resume_operation_id,kind,issuer_id,command) VALUES($1,$2,'disposal',$3,$4)`, operation, terminal.Command.Resume.Identity.OperationID, actor, string(command)); err != nil {
		return zero, false, err
	}
	if err = observationEvent(ctx, tx, operation, "operation.requested", 0, command); err != nil {
		return zero, false, err
	}
	return confirmedRelease(op, false, audit.RecordAndCommit(ctx, tx, operatorEvent(actor, true, "checkpoint.transition", "machine.checkpoint-transition-disposal", project, machine, operation)))
}
