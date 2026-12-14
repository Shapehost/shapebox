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

type TransitionAmbiguousOperation struct {
	CheckpointID string                                 `json:"checkpoint_id"`
	IssuerID     string                                 `json:"-"`
	Command      hostruntime.TransitionAmbiguousCommand `json:"command"`
	Result       *hostruntime.TransitionAmbiguousResult `json:"result,omitempty"`
}

func readTransitionAmbiguous(ctx context.Context, tx *sql.Tx, operation string) (TransitionAmbiguousOperation, error) {
	var out TransitionAmbiguousOperation
	var raw, result []byte
	var kind string
	err := tx.QueryRowContext(ctx, `SELECT a.checkpoint_id,l.issuer_id,l.kind,l.command,l.result FROM checkpoint_transition_lifecycle l JOIN checkpoint_resume_attempts a ON a.operation_id=l.resume_operation_id WHERE l.operation_id=$1`, operation).Scan(&out.CheckpointID, &out.IssuerID, &kind, &raw, &result)
	if err != nil {
		return out, err
	}
	if json.Unmarshal(raw, &out.Command) != nil || !out.Command.Valid() || out.Command.OperationID != operation || kind != "ambiguous" || out.Command.Execution.Request.Command.Manifest.CheckpointID != out.CheckpointID {
		return out, ErrConflict
	}
	if len(result) > 0 && (json.Unmarshal(result, &out.Result) != nil || out.Result == nil || !out.Result.ValidFor(out.Command)) {
		return out, ErrConflict
	}
	return out, nil
}

func transitionAmbiguousPending(ctx context.Context, tx *sql.Tx, cp CheckpointOperation, op TransitionAmbiguousOperation) (TransitionOperation, error) {
	r, err := transitionRecoveryCurrent(ctx, tx, cp, op.IssuerID)
	if err != nil {
		return r, err
	}
	if op.Result != nil || cp.State != "transition_terminal" || op.Command.Execution.Request.Command.SHA256() != r.Command.SHA256() || op.Command.ExpectedOwnership.SHA256() != transitionExpectedOwner(r).SHA256() {
		return r, ErrConflict
	}
	var completed bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_transition_lifecycle WHERE resume_operation_id=$1 AND kind IN ('dead_exit','never_launched','ambiguous') AND result IS NOT NULL)`, r.Command.OperationID).Scan(&completed)
	if err != nil {
		return r, err
	}
	if completed {
		return r, ErrConflict
	}
	return r, nil
}

// Private until the complete host/helper/node lifecycle is composed.
func (s *Store) requestTransitionAmbiguous(ctx context.Context, actor, project, machine, key string, expected checkpoint.TransitionOwnership, authority hostruntime.TransitionExecutionAuthorization, prepared hostruntime.PersistentOwnership) (TransitionAmbiguousOperation, bool, error) {
	var zero TransitionAmbiguousOperation
	executionSHA := authority.Execution.SHA256()
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) || !commandHash.MatchString(executionSHA) || prepared.Validate() != nil {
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
	raw, _ := json.Marshal(struct {
		Machine, ExecutionSHA string
		Expected              checkpoint.TransitionOwnership
		Prepared              hostruntime.PersistentOwnership
	}{machine, executionSHA, expected, prepared})
	hash := sha256.Sum256(raw)
	if err = machineInProject(ctx, tx, project, machine); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "transition-ambiguous:"+project+":"+key); err != nil {
		return zero, false, err
	}
	var old string
	var oldHash []byte
	err = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint-transition-ambiguous' AND idempotency_key=$2`, project, key).Scan(&old, &oldHash)
	if err == nil {
		if !bytes.Equal(hash[:], oldHash) {
			return zero, false, ErrConflict
		}
		out, e := readTransitionAmbiguous(ctx, tx, old)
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
	cp, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 AND machine_id=$2 AND project_id=$3 FOR UPDATE`, expected.CheckpointID, machine, project))
	if err != nil {
		return zero, false, err
	}
	if cp.State != "transitioning" && cp.State != "transition_running" && cp.State != "transition_terminal" {
		return zero, false, ErrConflict
	}
	r, err := transitionRecoveryCurrent(ctx, tx, cp, actor)
	if err != nil {
		return zero, false, err
	}
	if expected.SHA256() != transitionExpectedOwner(r).SHA256() {
		return zero, false, ErrConflict
	}
	var outstanding bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_transition_execution_grants WHERE operation_id=$1 AND expires_at>clock_timestamp()) OR EXISTS(SELECT 1 FROM checkpoint_transition_lifecycle WHERE resume_operation_id=$1 AND kind IN ('dead_exit','never_launched','ambiguous') AND result IS NOT NULL)`, r.Command.OperationID).Scan(&outstanding); err != nil {
		return zero, false, err
	}
	if outstanding {
		return zero, false, ErrConflict
	}
	operation, err := id()
	if err != nil {
		return zero, false, err
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return zero, false, err
	}
	if err = s.transitionRecordedLaunchAuthority(ctx, tx, r.Command.OperationID, authority); err != nil {
		return zero, false, err
	}
	execution := authority.Execution
	expires := authority.Grant.Payload.ExpiresAt
	c := hostruntime.TransitionAmbiguousCommand{Version: 1, OperationID: operation, Execution: execution, ExecutionGrantSHA256: authority.GrantSHA256(), ExecutionGrantExpiresAt: expires.UTC(), ExpectedOwnership: expected, Prepared: prepared, IssuedAt: now.UTC()}
	if !c.Valid() {
		return zero, false, ErrConflict
	}

	if _, err = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint-transition-ambiguous',$3,$4,$5)`, operation, project, key, hash[:], string(raw)); err != nil {
		return zero, false, err
	}
	command, _ := json.Marshal(c)
	if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_transition_lifecycle(operation_id,resume_operation_id,kind,issuer_id,command) VALUES($1,$2,$3,$4,$5)`, operation, r.Command.OperationID, "ambiguous", actor, string(command)); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='transition_terminal' WHERE id=$1`, cp.ID); err != nil {
		return zero, false, err
	}
	if err = observationEvent(ctx, tx, operation, "operation.requested", 0, command); err != nil {
		return zero, false, err
	}
	return confirmedRelease(TransitionAmbiguousOperation{CheckpointID: cp.ID, IssuerID: actor, Command: c}, false, audit.RecordAndCommit(ctx, tx, operatorEvent(actor, true, "checkpoint.transition", "machine.checkpoint-transition-ambiguous", project, machine, operation)))
}

// Historical launch authority must be cryptographically valid and match the
// immutable issuance ledger exactly. Expiry permits recovery admission only;
// physical absence remains a separate privileged proof.
func (s *Store) transitionRecordedLaunchAuthority(ctx context.Context, tx *sql.Tx, operation string, authority hostruntime.TransitionExecutionAuthorization) error {
	if s.signer == nil || !s.verifyRetainedGrant(authority.Valid) || authority.Execution.Request.Command.Identity.OperationID != operation {
		return ErrConflict
	}
	var raw []byte
	var authorized, expires time.Time
	if err := tx.QueryRowContext(ctx, `SELECT execution,authorized_at,expires_at FROM checkpoint_transition_execution_grants WHERE operation_id=$1 AND execution_sha256=$2 AND expires_at<=clock_timestamp()`, operation, authority.Execution.SHA256()).Scan(&raw, &authorized, &expires); err != nil {
		return ErrConflict
	}
	var execution hostruntime.TransitionResumeExecution
	if json.Unmarshal(raw, &execution) != nil || execution.SHA256() != authority.Execution.SHA256() || !authority.Grant.Payload.IssuedAt.Equal(authorized) || !authority.Grant.Payload.ExpiresAt.Equal(expires) {
		return ErrConflict
	}
	return nil
}
