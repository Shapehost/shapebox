package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"time"
)

type TransitionCollectOperation struct {
	CheckpointID string                               `json:"checkpoint_id"`
	IssuerID     string                               `json:"-"`
	Command      hostruntime.TransitionCollectCommand `json:"command"`
	Result       *hostruntime.TransitionCollectResult `json:"result,omitempty"`
}

func readTransitionCollect(ctx context.Context, tx *sql.Tx, id string) (TransitionCollectOperation, error) {
	var out TransitionCollectOperation
	var raw, result []byte
	err := tx.QueryRowContext(ctx, `SELECT a.checkpoint_id,l.issuer_id,l.command,l.result FROM checkpoint_transition_lifecycle l JOIN checkpoint_resume_attempts a ON a.operation_id=l.resume_operation_id WHERE l.operation_id=$1 AND l.kind='collection'`, id).Scan(&out.CheckpointID, &out.IssuerID, &raw, &result)
	if err != nil {
		return out, err
	}
	if json.Unmarshal(raw, &out.Command) != nil || !out.Command.Valid() || out.Command.OperationID != id || out.Command.Resume.Command.Manifest.CheckpointID != out.CheckpointID {
		return out, ErrConflict
	}
	if len(result) > 0 && (json.Unmarshal(result, &out.Result) != nil || out.Result == nil || !out.Result.ValidFor(out.Command)) {
		return out, ErrConflict
	}
	return out, nil
}
func (s *Store) requestTransitionCollect(ctx context.Context, actor, project, checkpointID, key string) (TransitionCollectOperation, bool, error) {
	var empty TransitionCollectOperation
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(checkpointID) || !text(key, 256) {
		return empty, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	if e = admin(ctx, tx, actor); e != nil {
		return empty, false, e
	}
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, false, e
	}
	raw, _ := json.Marshal(map[string]string{"checkpoint_id": checkpointID})
	hash := sha256.Sum256(raw)
	if e = checkpointInProject(ctx, tx, project, checkpointID); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "checkpoint-transition-collect:"+project+":"+key); e != nil {
		return empty, false, e
	}
	var operation string
	var old []byte
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint-transition-collect' AND idempotency_key=$2`, project, key).Scan(&operation, &old)
	if e == nil {
		if !bytes.Equal(old, hash[:]) {
			return empty, false, ErrConflict
		}
		r, e := readTransitionCollect(ctx, tx, operation)
		if e != nil {
			return empty, false, e
		}
		return r, true, tx.Commit()
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, false, e
	}
	var pool, node, machine string
	if e = tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&pool); e != nil {
		return empty, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT node_id,machine_id FROM machine_checkpoints WHERE id=$1 AND project_id=$2`, checkpointID, project).Scan(&node, &machine); errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrUnauthorized
	} else if e != nil {
		return empty, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&node); e != nil {
		return empty, false, e
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 FOR UPDATE`, machine))
	if e != nil {
		return empty, false, e
	}
	if !((m.DesiredState == "running" && m.ObservedState == "running") || (m.DesiredState == "suspended" && m.ObservedState == "suspended")) {
		return empty, false, ErrConflict
	}
	r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 FOR UPDATE`, checkpointID))
	if e != nil {
		return empty, false, e
	}
	if r.State != "transition_running" || r.SuspendReceipt == nil || r.ResumeCommand == nil || r.ResumeCommand.CheckpointTransition == nil || r.CleanupCommand != nil {
		return empty, false, ErrConflict
	}
	transitioned, e := readTransitionOperation(ctx, tx, r.ResumeCommand.OperationID)
	if e != nil || transitioned.Result == nil || !transitioned.Result.ValidFor(*r.ResumeCommand.CheckpointTransition) {
		return empty, false, ErrConflict
	}
	var authorized bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM nodes n JOIN project_quotas q ON q.project_id=$1 WHERE n.id=$2 AND n.pool=q.pool AND n.reported_generation=$3 AND n.revoked_at IS NULL)`, project, node, r.ResumeCommand.NodeGeneration).Scan(&authorized); e != nil || !authorized {
		return empty, false, ErrConflict
	}
	disposals, e := checkpointDisposalReferences(ctx, tx, r)
	if e != nil {
		return empty, false, e
	}
	var busy bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_checkpoints WHERE machine_id=$1 AND state IN ('discovering','suspending','resuming','cleaning','aborting','collecting','resume_retiring','resume_retryable'))`, machine).Scan(&busy); e != nil {
		return empty, false, e
	}
	if busy {
		return empty, false, ErrConflict
	}
	successor, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1 AND source_operation_id=$2 AND suspend_receipt IS NOT NULL AND state IN ('suspended','running') FOR UPDATE`, machine, r.ResumeCommand.OperationID))
	if e != nil {
		return empty, false, ErrConflict
	}
	if successor.SuspendReceipt == nil || successor.ID == r.ID {
		return empty, false, ErrConflict
	}
	currentMatches := m.DesiredState == "suspended" && successor.Discovery.Source.StartOperationID == m.CurrentOperationID
	if m.DesiredState == "running" && successor.ResumeCommand != nil && successor.ResumeCommand.CheckpointResume != nil && successor.ResumeCommand.Valid() && successor.ResumeReceipt != nil && successor.ResumeCommand.OperationID == m.CurrentOperationID && successor.ResumeReceipt.ValidFor(*successor.ResumeCommand.CheckpointResume) {
		currentMatches = true
	}
	if !currentMatches {
		return empty, false, ErrConflict
	}
	operation, e = id()
	if e != nil {
		return empty, false, e
	}
	owner := transitionExpectedOwner(transitioned)
	exit := successor.SuspendReceipt.SourceExit
	owner.ResumeExit = &exit
	owner.Phase = "transition_exited"
	owner.Revision++
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, false, e
	}
	command := hostruntime.TransitionCollectCommand{Version: 1, OperationID: operation, Resume: *transitioned.Result, ExpectedOwnership: owner, Successor: *successor.SuspendReceipt, PriorDisposals: disposals, IssuedAt: now.UTC()}
	if !command.Valid() {
		return empty, false, ErrConflict
	}
	var held bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE checkpoint_id=$1 AND released_at IS NULL)`, r.ID).Scan(&held); e != nil {
		return empty, false, e
	}
	if !held {
		return empty, false, ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint-transition-collect',$3,$4,$5)`, operation, project, key, hash[:], string(raw)); e != nil {
		return empty, false, e
	}
	body, _ := json.Marshal(command)
	if _, e = tx.ExecContext(ctx, `INSERT INTO checkpoint_transition_lifecycle(operation_id,resume_operation_id,kind,issuer_id,command) VALUES($1,$2,'collection',$3,$4)`, operation, r.ResumeCommand.OperationID, actor, string(body)); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='collecting' WHERE id=$1`, r.ID); e != nil {
		return empty, false, e
	}
	if e = observationEvent(ctx, tx, operation, "operation.requested", 0, body); e != nil {
		return empty, false, e
	}
	return TransitionCollectOperation{CheckpointID: r.ID, IssuerID: actor, Command: command}, false, tx.Commit()
}
