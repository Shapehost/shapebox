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

type TransitionTerminalOperation struct {
	CheckpointID string                                `json:"checkpoint_id"`
	IssuerID     string                                `json:"-"`
	Command      hostruntime.TransitionTerminalCommand `json:"command"`
	Result       *hostruntime.TransitionTerminalResult `json:"result,omitempty"`
}

func readTransitionTerminal(ctx context.Context, tx *sql.Tx, operation string) (TransitionTerminalOperation, error) {
	var out TransitionTerminalOperation
	var raw, result []byte
	var kind string
	err := tx.QueryRowContext(ctx, `SELECT a.checkpoint_id,l.issuer_id,l.kind,l.command,l.result FROM checkpoint_transition_lifecycle l JOIN checkpoint_resume_attempts a ON a.operation_id=l.resume_operation_id WHERE l.operation_id=$1`, operation).Scan(&out.CheckpointID, &out.IssuerID, &kind, &raw, &result)
	if err != nil {
		return out, err
	}
	if json.Unmarshal(raw, &out.Command) != nil || !out.Command.Valid() || out.Command.OperationID != operation || out.Command.Kind != kind || out.Command.Resume.Manifest.CheckpointID != out.CheckpointID {
		return out, ErrConflict
	}
	if len(result) > 0 && (json.Unmarshal(result, &out.Result) != nil || out.Result == nil || !out.Result.ValidFor(out.Command)) {
		return out, ErrConflict
	}
	return out, nil
}

// Recovery may finish after policy or qualification expiry, but must retain
// current actor, pool, node generation and assignment authority.
func transitionRecoveryCurrent(ctx context.Context, tx *sql.Tx, cp CheckpointOperation, issuer string) (TransitionOperation, error) {
	var zero TransitionOperation
	if cp.ResumeCommand == nil || cp.ResumeCommand.Version != 7 || !cp.ResumeCommand.Valid() {
		return zero, ErrConflict
	}
	if err := admin(ctx, tx, issuer); err != nil {
		return zero, err
	}
	if err := member(ctx, tx, issuer, cp.ProjectID, true); err != nil {
		return zero, err
	}
	c := *cp.ResumeCommand
	// n.revoked_at IS NULL is the CKP-104 refusal of the transition lifecycle
	// admissions (ambiguous, disposals, observation): each caller reads it
	// after taking the node row lock that Revoke takes.
	var current bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machines m JOIN nodes n ON n.id=m.node_id JOIN project_quotas q ON q.project_id=m.project_id JOIN machine_reservations h ON h.machine_id=m.id WHERE m.id=$1 AND m.current_operation_id=$2 AND m.assignment_id=$3 AND m.generation=$4 AND m.node_id=$5 AND n.reported_generation=$6 AND m.node_generation_sha256=$6 AND n.pool=q.pool AND n.revoked_at IS NULL AND m.desired_state<>'reboot_fenced' AND h.released_at IS NULL AND h.disk_released_at IS NULL)`, cp.MachineID, c.OperationID, c.AssignmentID, c.Generation, cp.NodeID, c.NodeGeneration).Scan(&current)
	if err != nil {
		return zero, err
	}
	if !current {
		return zero, ErrConflict
	}
	out, err := readTransitionOperation(ctx, tx, c.OperationID)
	if err != nil {
		return zero, err
	}
	if out.Command.SHA256() != c.SHA256() {
		return zero, ErrConflict
	}
	return out, nil
}
func transitionExpectedOwner(r TransitionOperation) checkpoint.TransitionOwnership {
	c := r.Command.CheckpointTransition
	o := checkpoint.TransitionOwnership{Version: 3, CheckpointID: c.Manifest.CheckpointID, ManifestSHA256: c.ManifestSHA256, Revision: c.PriorOwnership.Revision + 1, Phase: "transition_claimed", PriorOwnership: c.PriorOwnership, Transition: c.Proof, Resume: c.ResumeIdentity()}
	if r.Result != nil {
		o.Revision++
		o.Phase = "transition_running"
		runtime := r.Result.Runtime
		o.Runtime = &runtime
	}
	return o
}
func transitionTerminalPending(ctx context.Context, tx *sql.Tx, cp CheckpointOperation, op TransitionTerminalOperation) (TransitionOperation, error) {
	r, err := transitionRecoveryCurrent(ctx, tx, cp, op.IssuerID)
	if err != nil {
		return r, err
	}
	if op.Result != nil || cp.State != "transition_terminal" || op.Command.Resume.SHA256() != r.Command.SHA256() || op.Command.ExpectedOwnership.SHA256() != transitionExpectedOwner(r).SHA256() {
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
func (s *Store) requestTransitionTerminal(ctx context.Context, actor, project, machine, key, kind string, expected checkpoint.TransitionOwnership, unacknowledged ...*hostruntime.TransitionLaunchedIdentity) (TransitionTerminalOperation, bool, error) {
	var zero TransitionTerminalOperation
	if len(unacknowledged) > 1 {
		return zero, false, ErrInvalid
	}
	var launched *hostruntime.TransitionLaunchedIdentity
	if len(unacknowledged) == 1 {
		launched = unacknowledged[0]
	}
	return s.requestTransitionTerminalRecovery(ctx, actor, project, machine, key, kind, expected, launched, nil)
}
func (s *Store) requestTransitionRepair(ctx context.Context, actor, project, machine, key string, expected checkpoint.TransitionOwnership, authority hostruntime.TransitionExecutionAuthorization) (TransitionTerminalOperation, bool, error) {
	return s.requestTransitionTerminalRecovery(ctx, actor, project, machine, key, "never_launched", expected, nil, &authority)
}

// requestTransitionNoDelivery terminalizes an exact expired issuance that was
// never delivered. Host absence alone cannot request or authorize this path.
func (s *Store) requestTransitionNoDelivery(ctx context.Context, actor, project, machine, key string, expected checkpoint.TransitionOwnership, authority hostruntime.TransitionExecutionAuthorization) (TransitionTerminalOperation, bool, error) {
	return s.requestTransitionTerminalRecovery(ctx, actor, project, machine, key, "never_launched", expected, nil, &authority, true)
}
func (s *Store) requestTransitionTerminalRecovery(ctx context.Context, actor, project, machine, key, kind string, expected checkpoint.TransitionOwnership, launched *hostruntime.TransitionLaunchedIdentity, repair *hostruntime.TransitionExecutionAuthorization, noDeliveryMode ...bool) (TransitionTerminalOperation, bool, error) {
	var zero TransitionTerminalOperation
	if len(noDeliveryMode) > 1 {
		return zero, false, ErrInvalid
	}
	noDelivery := len(noDeliveryMode) == 1 && noDeliveryMode[0]
	if noDelivery && repair == nil {
		return zero, false, ErrInvalid
	}
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) || (kind != "never_launched" && kind != "dead_exit") {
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
		Machine, Kind  string
		Expected       checkpoint.TransitionOwnership
		Unacknowledged *hostruntime.TransitionLaunchedIdentity
		Repair         *hostruntime.TransitionExecutionAuthorization
		NoDelivery     bool `json:"no_delivery,omitempty"`
	}{machine, kind, expected, launched, repair, noDelivery})
	hash := sha256.Sum256(raw)
	if err = machineInProject(ctx, tx, project, machine); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "transition-terminal:"+project+":"+key); err != nil {
		return zero, false, err
	}
	var old string
	var oldHash []byte
	err = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint-transition-terminal' AND idempotency_key=$2`, project, key).Scan(&old, &oldHash)
	if err == nil {
		if !bytes.Equal(hash[:], oldHash) {
			return zero, false, ErrConflict
		}
		out, e := readTransitionTerminal(ctx, tx, old)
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
	c := hostruntime.TransitionTerminalCommand{Version: 1, OperationID: operation, Resume: *r.Command.CheckpointTransition, ExpectedOwnership: expected, Kind: kind, IssuedAt: now.UTC(), Unacknowledged: launched, RepairAuthorization: repair, NoDelivery: noDelivery}
	if !c.Valid() {
		return zero, false, ErrConflict
	}
	if repair != nil {
		if err = s.transitionRecordedLaunchAuthority(ctx, tx, r.Command.OperationID, *repair); err != nil {
			return zero, false, err
		}
	}
	if launched != nil {
		var issued bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_transition_execution_grants WHERE operation_id=$1 AND expires_at<=clock_timestamp())`, r.Command.OperationID).Scan(&issued); err != nil {
			return zero, false, err
		}
		if !issued {
			return zero, false, ErrConflict
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint-transition-terminal',$3,$4,$5)`, operation, project, key, hash[:], string(raw)); err != nil {
		return zero, false, err
	}
	command, _ := json.Marshal(c)
	if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_transition_lifecycle(operation_id,resume_operation_id,kind,issuer_id,command) VALUES($1,$2,$3,$4,$5)`, operation, r.Command.OperationID, kind, actor, string(command)); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='transition_terminal' WHERE id=$1`, cp.ID); err != nil {
		return zero, false, err
	}
	if err = observationEvent(ctx, tx, operation, "operation.requested", 0, command); err != nil {
		return zero, false, err
	}
	return confirmedRelease(TransitionTerminalOperation{CheckpointID: cp.ID, IssuerID: actor, Command: c}, false, audit.RecordAndCommit(ctx, tx, operatorEvent(actor, true, "checkpoint.transition", "machine.checkpoint-transition-terminal", project, machine, operation)))
}
