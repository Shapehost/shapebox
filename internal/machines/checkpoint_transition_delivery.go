package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"time"
)

// transitionLaunchFresh is used only after admission. Preparation freshness
// alone cannot authorize the changed machine state; exact current assignment,
// retained allocations and issuer authority are checked again under locks.
func transitionLaunchFresh(ctx context.Context, tx *sql.Tx, r CheckpointOperation) (TransitionOperation, error) {
	var zero TransitionOperation
	if r.State != "transitioning" || r.ResumeCommand == nil || r.ResumeCommand.Version != 7 || !r.ResumeCommand.Valid() {
		return zero, ErrConflict
	}
	c := *r.ResumeCommand
	prep, e := readTransitionPreparation(ctx, tx, c.CheckpointTransition.PreparationID)
	if e != nil {
		return zero, e
	}
	if prep.AcceptedAt == nil || prep.ProjectID != r.ProjectID || prep.MachineID != r.MachineID || prep.Evidence.SHA256() != c.CheckpointTransition.Evidence.SHA256() {
		return zero, ErrConflict
	}
	pool, e := transitionPolicyFresh(ctx, tx, prep)
	if e != nil {
		return zero, e
	}
	var node string
	if e = tx.QueryRowContext(ctx, `SELECT node_id FROM node_capacities WHERE node_id=$1 AND NOT maintenance FOR UPDATE`, r.NodeID).Scan(&node); e != nil {
		return zero, ErrNoCapacity
	}
	if e = transitionQualificationsFresh(ctx, tx, prep, pool); e != nil {
		return zero, e
	}
	if e = qualifiedRuntimeProfile(ctx, tx, node, c.Template); e != nil {
		return zero, e
	}
	if e = qualifiedNetwork(ctx, tx, node, c.Template.NetworkMode); e != nil {
		return zero, e
	}
	var issuer string
	if e = tx.QueryRowContext(ctx, `SELECT issuer_id FROM checkpoint_resume_attempts WHERE operation_id=$1`, c.OperationID).Scan(&issuer); e != nil {
		return zero, e
	}
	if e = member(ctx, tx, issuer, r.ProjectID, true); e != nil {
		return zero, e
	}
	var valid bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machines m JOIN machine_reservations h ON h.machine_id=m.id WHERE m.id=$1 AND m.current_operation_id=$2 AND m.assignment_id=$3 AND m.generation=$4 AND m.desired_state='running' AND m.observed_state='resuming' AND h.released_at IS NULL AND h.compute_released_at IS NULL AND h.disk_released_at IS NULL)`, r.MachineID, c.OperationID, c.AssignmentID, c.Generation).Scan(&valid); e != nil {
		return zero, e
	}
	if !valid {
		return zero, ErrConflict
	}
	result, e := readTransitionOperation(ctx, tx, c.OperationID)
	if e != nil {
		return zero, e
	}
	if result.Result != nil || result.Command.SHA256() != c.SHA256() {
		return zero, ErrConflict
	}
	return result, nil
}

// Private until host terminal/cleanup and protected provenance paths are complete.
func (s *Store) prepareTransitionResume(ctx context.Context, leaf *x509.Certificate, checkpointID, hash string) (hostruntime.TransitionResumePreparationRequest, executiongrant.Grant, error) {
	var q hostruntime.TransitionResumePreparationRequest
	var g executiongrant.Grant
	if !commandID.MatchString(checkpointID) || !commandHash.MatchString(hash) {
		return q, g, ErrInvalid
	}
	if s.signer == nil {
		return q, g, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return q, g, e
	}
	defer tx.Rollback()
	cp, e := checkpointNode(ctx, tx, leaf, checkpointID)
	if e != nil {
		return q, g, e
	}
	// A canceled admission (G18) is never prepared again.
	if e = transitionCanceledRefusal(ctx, tx, cp.ID, hash); e != nil {
		return q, g, e
	}
	r, e := transitionLaunchFresh(ctx, tx, cp)
	if e != nil {
		return q, g, e
	}
	c := r.Command.CheckpointTransition
	if c.SHA256() != hash {
		return q, g, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return q, g, e
	}
	now = now.UTC()
	var raw []byte
	if e = tx.QueryRowContext(ctx, `SELECT preparation_request FROM checkpoint_transition_attempts WHERE operation_id=$1 FOR UPDATE`, r.Command.OperationID).Scan(&raw); e != nil {
		return q, g, e
	}
	if len(raw) > 0 && json.Unmarshal(raw, &q) != nil {
		return hostruntime.TransitionResumePreparationRequest{}, executiongrant.Grant{}, ErrConflict
	}
	if !q.ValidAt(now) {
		q = hostruntime.TransitionResumePreparationRequest{Version: 1, Command: *c, IssuedAt: now, ExpiresAt: now.Add(9 * time.Minute)}
		if !q.Valid() {
			return hostruntime.TransitionResumePreparationRequest{}, executiongrant.Grant{}, ErrConflict
		}
		raw, _ = json.Marshal(q)
		if _, e = tx.ExecContext(ctx, `UPDATE checkpoint_transition_attempts SET preparation_request=$2 WHERE operation_id=$1`, r.Command.OperationID, string(raw)); e != nil {
			return hostruntime.TransitionResumePreparationRequest{}, executiongrant.Grant{}, e
		}
	}
	g, e = s.signer.SignCheckpoint(executiongrant.CheckpointTransitionPrepareScope, q.SHA256(), r.Command.NodeID, r.Command.NodeGeneration, r.Command.OperationID, now, q.ExpiresAt)
	if e != nil {
		return hostruntime.TransitionResumePreparationRequest{}, executiongrant.Grant{}, e
	}
	if e = tx.Commit(); e != nil {
		return hostruntime.TransitionResumePreparationRequest{}, executiongrant.Grant{}, e
	}
	return q, g, nil
}
func (s *Store) authorizeTransitionResume(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionResumeExecution) (executiongrant.Grant, error) {
	var g executiongrant.Grant
	if !input.Valid() {
		return g, ErrInvalid
	}
	if s.signer == nil {
		return g, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return g, e
	}
	defer tx.Rollback()
	cp, e := checkpointNode(ctx, tx, leaf, input.Request.Command.Manifest.CheckpointID)
	if e != nil {
		return g, e
	}
	// A canceled admission (G18) is never authorized; 0068 also refuses the row.
	if e = transitionCanceledRefusal(ctx, tx, cp.ID, input.Request.Command.SHA256()); e != nil {
		return g, e
	}
	r, e := transitionLaunchFresh(ctx, tx, cp)
	if e != nil {
		return g, e
	}
	if r.Command.SHA256() != input.Request.Command.SHA256() {
		return g, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return g, e
	}
	now = now.UTC()
	if !input.ValidAt(now) || input.Preparation.PreparedAt.After(now.Add(5*time.Second)) {
		return g, ErrConflict
	}
	var raw []byte
	if e = tx.QueryRowContext(ctx, `SELECT preparation_request FROM checkpoint_transition_attempts WHERE operation_id=$1 FOR UPDATE`, r.Command.OperationID).Scan(&raw); e != nil {
		return g, e
	}
	var request hostruntime.TransitionResumePreparationRequest
	if json.Unmarshal(raw, &request) != nil || request.SHA256() != input.Request.SHA256() {
		return g, ErrConflict
	}
	var authorized, until time.Time
	e = tx.QueryRowContext(ctx, `SELECT authorized_at,expires_at FROM checkpoint_transition_execution_grants WHERE operation_id=$1 AND execution_sha256=$2`, r.Command.OperationID, input.SHA256()).Scan(&authorized, &until)
	if errors.Is(e, sql.ErrNoRows) {
		var count int
		if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_transition_execution_grants WHERE operation_id=$1`, r.Command.OperationID).Scan(&count); e != nil {
			return g, e
		}
		if count >= 16 {
			return g, ErrConflict
		}
		authorized = now
		until = now.Add(30 * time.Second)
		if input.Preparation.ExpiresAt.Before(until) {
			until = input.Preparation.ExpiresAt
		}
		body, _ := json.Marshal(input)
		if _, e = tx.ExecContext(ctx, `INSERT INTO checkpoint_transition_execution_grants(operation_id,execution_sha256,execution,authorized_at,expires_at) VALUES($1,$2,$3,$4,$5)`, r.Command.OperationID, input.SHA256(), string(body), authorized, until); e != nil {
			return g, e
		}
	} else if e != nil {
		return g, e
	}
	// Exact replay cannot mint a fresh expiry for the same prepared session.
	if !now.Before(until) {
		return g, ErrConflict
	}

	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_command_receipts(operation_id,machine_id,assignment_id,node_id,command_sha256) VALUES($1,$2,$3,$4,$5) ON CONFLICT(operation_id) DO NOTHING`, r.Command.OperationID, r.Command.MachineID, r.Command.AssignmentID, r.Command.NodeID, r.Command.SHA256()); e != nil {
		return g, e
	}
	var receiptHash string
	if e = tx.QueryRowContext(ctx, `SELECT command_sha256 FROM machine_command_receipts WHERE operation_id=$1 AND assignment_id=$2 AND node_id=$3`, r.Command.OperationID, r.Command.AssignmentID, r.Command.NodeID).Scan(&receiptHash); e != nil {
		return g, e
	}
	if receiptHash != r.Command.SHA256() {
		return g, ErrConflict
	}
	g, e = s.signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, input.SHA256(), r.Command.NodeID, r.Command.NodeGeneration, r.Command.OperationID, authorized, until)
	if e != nil {
		return g, e
	}
	if e = tx.Commit(); e != nil {
		return executiongrant.Grant{}, e
	}
	return g, nil
}

// Completion consumes historical issued execution authority; current policy
// revocation cannot erase a real runtime or its retained accounting obligations.
func (s *Store) completeTransitionResume(ctx context.Context, leaf *x509.Certificate, input hostruntime.TransitionResumeResult) (TransitionOperation, bool, error) {
	var zero TransitionOperation
	if !input.ValidFor(input.Command) {
		return zero, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, false, e
	}
	defer tx.Rollback()
	cp, e := checkpointNode(ctx, tx, leaf, input.Command.Manifest.CheckpointID)
	if e != nil {
		return zero, false, e
	}
	r, e := readTransitionOperation(ctx, tx, input.Command.Identity.OperationID)
	if e != nil {
		return zero, false, e
	}
	if !input.ValidFor(*r.Command.CheckpointTransition) {
		return zero, false, ErrConflict
	}
	raw, _ := json.Marshal(input)
	if r.Result != nil {
		old, _ := json.Marshal(r.Result)
		if !bytes.Equal(old, raw) {
			return zero, false, ErrConflict
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	if (cp.State != "transitioning" && cp.State != "transition_terminal") || cp.ResumeCommand == nil || cp.ResumeCommand.SHA256() != r.Command.SHA256() {
		return zero, false, ErrConflict
	}
	// A late authentic launch acknowledgement may invalidate a pending claimed-
	// owner terminal request, but cannot undo a completed terminal observation.
	var terminalComplete bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_transition_lifecycle WHERE resume_operation_id=$1 AND kind IN ('dead_exit','never_launched','ambiguous') AND result IS NOT NULL)`, r.Command.OperationID).Scan(&terminalComplete); e != nil {
		return zero, false, e
	}
	if terminalComplete {
		return zero, false, ErrConflict
	}
	var current string
	if e = tx.QueryRowContext(ctx, `SELECT current_operation_id FROM machines WHERE id=$1 AND desired_state='running'`, r.Command.MachineID).Scan(&current); e != nil {
		return zero, false, e
	}
	if current != r.Command.OperationID {
		return zero, false, ErrConflict
	}
	var executionRaw []byte
	var authorized, until time.Time
	if e = tx.QueryRowContext(ctx, `SELECT execution,authorized_at,expires_at FROM checkpoint_transition_execution_grants WHERE operation_id=$1 AND execution_sha256=$2`, r.Command.OperationID, input.ExecutionSHA256).Scan(&executionRaw, &authorized, &until); e != nil {
		return zero, false, e
	}
	var execution hostruntime.TransitionResumeExecution
	if json.Unmarshal(executionRaw, &execution) != nil || !input.ValidForExecution(execution) || input.Status.StartedAt.Before(authorized) || !input.Status.StartedAt.Before(until) {
		return zero, false, ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `UPDATE checkpoint_transition_attempts SET result=$2,completed_at=$3 WHERE operation_id=$1`, r.Command.OperationID, string(raw), input.CompletedAt); e != nil {
		return zero, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='transition_running' WHERE id=$1`, cp.ID); e != nil {
		return zero, false, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return zero, false, e
	}
	now = now.UTC()
	if input.CompletedAt.After(now.Add(5 * time.Second)) {
		return zero, false, ErrInvalid
	}
	// Resume is a dedicated execution path, but its exact verified runtime must
	// enter the ordinary observation lineage for liveness, stop, and next suspend.
	var observedRevision int64
	if e = recordRunningInterval(ctx, tx, r.Command.MachineID, input.Command.Identity.MachineGeneration); e != nil {
		return zero, false, e
	}
	if e = tx.QueryRowContext(ctx, `UPDATE machines SET observed_state='running',observed_at=$3,observed_revision=observed_revision+1,runtime_started_at=$2 WHERE id=$1 RETURNING observed_revision`, r.Command.MachineID, input.Status.StartedAt, input.CompletedAt).Scan(&observedRevision); e != nil {
		return zero, false, e
	}
	observation := RuntimeObservation{ReportKey: r.Command.OperationID, OperationID: r.Command.OperationID, CommandSHA256: r.Command.SHA256(), ObservedAt: input.CompletedAt, Status: input.Status}
	report, _ := json.Marshal(observation)
	reportHash := sha256.Sum256(report)
	receipt := ObservationReceipt{ReportKey: observation.ReportKey, OperationID: observation.OperationID, MachineID: r.Command.MachineID, NodeID: r.Command.NodeID, CommandSHA: observation.CommandSHA256, ReportedState: "running", ObservedState: "running", Applied: true, ReceivedAt: now, ReservationsHeld: true}
	observedReceipt, _ := json.Marshal(receipt)
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_runtime_observations(operation_id,report_key,machine_id,node_id,request_sha256,report,receipt,applied_revision) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, observation.OperationID, observation.ReportKey, r.Command.MachineID, r.Command.NodeID, reportHash[:], string(report), string(observedReceipt), observedRevision); e != nil {
		return zero, false, e
	}
	var receivedHash string
	if e = tx.QueryRowContext(ctx, `SELECT command_sha256 FROM machine_command_receipts WHERE operation_id=$1 AND assignment_id=$2 AND node_id=$3`, observation.OperationID, r.Command.AssignmentID, r.Command.NodeID).Scan(&receivedHash); e != nil {
		return zero, false, e
	}
	if receivedHash != observation.CommandSHA256 {
		return zero, false, ErrConflict
	}
	var revision int64
	if e = tx.QueryRowContext(ctx, `UPDATE operations SET status='succeeded',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, r.Command.OperationID, string(raw)).Scan(&revision); e != nil {
		return zero, false, e
	}
	if e = observationEvent(ctx, tx, r.Command.OperationID, "operation.transitioned", revision, raw); e != nil {
		return zero, false, e
	}
	r.Result = &input
	return confirmedRelease(r, false, tx.Commit())
}
