package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func checkpointPrelaunchCurrent(ctx context.Context, tx *sql.Tx, r CheckpointOperation) (Machine, error) {
	if err := checkpointJournalClear(ctx, tx, r.ID); err != nil {
		return Machine{}, err
	}
	return checkpointDiagnosisCurrent(ctx, tx, r)
}

func checkpointDiagnosisCurrent(ctx context.Context, tx *sql.Tx, r CheckpointOperation) (Machine, error) {
	var zero Machine
	c := r.ResumeCommand
	if c == nil || !c.Valid() || c.Version != 5 || c.CheckpointResume == nil || r.ResumeReceipt != nil || r.SuspendReceipt == nil || r.CleanupCommand != nil || r.AbortReceipt != nil || (r.State != "resuming" && r.State != "aborting") {
		return zero, ErrConflict
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1`, r.MachineID))
	if e != nil {
		return zero, e
	}
	if m.CurrentOperationID != c.OperationID || m.AssignmentID != c.AssignmentID || m.Generation != c.Generation || m.AssignmentEpoch != c.Epoch || m.NodeGenerationSHA256 != c.NodeGeneration || m.DesiredState != "running" || (m.ObservedState != "resuming" && m.ObservedState != "resume_refused") {
		return zero, ErrConflict
	}
	var held, stop bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND released_at IS NULL AND compute_released_at IS NULL),EXISTS(SELECT 1 FROM machine_stops WHERE machine_id=$1 AND create_operation_id=$2)`, m.ID, c.OperationID).Scan(&held, &stop); e != nil {
		return zero, e
	}
	if !held || stop {
		return zero, ErrConflict
	}
	return m, nil
}
func (s *Store) CheckpointRefusalProbe(ctx context.Context, leaf *x509.Certificate, operation, hash string) (hostruntime.CheckpointResumeRefusalProbe, executiongrant.Grant, error) {
	var q hostruntime.CheckpointResumeRefusalProbe
	var grant executiongrant.Grant
	if !commandID.MatchString(operation) || !commandHash.MatchString(hash) {
		return q, grant, ErrInvalid
	}
	if s.signer == nil {
		return q, grant, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return q, grant, e
	}
	defer tx.Rollback()
	var checkpointID string
	if e = tx.QueryRowContext(ctx, `SELECT id FROM machine_checkpoints WHERE resume_operation_id=$1`, operation).Scan(&checkpointID); e != nil {
		return q, grant, ErrUnauthorized
	}
	r, e := checkpointNode(ctx, tx, leaf, checkpointID)
	if e != nil {
		return q, grant, e
	}
	if _, e = checkpointPrelaunchCurrent(ctx, tx, r); e != nil {
		return q, grant, e
	}
	if r.State != "resuming" || r.ResumeCommand.SHA256() != hash || r.RefusalObservation != nil {
		return q, grant, ErrConflict
	}
	// CKP-22: on an unsanctioned host stack the helper would observe an
	// incompatibility that restoring the sanctioned stack removes. No probe is
	// issued, so the machine is never recorded resume_refused for it.
	if e = hostStackResumeAdmissible(ctx, tx, r.NodeID); e != nil {
		return q, grant, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return q, grant, e
	}
	now = now.UTC()
	if r.RefusalProbe != nil && r.RefusalProbe.ValidAt(now) {
		q = *r.RefusalProbe
	} else {
		challenge, e := id()
		if e != nil {
			return q, grant, e
		}
		q = hostruntime.CheckpointResumeRefusalProbe{Version: 1, ChallengeID: challenge, Resume: *r.ResumeCommand.CheckpointResume, IssuedAt: now, ExpiresAt: now.Add(30 * time.Second)}
		if !q.Valid() {
			return hostruntime.CheckpointResumeRefusalProbe{}, executiongrant.Grant{}, ErrConflict
		}
		raw, _ := json.Marshal(q)
		if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET refusal_probe=$2 WHERE id=$1`, r.ID, string(raw)); e != nil {
			return hostruntime.CheckpointResumeRefusalProbe{}, executiongrant.Grant{}, e
		}
	}
	grant, e = s.signer.SignCheckpoint(executiongrant.CheckpointResumeRefusalProbeScope, q.SHA256(), r.NodeID, r.ResumeCommand.NodeGeneration, operation, now, q.ExpiresAt)
	if e != nil {
		return hostruntime.CheckpointResumeRefusalProbe{}, executiongrant.Grant{}, e
	}
	return confirmedRefusalProbe(q, grant, tx.Commit())
}
func (s *Store) ObserveCheckpointRefusal(ctx context.Context, leaf *x509.Certificate, input hostruntime.CheckpointResumeRefusalResult) (hostruntime.CheckpointResumeRefusalResult, bool, error) {
	var zero hostruntime.CheckpointResumeRefusalResult
	if !input.ValidFor(input.Probe) {
		return zero, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, false, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, input.Probe.Resume.Manifest.CheckpointID)
	if e != nil {
		return zero, false, e
	}
	if r.RefusalObservation != nil {
		if !sameCheckpointJSON(*r.RefusalObservation, input) {
			return zero, false, ErrConflict
		}
		return confirmedRelease(*r.RefusalObservation, true, tx.Commit())
	}
	m, e := checkpointPrelaunchCurrent(ctx, tx, r)
	if e != nil {
		return zero, false, e
	}
	if r.State != "resuming" || r.RefusalProbe == nil || r.RefusalProbe.SHA256() != input.Probe.SHA256() || !sameCheckpointJSON(input.Probe.Resume, r.ResumeCommand.CheckpointResume) || input.SourceExit != r.SuspendReceipt.SourceExit {
		return zero, false, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return zero, false, e
	}
	now = now.UTC()
	if !input.Probe.ValidAt(now) || input.ObservedAt.After(now.Add(5*time.Second)) {
		return zero, false, ErrConflict
	}
	raw, _ := json.Marshal(input)
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET refusal_observation=$2 WHERE id=$1`, r.ID, string(raw)); e != nil {
		return zero, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machines SET observed_state='resume_refused',observed_at=$2,observed_revision=observed_revision+1 WHERE id=$1`, m.ID, now); e != nil {
		return zero, false, e
	}
	if e = observationEvent(ctx, tx, m.CurrentOperationID, "machine.runtime_observed", m.ObservedRevision+1, raw); e != nil {
		return zero, false, e
	}
	return confirmedRelease(input, false, tx.Commit())
}
func (s *Store) AbortCheckpointResume(ctx context.Context, actor, project, machine, key string) (_ CheckpointOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var zero CheckpointOperation
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) {
		return zero, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, false, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return zero, false, e
	}
	raw, _ := json.Marshal(map[string]string{"machine_id": machine})
	hash := sha256.Sum256(raw)
	if e = machineInProject(ctx, tx, project, machine); e != nil {
		return zero, false, e
	}
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "checkpoint-abort:"+project+":"+key); e != nil {
		return zero, false, e
	}
	var op string
	var old []byte
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint.abort' AND idempotency_key=$2`, project, key).Scan(&op, &old)
	if e == nil {
		if !bytes.Equal(old, hash[:]) {
			return zero, false, ErrConflict
		}
		r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE abort_operation_id=$1`, op))
		if e != nil {
			return zero, false, e
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return zero, false, e
	}
	var node, pool string
	if e = tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&pool); e != nil {
		return zero, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node); e != nil {
		return zero, false, ErrUnauthorized
	}
	if e = lockAdmissionNode(ctx, tx, node); e != nil {
		return zero, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT id FROM machines WHERE id=$1 FOR UPDATE`, machine).Scan(&machine); e != nil {
		return zero, false, e
	}
	r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1 AND state='resuming' FOR UPDATE`, machine))
	if errors.Is(e, sql.ErrNoRows) {
		return zero, false, ErrConflict
	}
	if e != nil {
		return zero, false, e
	}
	if _, e = checkpointPrelaunchCurrent(ctx, tx, r); e != nil {
		return zero, false, e
	}
	if r.RefusalObservation == nil || r.RefusalProbe == nil || !r.RefusalObservation.ValidFor(*r.RefusalProbe) || r.AbortCommand != nil {
		return zero, false, ErrConflict
	}
	op, e = id()
	if e != nil {
		return zero, false, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return zero, false, e
	}
	now = now.UTC()
	command := hostruntime.CheckpointAbortCommand{Version: 1, OperationID: op, Resume: *r.ResumeCommand.CheckpointResume, Refusal: *r.RefusalObservation, IssuedAt: now}
	if !command.Valid() {
		return zero, false, ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint.abort',$3,$4,$5)`, op, project, key, hash[:], string(raw)); e != nil {
		return zero, false, e
	}
	body, _ := json.Marshal(command)
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='aborting',abort_operation_id=$2,abort_command=$3 WHERE id=$1`, r.ID, op, string(body)); e != nil {
		return zero, false, e
	}
	if e = observationEvent(ctx, tx, op, "operation.requested", 0, body); e != nil {
		return zero, false, e
	}
	r.State = "aborting"
	r.AbortCommand = &command
	return confirmedRelease(r, false, audit.RecordAndCommit(ctx, tx, audit.User(actor, "checkpoint.resume.abort", audit.OutcomeAccepted).Target(project, machine).Operation(op).With("checkpoint_id", r.ID)))
}
func (s *Store) AuthorizeCheckpointAbort(ctx context.Context, leaf *x509.Certificate, id, hash string) (executiongrant.Grant, error) {
	var zero executiongrant.Grant
	if s.signer == nil {
		return zero, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, id)
	if e != nil {
		return zero, e
	}
	if r.State != "aborting" || r.AbortCommand == nil || r.AbortCommand.SHA256() != hash {
		return zero, ErrConflict
	}
	if _, e = checkpointPrelaunchCurrent(ctx, tx, r); e != nil {
		return zero, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return zero, e
	}
	now = now.UTC()
	g, e := s.signer.SignCheckpoint(executiongrant.CheckpointAbortScope, hash, r.NodeID, r.ResumeCommand.NodeGeneration, r.AbortCommand.OperationID, now, now.Add(30*time.Second))
	if e != nil {
		return zero, e
	}
	if e = tx.Commit(); e != nil {
		return zero, e
	}
	return g, nil
}
func (s *Store) CompleteCheckpointAbort(ctx context.Context, leaf *x509.Certificate, input hostruntime.CheckpointAbortResult) (CheckpointOperation, bool, error) {
	var zero CheckpointOperation
	if !input.ValidFor(input.Command) {
		return zero, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, false, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, input.Command.Resume.Manifest.CheckpointID)
	if e != nil {
		return zero, false, e
	}
	if r.AbortCommand == nil || !input.ValidFor(*r.AbortCommand) {
		return zero, false, ErrConflict
	}
	if r.AbortReceipt != nil {
		if !sameCheckpointJSON(r.AbortReceipt, input) {
			return zero, false, ErrConflict
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	m, e := checkpointPrelaunchCurrent(ctx, tx, r)
	if e != nil {
		return zero, false, e
	}
	if r.State != "aborting" || input.SourceExit != r.SuspendReceipt.SourceExit {
		return zero, false, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return zero, false, e
	}
	now = now.UTC()
	if input.CompletedAt.After(now.Add(5 * time.Second)) {
		return zero, false, ErrConflict
	}
	raw, _ := json.Marshal(input)
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='aborted',abort_receipt=$2 WHERE id=$1`, r.ID, string(raw)); e != nil {
		return zero, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machines SET desired_state='suspended',desired_revision=desired_revision+1,observed_state='resume_refused',observed_at=$2,observed_revision=observed_revision+1 WHERE id=$1`, m.ID, now); e != nil {
		return zero, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_reservations SET compute_released_at=$2 WHERE machine_id=$1 AND released_at IS NULL AND compute_released_at IS NULL`, m.ID, now); e != nil {
		return zero, false, e
	}
	for _, transition := range []struct{ id, state string }{{r.ResumeCommand.OperationID, "canceled"}, {input.Command.OperationID, "succeeded"}} {
		var revision int64
		if e = tx.QueryRowContext(ctx, `UPDATE operations SET status=$2,revision=revision+1,observed_state=$3 WHERE id=$1 RETURNING revision`, transition.id, transition.state, string(raw)).Scan(&revision); e != nil {
			return zero, false, e
		}
		if e = observationEvent(ctx, tx, transition.id, "operation.transitioned", revision, raw); e != nil {
			return zero, false, e
		}
	}
	r.State = "aborted"
	r.AbortReceipt = &input
	return confirmedRelease(r, false, tx.Commit())
}

func confirmedRefusalProbe(probe hostruntime.CheckpointResumeRefusalProbe, grant executiongrant.Grant, err error) (hostruntime.CheckpointResumeRefusalProbe, executiongrant.Grant, error) {
	if err != nil {
		return hostruntime.CheckpointResumeRefusalProbe{}, executiongrant.Grant{}, err
	}
	return probe, grant, nil
}
