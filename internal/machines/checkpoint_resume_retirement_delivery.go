package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func retirementIssuer(ctx context.Context, tx *sql.Tx, r CheckpointOperation) error {
	var issuer string
	if e := tx.QueryRowContext(ctx, `SELECT issuer_id FROM checkpoint_resume_retirements WHERE operation_id=$1`, r.ResumeRetirementCommand.OperationID).Scan(&issuer); e != nil {
		return e
	}
	if e := admin(ctx, tx, issuer); e != nil {
		return e
	}
	return member(ctx, tx, issuer, r.ProjectID, true)
}

func (s *Store) PrepareCheckpointResumeRetirement(ctx context.Context, leaf *x509.Certificate, id, hash string) (hostruntime.CheckpointResumeRetirementPreparationRequest, executiongrant.Grant, error) {
	var q hostruntime.CheckpointResumeRetirementPreparationRequest
	var g executiongrant.Grant
	if !commandID.MatchString(id) || !commandHash.MatchString(hash) {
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
	r, e := checkpointNode(ctx, tx, leaf, id)
	if e != nil {
		return q, g, e
	}
	if _, e = retirementCurrent(ctx, tx, r); e != nil {
		return q, g, e
	}
	if r.ResumeRetirementCommand.SHA256() != hash {
		return q, g, ErrConflict
	}
	if e = retirementIssuer(ctx, tx, r); e != nil {
		return q, g, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return q, g, e
	}
	now = now.UTC()
	var candidate hostruntime.CheckpointResumeRetirementPreparationRequest
	var raw []byte
	if e = tx.QueryRowContext(ctx, `SELECT preparation_request FROM checkpoint_resume_retirements WHERE operation_id=$1`, r.ResumeRetirementCommand.OperationID).Scan(&raw); e != nil {
		return q, g, e
	}
	if len(raw) > 0 && json.Unmarshal(raw, &candidate) != nil {
		return q, g, ErrConflict
	}
	if !candidate.ValidAt(now) {
		candidate = hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: *r.ResumeRetirementCommand, IssuedAt: now, ExpiresAt: now.Add(executiongrant.CheckpointResumeRetirementPrepareMaxLifetime)}
		if !candidate.Valid() {
			return q, g, ErrConflict
		}
		body, _ := json.Marshal(candidate)
		if _, e = tx.ExecContext(ctx, `UPDATE checkpoint_resume_retirements SET preparation_request=$2 WHERE operation_id=$1`, candidate.Command.OperationID, string(body)); e != nil {
			return q, g, e
		}
	}
	g, e = s.signer.SignCheckpoint(executiongrant.CheckpointResumeRetirementPrepareScope, candidate.SHA256(), r.NodeID, r.ResumeCommand.NodeGeneration, candidate.Command.OperationID, now, candidate.ExpiresAt)
	if e != nil {
		return q, g, e
	}
	if e = tx.Commit(); e != nil {
		return q, executiongrant.Grant{}, e
	}
	return candidate, g, nil
}

func (s *Store) AuthorizeCheckpointResumeRetirement(ctx context.Context, leaf *x509.Certificate, input hostruntime.CheckpointResumeRetirementExecution) (executiongrant.Grant, error) {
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
	r, e := checkpointNode(ctx, tx, leaf, input.Command.Resume.Manifest.CheckpointID)
	if e != nil {
		return g, e
	}
	if _, e = retirementCurrent(ctx, tx, r); e != nil {
		return g, e
	}
	if r.ResumeRetirementCommand.SHA256() != input.Command.SHA256() {
		return g, ErrConflict
	}
	if e = retirementIssuer(ctx, tx, r); e != nil {
		return g, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return g, e
	}
	now = now.UTC()
	var requestRaw []byte
	if e = tx.QueryRowContext(ctx, `SELECT preparation_request FROM checkpoint_resume_retirements WHERE operation_id=$1`, input.Command.OperationID).Scan(&requestRaw); e != nil {
		return g, e
	}
	var q hostruntime.CheckpointResumeRetirementPreparationRequest
	p := input.Preparation
	if json.Unmarshal(requestRaw, &q) != nil || !q.ValidAt(now) || p.RequestSHA256 != q.SHA256() || p.PreparedAt.Before(q.IssuedAt) || p.PreparedAt.After(now.Add(5*time.Second)) || !p.ExpiresAt.After(now) || p.ExpiresAt.After(q.ExpiresAt) {
		return g, ErrConflict
	}
	var count int
	var exists bool
	if e = tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(bool_or(execution_sha256=$2),false) FROM checkpoint_resume_retirement_executions WHERE retirement_operation_id=$1`, input.Command.OperationID, input.SHA256()).Scan(&count, &exists); e != nil {
		return g, e
	}
	if !exists {
		if count >= 16 {
			return g, ErrConflict
		}
		body, _ := json.Marshal(input)
		if _, e = tx.ExecContext(ctx, `INSERT INTO checkpoint_resume_retirement_executions(retirement_operation_id,sequence,execution_sha256,request,execution) VALUES($1,$2,$3,$4,$5)`, input.Command.OperationID, count+1, input.SHA256(), string(requestRaw), string(body)); e != nil {
			return g, e
		}
	}
	until := now.Add(30 * time.Second)
	if p.ExpiresAt.Before(until) {
		until = p.ExpiresAt
	}
	g, e = s.signer.SignCheckpoint(executiongrant.CheckpointResumeRetirementScope, input.SHA256(), r.NodeID, r.ResumeCommand.NodeGeneration, input.Command.OperationID, now, until)
	if e != nil {
		return g, e
	}
	if e = tx.Commit(); e != nil {
		return executiongrant.Grant{}, e
	}
	return g, nil
}
