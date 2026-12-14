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

func disposalFresh(ctx context.Context, tx *sql.Tx, cp CheckpointOperation, r ResumeDisposalOperation) error {
	if r.Result != nil || cp.State == "collecting" || cp.State == "cleaning" || cp.State == "retired" {
		return ErrConflict
	}
	if e := admin(ctx, tx, r.IssuerID); e != nil {
		return e
	}
	if e := member(ctx, tx, r.IssuerID, cp.ProjectID, true); e != nil {
		return e
	}
	var valid bool
	if e := tx.QueryRowContext(ctx, `SELECT m.desired_state<>'reboot_fenced' AND n.reported_generation=$2 FROM machines m JOIN nodes n ON n.id=m.node_id WHERE m.id=$1`, cp.MachineID, r.Command.Retirement.Command.Resume.Identity.NodeGenerationSHA256).Scan(&valid); e != nil {
		return e
	}
	if !valid {
		return ErrConflict
	}
	kind, budget, e := resumeDisposalAllocation(ctx, tx, cp, r.Command.Retirement)
	if e != nil {
		return e
	}
	if kind != r.ReservationKind || budget != r.CopyDiskMiB {
		return ErrConflict
	}
	return nil
}
func (s *Store) PrepareCheckpointResumeDisposal(ctx context.Context, leaf *x509.Certificate, operation, hash string) (hostruntime.CheckpointResumeDisposalPreparationRequest, executiongrant.Grant, error) {
	var q hostruntime.CheckpointResumeDisposalPreparationRequest
	var g executiongrant.Grant
	if !commandID.MatchString(operation) || !commandHash.MatchString(hash) {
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
	cp, r, e := disposalNode(ctx, tx, leaf, operation)
	if e != nil {
		return q, g, e
	}
	if r.Command.SHA256() != hash {
		return q, g, ErrConflict
	}
	if e = disposalFresh(ctx, tx, cp, r); e != nil {
		return q, g, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return q, g, e
	}
	now = now.UTC()
	var raw []byte
	if e = tx.QueryRowContext(ctx, `SELECT preparation_request FROM checkpoint_resume_disposals WHERE operation_id=$1`, operation).Scan(&raw); e != nil {
		return q, g, e
	}
	if len(raw) > 0 && json.Unmarshal(raw, &q) != nil {
		return hostruntime.CheckpointResumeDisposalPreparationRequest{}, executiongrant.Grant{}, ErrConflict
	}
	if !q.ValidAt(now) {
		q = hostruntime.CheckpointResumeDisposalPreparationRequest{Version: 1, Command: r.Command, IssuedAt: now, ExpiresAt: now.Add(executiongrant.CheckpointResumeDisposalPrepareMaxLifetime)}
		if !q.Valid() {
			return hostruntime.CheckpointResumeDisposalPreparationRequest{}, executiongrant.Grant{}, ErrConflict
		}
		body, _ := json.Marshal(q)
		if _, e = tx.ExecContext(ctx, `UPDATE checkpoint_resume_disposals SET preparation_request=$2 WHERE operation_id=$1`, operation, string(body)); e != nil {
			return hostruntime.CheckpointResumeDisposalPreparationRequest{}, executiongrant.Grant{}, e
		}
	}
	g, e = s.signer.SignCheckpoint(executiongrant.CheckpointResumeDisposalPrepareScope, q.SHA256(), cp.NodeID, r.Command.Retirement.Command.Resume.Identity.NodeGenerationSHA256, operation, now, q.ExpiresAt)
	if e != nil {
		return hostruntime.CheckpointResumeDisposalPreparationRequest{}, executiongrant.Grant{}, e
	}
	if e = tx.Commit(); e != nil {
		return hostruntime.CheckpointResumeDisposalPreparationRequest{}, executiongrant.Grant{}, e
	}
	return q, g, nil
}
func (s *Store) AuthorizeCheckpointResumeDisposal(ctx context.Context, leaf *x509.Certificate, input hostruntime.CheckpointResumeDisposalExecution) (executiongrant.Grant, error) {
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
	cp, r, e := disposalNode(ctx, tx, leaf, input.Command.OperationID)
	if e != nil {
		return g, e
	}
	if r.Command.SHA256() != input.Command.SHA256() {
		return g, ErrConflict
	}
	if e = disposalFresh(ctx, tx, cp, r); e != nil {
		return g, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return g, e
	}
	now = now.UTC()
	var raw []byte
	if e = tx.QueryRowContext(ctx, `SELECT preparation_request FROM checkpoint_resume_disposals WHERE operation_id=$1`, r.OperationID).Scan(&raw); e != nil {
		return g, e
	}
	var q hostruntime.CheckpointResumeDisposalPreparationRequest
	p := input.Preparation
	if json.Unmarshal(raw, &q) != nil || !q.ValidAt(now) || q.Command.SHA256() != r.Command.SHA256() || p.RequestSHA256 != q.SHA256() || p.PreparedAt.Before(q.IssuedAt) || p.PreparedAt.After(now.Add(5*time.Second)) || !p.ExpiresAt.After(now) || p.ExpiresAt.After(q.ExpiresAt) {
		return g, ErrConflict
	}
	var count int
	var exists bool
	if e = tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(bool_or(execution_sha256=$2),false) FROM checkpoint_resume_disposal_executions WHERE disposal_operation_id=$1`, r.OperationID, input.SHA256()).Scan(&count, &exists); e != nil {
		return g, e
	}
	if !exists {
		if count >= 16 {
			return g, ErrConflict
		}
		body, _ := json.Marshal(input)
		if _, e = tx.ExecContext(ctx, `INSERT INTO checkpoint_resume_disposal_executions(disposal_operation_id,sequence,execution_sha256,request,execution) VALUES($1,$2,$3,$4,$5)`, r.OperationID, count+1, input.SHA256(), string(raw), string(body)); e != nil {
			return g, e
		}
	}
	until := now.Add(30 * time.Second)
	if p.ExpiresAt.Before(until) {
		until = p.ExpiresAt
	}
	g, e = s.signer.SignCheckpoint(executiongrant.CheckpointResumeDisposalScope, input.SHA256(), cp.NodeID, r.Command.Retirement.Command.Resume.Identity.NodeGenerationSHA256, r.OperationID, now, until)
	if e != nil {
		return executiongrant.Grant{}, e
	}
	return confirmedResult(g, tx.Commit())
}
