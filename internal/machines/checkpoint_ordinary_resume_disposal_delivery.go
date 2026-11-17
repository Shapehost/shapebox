package machines

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

func (s *Store) PrepareOrdinaryResumeDisposal(ctx context.Context, leaf *x509.Certificate, operation, hash string) (hostruntime.OrdinaryResumeDisposalPreparationRequest, executiongrant.Grant, error) {
	var q hostruntime.OrdinaryResumeDisposalPreparationRequest
	var g executiongrant.Grant
	if !commandID.MatchString(operation) || !commandHash.MatchString(hash) {
		return q, g, ErrInvalid
	}
	if s.signer == nil {
		return q, g, ErrNoCapacity
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return q, g, err
	}
	defer tx.Rollback()
	o, r, err := ordinaryDisposalNode(ctx, tx, leaf, operation)
	if err != nil {
		return q, g, err
	}
	if o.Command.SHA256() != hash {
		return q, g, ErrConflict
	}
	if err = ordinaryDisposalCurrent(ctx, tx, o, r); err != nil {
		return q, g, err
	}
	if err = ordinaryDisposalIssuer(ctx, tx, o, r); err != nil {
		return q, g, err
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return q, g, err
	}
	now = now.UTC()
	if now.Before(o.Command.IssuedAt) {
		return q, g, ErrConflict
	}
	var raw []byte
	if err = tx.QueryRowContext(ctx, `SELECT preparation_request FROM checkpoint_ordinary_resume_disposals WHERE operation_id=$1`, operation).Scan(&raw); err != nil {
		return q, g, err
	}
	if len(raw) > 0 && (json.Unmarshal(raw, &q) != nil || !q.Valid() || !q.Repair.IsZero() || q.Command.SHA256() != o.Command.SHA256()) {
		return q, g, ErrConflict
	}
	if !q.ValidAt(now) {
		q = hostruntime.OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: o.Command, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
		if !q.Valid() {
			return q, g, ErrConflict
		}
		body, _ := json.Marshal(q)
		if _, err = tx.ExecContext(ctx, `UPDATE checkpoint_ordinary_resume_disposals SET preparation_request=$2 WHERE operation_id=$1`, operation, string(body)); err != nil {
			return q, g, err
		}
	}
	g, err = s.signer.SignCheckpoint(executiongrant.OrdinaryResumeDisposalPrepareScope, q.SHA256(), r.NodeID, o.Command.Recovery.Command.Resume.Identity.NodeGenerationSHA256, operation, now, q.ExpiresAt)
	if err != nil {
		return q, g, err
	}
	return q, g, tx.Commit()
}

func (s *Store) AuthorizeOrdinaryResumeDisposal(ctx context.Context, leaf *x509.Certificate, input hostruntime.OrdinaryResumeDisposalExecution) (executiongrant.Grant, error) {
	var g executiongrant.Grant
	if !input.Valid() {
		return g, ErrInvalid
	}
	if s.signer == nil {
		return g, ErrNoCapacity
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return g, err
	}
	defer tx.Rollback()
	o, r, err := ordinaryDisposalNode(ctx, tx, leaf, input.Command.OperationID)
	if err != nil {
		return g, err
	}
	if o.Command.SHA256() != input.Command.SHA256() {
		return g, ErrConflict
	}
	if err = ordinaryDisposalCurrent(ctx, tx, o, r); err != nil {
		return g, err
	}
	if err = ordinaryDisposalIssuer(ctx, tx, o, r); err != nil {
		return g, err
	}
	var now time.Time
	var raw []byte
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp(),preparation_request FROM checkpoint_ordinary_resume_disposals WHERE operation_id=$1`, o.Command.OperationID).Scan(&now, &raw); err != nil {
		return g, err
	}
	now = now.UTC()
	var q hostruntime.OrdinaryResumeDisposalPreparationRequest
	p := input.Preparation
	if json.Unmarshal(raw, &q) != nil || !q.ValidAt(now) || !q.Repair.IsZero() || q.Command.SHA256() != o.Command.SHA256() || p.Repair != q.Repair || p.RequestSHA256 != q.SHA256() || p.PreparedAt.Before(q.IssuedAt) || p.PreparedAt.After(now.Add(5*time.Second)) || !p.ExpiresAt.After(now) || p.ExpiresAt.After(q.ExpiresAt) {
		return g, ErrConflict
	}
	var count int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_ordinary_disposal_grants WHERE operation_id=$1`, o.Command.OperationID).Scan(&count); err != nil {
		return g, err
	}
	if count >= 16 {
		return g, ErrConflict
	}
	until := now.Add(30 * time.Second)
	if p.ExpiresAt.Before(until) {
		until = p.ExpiresAt
	}
	g, err = s.signer.SignCheckpoint(executiongrant.OrdinaryResumeDisposalScope, input.SHA256(), r.NodeID, r.ResumeCommand.NodeGeneration, o.Command.OperationID, now, until)
	if err != nil {
		return g, err
	}
	body, _ := json.Marshal(input)
	grantBody, _ := json.Marshal(g)
	if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_ordinary_disposal_grants(operation_id,sequence,execution_sha256,request,execution,grant_body) VALUES($1,$2,$3,$4,$5,$6)`, o.Command.OperationID, count+1, input.SHA256(), string(raw), string(body), string(grantBody)); err != nil {
		return g, err
	}
	return g, tx.Commit()
}

// CompleteOrdinaryResumeDisposal releases only the separately proven failed copy.
// Source, predecessor, machine disk and compute reservations remain held.
func (s *Store) CompleteOrdinaryResumeDisposal(ctx context.Context, leaf *x509.Certificate, input hostruntime.OrdinaryResumeDisposalResult) (hostruntime.OrdinaryResumeDisposalResult, bool, error) {
	var zero hostruntime.OrdinaryResumeDisposalResult
	if !input.ValidFor(input.Command) {
		return zero, false, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, false, err
	}
	defer tx.Rollback()
	o, r, err := ordinaryDisposalNode(ctx, tx, leaf, input.Command.OperationID)
	if err != nil {
		return zero, false, err
	}
	if o.Command.SHA256() != input.Command.SHA256() {
		return zero, false, ErrConflict
	}
	var raw []byte
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT result,clock_timestamp() FROM checkpoint_ordinary_resume_disposals WHERE operation_id=$1`, o.Command.OperationID).Scan(&raw, &now); err != nil {
		return zero, false, err
	}
	if len(raw) > 0 {
		var prior hostruntime.OrdinaryResumeDisposalResult
		if json.Unmarshal(raw, &prior) != nil || prior.SHA256() != input.SHA256() {
			return zero, false, ErrConflict
		}
		return prior, true, tx.Commit()
	}
	if err = ordinaryDisposalCurrent(ctx, tx, o, r); err != nil {
		return zero, false, err
	}
	if input.CompletedAt.After(now.Add(5 * time.Second)) {
		return zero, false, ErrConflict
	}
	rows, err := tx.QueryContext(ctx, `SELECT request,execution,grant_body FROM checkpoint_ordinary_disposal_grants WHERE operation_id=$1 AND execution_sha256=$2`, o.Command.OperationID, input.ExecutionSHA256)
	if err != nil {
		return zero, false, err
	}
	authorized := false
	for rows.Next() {
		var qRaw, eRaw, gRaw []byte
		if err = rows.Scan(&qRaw, &eRaw, &gRaw); err != nil {
			rows.Close()
			return zero, false, err
		}
		if s.signer != nil && ordinaryDisposalIssuedResult(s.signer.PublicKey(), o.Command, qRaw, eRaw, gRaw, input) {
			authorized = true
		}

	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return zero, false, err
	}
	if !authorized {
		return zero, false, ErrConflict
	}
	body, _ := json.Marshal(input)
	changed, err := tx.ExecContext(ctx, `UPDATE machine_checkpoint_reservations SET disk_mib=disk_mib-$2 WHERE checkpoint_id=$1 AND project_id=$3 AND node_id=$4 AND released_at IS NULL AND disk_mib=3*$2`, o.CheckpointID, o.CopyDiskMiB, r.ProjectID, r.NodeID)
	if err != nil {
		return zero, false, err
	}
	count, err := changed.RowsAffected()
	if err != nil || count != 1 {
		return zero, false, ErrConflict
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_resume_copy_releases(resume_operation_id,checkpoint_id,release_operation_id,copy_disk_mib,receipt) VALUES($1,$2,$3,$4,$5)`, o.Command.Recovery.Command.Resume.Identity.OperationID, o.CheckpointID, o.Command.OperationID, o.CopyDiskMiB, string(body)); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE checkpoint_ordinary_resume_disposals SET result=$2,completed_at=clock_timestamp() WHERE operation_id=$1`, o.Command.OperationID, string(body)); err != nil {
		return zero, false, err
	}
	var revision int64
	if err = tx.QueryRowContext(ctx, `UPDATE operations SET status='succeeded',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, o.Command.OperationID, string(body)).Scan(&revision); err != nil {
		return zero, false, err
	}
	if err = observationEvent(ctx, tx, o.Command.OperationID, "operation.transitioned", revision, body); err != nil {
		return zero, false, err
	}
	return input, false, tx.Commit()
}

// NextOrdinaryResumeDisposal returns only the exact selected disposal authority. A
// retained result permits acknowledgment recovery without issuing fresh work.
func (s *Store) NextOrdinaryResumeDisposal(ctx context.Context, leaf *x509.Certificate, operation, hash string) (OrdinaryResumeDisposalOperation, error) {
	var zero OrdinaryResumeDisposalOperation
	if !commandID.MatchString(operation) || !commandHash.MatchString(hash) {
		return zero, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	o, r, err := ordinaryDisposalNode(ctx, tx, leaf, operation)
	if err != nil {
		return zero, err
	}
	if o.Command.SHA256() != hash {
		return zero, ErrConflict
	}
	if o.Result == nil {
		if err = ordinaryDisposalCurrent(ctx, tx, o, r); err != nil {
			return zero, err
		}
	}
	return o, tx.Commit()
}

func ordinaryDisposalIssuedResult(public string, c hostruntime.OrdinaryResumeDisposalCommand, qRaw, eRaw, gRaw []byte, result hostruntime.OrdinaryResumeDisposalResult) bool {
	var q hostruntime.OrdinaryResumeDisposalPreparationRequest
	var e hostruntime.OrdinaryResumeDisposalExecution
	var g executiongrant.Grant
	if json.Unmarshal(qRaw, &q) != nil || json.Unmarshal(eRaw, &e) != nil || json.Unmarshal(gRaw, &g) != nil || !q.Valid() || !q.Repair.IsZero() || q.Command.SHA256() != c.SHA256() || !e.AcceptsResult(result) || e.Command.SHA256() != c.SHA256() || e.Preparation.Repair != q.Repair || e.Preparation.RequestSHA256 != q.SHA256() || e.Preparation.PreparedAt.Before(q.IssuedAt) || e.Preparation.ExpiresAt.After(q.ExpiresAt) || !q.ValidAt(g.Payload.IssuedAt) || e.Preparation.PreparedAt.After(g.Payload.IssuedAt.Add(5*time.Second)) || g.Payload.ExpiresAt.After(e.Preparation.ExpiresAt) || result.CompletedAt.Before(g.Payload.IssuedAt) || !result.CompletedAt.Before(g.Payload.ExpiresAt) {
		return false
	}
	return executiongrant.VerifyCheckpointFor(public, g, executiongrant.OrdinaryResumeDisposalScope, e.SHA256(), c.Recovery.Command.Resume.Manifest.Source.NodeID, c.Recovery.Command.Resume.Identity.NodeGenerationSHA256, c.OperationID, result.CompletedAt) == nil
}
