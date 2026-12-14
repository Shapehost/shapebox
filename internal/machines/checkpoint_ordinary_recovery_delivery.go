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

// ordinaryRecoveryNode authenticates the original node and serializes with all
// competing checkpoint transitions. Terminal replay does not grant new work.
func ordinaryRecoveryNode(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, operation string) (OrdinaryResumeRecoveryOperation, CheckpointOperation, error) {
	o, err := readOrdinaryResumeRecovery(ctx, tx, operation)
	if err != nil {
		return o, CheckpointOperation{}, nodeRecord(err)
	}
	r, err := checkpointNode(ctx, tx, leaf, o.CheckpointID)
	return o, r, err
}
func ordinaryRecoveryCurrent(ctx context.Context, tx *sql.Tx, o OrdinaryResumeRecoveryOperation, r CheckpointOperation) error {
	if r.State != "resume_recovering" || r.ResumeCommand == nil || !sameCheckpointJSON(r.ResumeCommand.CheckpointResume, o.Command.Resume) {
		return ErrConflict
	}
	// Reuse the assignment/hold checks without weakening the public prelaunch
	// fence: this local copy is never stored or passed to original resume APIs.
	check := r
	check.State = "resuming"
	if _, err := checkpointPrelaunchCurrent(ctx, tx, check); err != nil {
		return err
	}
	var terminal bool
	if err := tx.QueryRowContext(ctx, `SELECT result IS NOT NULL FROM checkpoint_ordinary_resume_recoveries WHERE operation_id=$1`, o.Command.OperationID).Scan(&terminal); err != nil {
		return err
	}
	if terminal {
		return ErrConflict
	}
	return nil
}

func ordinaryRecoveryIssuer(ctx context.Context, tx *sql.Tx, o OrdinaryResumeRecoveryOperation, r CheckpointOperation) error {
	if err := admin(ctx, tx, o.IssuerID); err != nil {
		return err
	}
	if err := member(ctx, tx, o.IssuerID, r.ProjectID, true); err != nil {
		return err
	}
	return nil
}

func (s *Store) PrepareOrdinaryResumeRecovery(ctx context.Context, leaf *x509.Certificate, operation, hash string) (hostruntime.OrdinaryResumeRecoveryPreparationRequest, executiongrant.Grant, error) {
	var q hostruntime.OrdinaryResumeRecoveryPreparationRequest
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
	o, r, err := ordinaryRecoveryNode(ctx, tx, leaf, operation)
	if err != nil {
		return q, g, err
	}
	if o.Command.SHA256() != hash {
		return q, g, ErrConflict
	}
	if err = ordinaryRecoveryCurrent(ctx, tx, o, r); err != nil {
		return q, g, err
	}
	if err = ordinaryRecoveryNoRepair(ctx, tx, o.Command.OperationID); err != nil {
		return q, g, err
	}
	if err = ordinaryRecoveryIssuer(ctx, tx, o, r); err != nil {
		return q, g, err
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return q, g, err
	}
	now = now.UTC()
	if now.Before(o.Command.NotBefore) {
		return q, g, ErrConflict
	}
	var raw []byte
	if err = tx.QueryRowContext(ctx, `SELECT preparation_request FROM checkpoint_ordinary_resume_recoveries WHERE operation_id=$1`, operation).Scan(&raw); err != nil {
		return q, g, err
	}
	if len(raw) > 0 && (json.Unmarshal(raw, &q) != nil || !q.Valid() || q.Command.SHA256() != o.Command.SHA256()) {
		return hostruntime.OrdinaryResumeRecoveryPreparationRequest{}, executiongrant.Grant{}, ErrConflict
	}
	if !q.ValidAt(now) {
		q = hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: o.Command, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
		if !q.Valid() {
			return hostruntime.OrdinaryResumeRecoveryPreparationRequest{}, executiongrant.Grant{}, ErrConflict
		}
		body, _ := json.Marshal(q)
		if _, err = tx.ExecContext(ctx, `UPDATE checkpoint_ordinary_resume_recoveries SET preparation_request=$2 WHERE operation_id=$1`, operation, string(body)); err != nil {
			return hostruntime.OrdinaryResumeRecoveryPreparationRequest{}, executiongrant.Grant{}, err
		}
	}
	g, err = s.signer.SignCheckpoint(executiongrant.OrdinaryResumeRecoveryPrepareScope, q.SHA256(), r.NodeID, o.Command.Resume.Identity.NodeGenerationSHA256, operation, now, q.ExpiresAt)
	if err != nil {
		return hostruntime.OrdinaryResumeRecoveryPreparationRequest{}, executiongrant.Grant{}, err
	}
	if err = tx.Commit(); err != nil {
		return hostruntime.OrdinaryResumeRecoveryPreparationRequest{}, executiongrant.Grant{}, err
	}
	return q, g, nil
}

func (s *Store) AuthorizeOrdinaryResumeRecovery(ctx context.Context, leaf *x509.Certificate, input hostruntime.OrdinaryResumeRecoveryExecution) (executiongrant.Grant, error) {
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
	o, r, err := ordinaryRecoveryNode(ctx, tx, leaf, input.Command.OperationID)
	if err != nil {
		return g, err
	}
	if o.Command.SHA256() != input.Command.SHA256() {
		return g, ErrConflict
	}
	if err = ordinaryRecoveryCurrent(ctx, tx, o, r); err != nil {
		return g, err
	}
	if err = ordinaryRecoveryNoRepair(ctx, tx, o.Command.OperationID); err != nil {
		return g, err
	}
	if err = ordinaryRecoveryIssuer(ctx, tx, o, r); err != nil {
		return g, err
	}
	var now time.Time
	var raw []byte
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp(),preparation_request FROM checkpoint_ordinary_resume_recoveries WHERE operation_id=$1`, o.Command.OperationID).Scan(&now, &raw); err != nil {
		return g, err
	}
	now = now.UTC()
	var q hostruntime.OrdinaryResumeRecoveryPreparationRequest
	p := input.Preparation
	if json.Unmarshal(raw, &q) != nil || !q.ValidAt(now) || q.Command.SHA256() != o.Command.SHA256() || p.RequestSHA256 != q.SHA256() || p.PreparedAt.Before(q.IssuedAt) || p.PreparedAt.After(now.Add(5*time.Second)) || !p.ExpiresAt.After(now) || p.ExpiresAt.After(q.ExpiresAt) {
		return g, ErrConflict
	}
	var count int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_ordinary_recovery_grants WHERE operation_id=$1`, o.Command.OperationID).Scan(&count); err != nil {
		return g, err
	}
	if count >= 16 {
		return g, ErrConflict
	}
	until := now.Add(30 * time.Second)
	if p.ExpiresAt.Before(until) {
		until = p.ExpiresAt
	}
	g, err = s.signer.SignCheckpoint(executiongrant.OrdinaryResumeRecoveryScope, input.SHA256(), r.NodeID, r.ResumeCommand.NodeGeneration, o.Command.OperationID, now, until)
	if err != nil {
		return executiongrant.Grant{}, err
	}
	body, _ := json.Marshal(input)
	grantBody, _ := json.Marshal(g)
	if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_ordinary_recovery_grants(operation_id,sequence,execution_sha256,request,execution,grant_body) VALUES($1,$2,$3,$4,$5,$6)`, o.Command.OperationID, count+1, input.SHA256(), string(raw), string(body), string(grantBody)); err != nil {
		return executiongrant.Grant{}, err
	}
	if err = tx.Commit(); err != nil {
		return executiongrant.Grant{}, err
	}
	return g, nil
}

// CompleteOrdinaryResumeRecovery acknowledges only the distinct terminal drain.
// Original resume history, ownership, assignments and reservations stay intact.
func (s *Store) CompleteOrdinaryResumeRecovery(ctx context.Context, leaf *x509.Certificate, input hostruntime.OrdinaryResumeRecoveryResult) (hostruntime.OrdinaryResumeRecoveryResult, bool, error) {
	var zero hostruntime.OrdinaryResumeRecoveryResult
	if !input.ValidFor(input.Command) {
		return zero, false, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, false, err
	}
	defer tx.Rollback()
	o, r, err := ordinaryRecoveryNode(ctx, tx, leaf, input.Command.OperationID)
	if err != nil {
		return zero, false, err
	}
	if o.Command.SHA256() != input.Command.SHA256() {
		return zero, false, ErrConflict
	}
	var raw []byte
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT result,clock_timestamp() FROM checkpoint_ordinary_resume_recoveries WHERE operation_id=$1`, o.Command.OperationID).Scan(&raw, &now); err != nil {
		return zero, false, err
	}
	if len(raw) > 0 {
		var prior hostruntime.OrdinaryResumeRecoveryResult
		if json.Unmarshal(raw, &prior) != nil || prior.SHA256() != input.SHA256() {
			return zero, false, ErrConflict
		}
		return confirmedRelease(prior, true, tx.Commit())
	}
	if err = ordinaryRecoveryCurrent(ctx, tx, o, r); err != nil {
		return zero, false, err
	}
	if input.CompletedAt.After(now.Add(5 * time.Second)) {
		return zero, false, ErrConflict
	}
	rows, err := tx.QueryContext(ctx, `SELECT request,execution,grant_body FROM checkpoint_ordinary_recovery_grants WHERE operation_id=$1 AND execution_sha256=$2`, o.Command.OperationID, input.ExecutionSHA256)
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
		if s.signer != nil && s.verifyRetainedGrant(func(key string) bool {
			return ordinaryRecoveryIssuedResult(key, o.Command, qRaw, eRaw, gRaw, input)
		}) {
			authorized = true
		}

	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return zero, false, err
	}
	if !authorized {
		authorized, err = s.ordinaryRepairAuthorizesTerminal(ctx, tx, o.Command, input)
		if err != nil {
			return zero, false, err
		}
	}
	if !authorized {
		return zero, false, ErrConflict
	}
	body, _ := json.Marshal(input)
	if _, err = tx.ExecContext(ctx, `UPDATE checkpoint_ordinary_resume_recoveries SET result=$2 WHERE operation_id=$1`, o.Command.OperationID, string(body)); err != nil {
		return zero, false, err
	}
	var revision int64
	if err = tx.QueryRowContext(ctx, `UPDATE operations SET status='succeeded',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, o.Command.OperationID, string(body)).Scan(&revision); err != nil {
		return zero, false, err
	}
	if err = observationEvent(ctx, tx, o.Command.OperationID, "operation.transitioned", revision, body); err != nil {
		return zero, false, err
	}
	if err = s.settleOrdinaryRecoveryRepairs(ctx, tx, input); err != nil {
		return zero, false, err
	}
	return confirmedRelease(input, false, tx.Commit())
}

// NextOrdinaryResumeRecovery returns only the exact selected authority. A
// retained result permits acknowledgment recovery without issuing fresh work.
func (s *Store) NextOrdinaryResumeRecovery(ctx context.Context, leaf *x509.Certificate, operation, hash string) (OrdinaryResumeRecoveryOperation, error) {
	var zero OrdinaryResumeRecoveryOperation
	if !commandID.MatchString(operation) || !commandHash.MatchString(hash) {
		return zero, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	o, r, err := ordinaryRecoveryNode(ctx, tx, leaf, operation)
	if err != nil {
		return zero, err
	}
	if o.Command.SHA256() != hash {
		return zero, ErrConflict
	}
	if o.Result == nil {
		if err = ordinaryRecoveryCurrent(ctx, tx, o, r); err != nil {
			return zero, err
		}
	}
	if err = tx.Commit(); err != nil {
		return zero, err
	}
	return o, nil
}

func ordinaryRecoveryIssuedResult(public string, c hostruntime.OrdinaryResumeRecoveryCommand, qRaw, eRaw, gRaw []byte, result hostruntime.OrdinaryResumeRecoveryResult) bool {
	var q hostruntime.OrdinaryResumeRecoveryPreparationRequest
	var e hostruntime.OrdinaryResumeRecoveryExecution
	var g executiongrant.Grant
	if json.Unmarshal(qRaw, &q) != nil || json.Unmarshal(eRaw, &e) != nil || json.Unmarshal(gRaw, &g) != nil || !q.Valid() || q.Command.SHA256() != c.SHA256() || !e.AcceptsResult(result) || e.Command.SHA256() != c.SHA256() || e.Preparation.RequestSHA256 != q.SHA256() || e.Preparation.PreparedAt.Before(q.IssuedAt) || e.Preparation.ExpiresAt.After(q.ExpiresAt) || !q.ValidAt(g.Payload.IssuedAt) || e.Preparation.PreparedAt.After(g.Payload.IssuedAt.Add(5*time.Second)) || g.Payload.ExpiresAt.After(e.Preparation.ExpiresAt) || result.CompletedAt.Before(g.Payload.IssuedAt) || !result.CompletedAt.Before(g.Payload.ExpiresAt) {
		return false
	}
	return executiongrant.VerifyCheckpointFor(public, g, executiongrant.OrdinaryResumeRecoveryScope, e.SHA256(), c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, result.CompletedAt) == nil
}
