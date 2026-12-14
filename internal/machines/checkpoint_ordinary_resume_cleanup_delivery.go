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

func (s *Store) PrepareOrdinaryResumeCleanup(ctx context.Context, leaf *x509.Certificate, operation, hash string) (hostruntime.OrdinaryResumeCleanupPreparationRequest, executiongrant.Grant, error) {
	var q hostruntime.OrdinaryResumeCleanupPreparationRequest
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
	o, r, err := ordinaryCleanupNode(ctx, tx, leaf, operation)
	if err != nil {
		return q, g, err
	}
	if o.Command.SHA256() != hash {
		return q, g, ErrConflict
	}
	if err = ordinaryCleanupCurrent(ctx, tx, o, r); err != nil {
		return q, g, err
	}
	if err = ordinaryCleanupInitialAvailable(ctx, tx, o.Command.OperationID); err != nil {
		return q, g, err
	}
	if err = ordinaryCleanupIssuer(ctx, tx, o, r); err != nil {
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
	if err = tx.QueryRowContext(ctx, `SELECT preparation_request FROM checkpoint_ordinary_resume_cleanups WHERE operation_id=$1`, operation).Scan(&raw); err != nil {
		return q, g, err
	}
	if len(raw) > 0 && (json.Unmarshal(raw, &q) != nil || !q.Valid() || !q.Repair.IsZero() || q.Command.SHA256() != o.Command.SHA256()) {
		return hostruntime.OrdinaryResumeCleanupPreparationRequest{}, executiongrant.Grant{}, ErrConflict
	}
	if !q.ValidAt(now) {
		q = hostruntime.OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: o.Command, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
		if !q.Valid() {
			return hostruntime.OrdinaryResumeCleanupPreparationRequest{}, executiongrant.Grant{}, ErrConflict
		}
		body, _ := json.Marshal(q)
		if _, err = tx.ExecContext(ctx, `UPDATE checkpoint_ordinary_resume_cleanups SET preparation_request=$2 WHERE operation_id=$1`, operation, string(body)); err != nil {
			return hostruntime.OrdinaryResumeCleanupPreparationRequest{}, executiongrant.Grant{}, err
		}
	}
	g, err = s.signer.SignCheckpoint(executiongrant.OrdinaryResumeCleanupPrepareScope, q.SHA256(), r.NodeID, o.Command.Disposal.Command.Recovery.Command.Resume.Identity.NodeGenerationSHA256, operation, now, q.ExpiresAt)
	if err != nil {
		return hostruntime.OrdinaryResumeCleanupPreparationRequest{}, executiongrant.Grant{}, err
	}
	if err = tx.Commit(); err != nil {
		return hostruntime.OrdinaryResumeCleanupPreparationRequest{}, executiongrant.Grant{}, err
	}
	return q, g, nil
}

func (s *Store) AuthorizeOrdinaryResumeCleanup(ctx context.Context, leaf *x509.Certificate, input hostruntime.OrdinaryResumeCleanupExecution) (executiongrant.Grant, error) {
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
	o, r, err := ordinaryCleanupNode(ctx, tx, leaf, input.Command.OperationID)
	if err != nil {
		return g, err
	}
	if o.Command.SHA256() != input.Command.SHA256() {
		return g, ErrConflict
	}
	if err = ordinaryCleanupCurrent(ctx, tx, o, r); err != nil {
		return g, err
	}
	if err = ordinaryCleanupInitialAvailable(ctx, tx, o.Command.OperationID); err != nil {
		return g, err
	}
	if err = ordinaryCleanupIssuer(ctx, tx, o, r); err != nil {
		return g, err
	}
	var now time.Time
	var raw []byte
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp(),preparation_request FROM checkpoint_ordinary_resume_cleanups WHERE operation_id=$1`, o.Command.OperationID).Scan(&now, &raw); err != nil {
		return g, err
	}
	now = now.UTC()
	var q hostruntime.OrdinaryResumeCleanupPreparationRequest
	p := input.Preparation
	if p.Amounts != o.Amounts {
		return g, ErrConflict
	}
	if json.Unmarshal(raw, &q) != nil || !q.ValidAt(now) || !q.Repair.IsZero() || q.Command.SHA256() != o.Command.SHA256() || p.Repair != q.Repair || p.RequestSHA256 != q.SHA256() || p.PreparedAt.Before(q.IssuedAt) || p.PreparedAt.After(now.Add(5*time.Second)) || !p.ExpiresAt.After(now) || p.ExpiresAt.After(q.ExpiresAt) {
		return g, ErrConflict
	}
	count, live, err := s.ordinaryCleanupGrant(ctx, tx, input, r.NodeID, r.ResumeCommand.NodeGeneration, o.Command.OperationID, now)
	if err != nil {
		return g, err
	}
	if live != nil {
		if err = tx.Commit(); err != nil {
			return g, err
		}
		return *live, nil
	}
	if count >= 16 {
		return g, ErrConflict
	}
	until := now.Add(30 * time.Second)
	if p.ExpiresAt.Before(until) {
		until = p.ExpiresAt
	}
	g, err = s.signer.SignCheckpoint(executiongrant.OrdinaryResumeCleanupScope, input.SHA256(), r.NodeID, r.ResumeCommand.NodeGeneration, o.Command.OperationID, now, until)
	if err != nil {
		return executiongrant.Grant{}, err
	}
	body, _ := json.Marshal(input)
	grantBody, _ := json.Marshal(g)
	if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_ordinary_cleanup_grants(operation_id,sequence,execution_sha256,request,execution,grant_body) VALUES($1,$2,$3,$4,$5,$6)`, o.Command.OperationID, count+1, input.SHA256(), string(raw), string(body), string(grantBody)); err != nil {
		return executiongrant.Grant{}, err
	}
	if err = tx.Commit(); err != nil {
		return executiongrant.Grant{}, err
	}
	return g, nil
}

// CompleteOrdinaryResumeCleanup releases each exact retained allocation only
// after accepted checkpoint/source/original-owner removal proof.
func (s *Store) CompleteOrdinaryResumeCleanup(ctx context.Context, leaf *x509.Certificate, input hostruntime.OrdinaryResumeCleanupResult) (hostruntime.OrdinaryResumeCleanupResult, bool, error) {
	var zero hostruntime.OrdinaryResumeCleanupResult
	if !input.ValidFor(input.Command) {
		return zero, false, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, false, err
	}
	defer tx.Rollback()
	o, r, err := ordinaryCleanupNode(ctx, tx, leaf, input.Command.OperationID)
	if err != nil {
		return zero, false, err
	}
	if o.Command.SHA256() != input.Command.SHA256() {
		return zero, false, ErrConflict
	}
	var raw []byte
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT result,clock_timestamp() FROM checkpoint_ordinary_resume_cleanups WHERE operation_id=$1`, o.Command.OperationID).Scan(&raw, &now); err != nil {
		return zero, false, err
	}
	if len(raw) > 0 {
		var prior hostruntime.OrdinaryResumeCleanupResult
		if json.Unmarshal(raw, &prior) != nil || prior.SHA256() != input.SHA256() {
			return zero, false, ErrConflict
		}
		return confirmedRelease(prior, true, tx.Commit())
	}
	if err = ordinaryCleanupCurrent(ctx, tx, o, r); err != nil {
		return zero, false, err
	}
	if input.CompletedAt.After(now.Add(5 * time.Second)) {
		return zero, false, ErrConflict
	}
	repairBound := input.Preparation.Repair.IsZero()
	if !repairBound {
		repair, d, e := readOrdinaryCleanupRepair(ctx, tx, input.Preparation.Repair.OperationID)
		repairBound = e == nil && d.Command.SHA256() == o.Command.SHA256() && repair.Repair == input.Preparation.Repair
	}
	if !repairBound {
		return zero, false, ErrConflict
	}
	rows, err := tx.QueryContext(ctx, `SELECT request,execution,grant_body FROM checkpoint_ordinary_cleanup_grants WHERE operation_id=$1 AND execution_sha256=$2`, o.Command.OperationID, input.ExecutionSHA256)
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

		if repairBound && s.signer != nil && s.verifyRetainedGrant(func(key string) bool {
			return ordinaryCleanupIssuedResult(key, o.Command, qRaw, eRaw, gRaw, input)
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
		return zero, false, ErrConflict
	}
	body, _ := json.Marshal(input)
	if input.Removed != o.Amounts {
		return zero, false, ErrConflict
	}
	chain, _, err := ordinaryCleanupAllocation(ctx, tx, r, o.Command.Disposal)
	if err != nil {
		return zero, false, err
	}
	for _, cp := range chain.Checkpoints {
		if cp.State == "retired" {
			continue
		}
		changed, e := tx.ExecContext(ctx, `UPDATE machine_checkpoint_reservations SET released_at=clock_timestamp(),release_receipt=$2 WHERE checkpoint_id=$1 AND released_at IS NULL`, cp.ID, string(body))
		if e != nil {
			return zero, false, e
		}
		n, e := changed.RowsAffected()
		if e != nil || n != 1 {
			return zero, false, ErrConflict
		}
		if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='retired' WHERE id=$1`, cp.ID); e != nil {
			return zero, false, e
		}
	}
	changed, err := tx.ExecContext(ctx, `UPDATE machine_reservations SET compute_released_at=clock_timestamp(),disk_released_at=clock_timestamp(),released_at=clock_timestamp() WHERE machine_id=$1 AND released_at IS NULL AND compute_released_at IS NULL AND disk_released_at IS NULL`, r.MachineID)
	if err != nil {
		return zero, false, err
	}
	n, err := changed.RowsAffected()
	if err != nil || n != 1 {
		return zero, false, ErrConflict
	}
	changed, err = tx.ExecContext(ctx, `UPDATE machines SET desired_state='deleted',observed_state='deleted',observed_at=clock_timestamp(),observed_revision=observed_revision+1 WHERE id=$1 AND current_operation_id=$2 AND desired_state='running'`, r.MachineID, o.Command.Disposal.Command.Recovery.Command.Resume.Identity.OperationID)
	if err != nil {
		return zero, false, err
	}
	n, err = changed.RowsAffected()
	if err != nil || n != 1 {
		return zero, false, ErrConflict
	}
	if _, err = tx.ExecContext(ctx, `UPDATE checkpoint_ordinary_resume_cleanups SET result=$2,completed_at=clock_timestamp() WHERE operation_id=$1`, o.Command.OperationID, string(body)); err != nil {
		return zero, false, err
	}
	var revision int64
	if err = tx.QueryRowContext(ctx, `UPDATE operations SET status='succeeded',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, o.Command.OperationID, string(body)).Scan(&revision); err != nil {
		return zero, false, err
	}
	if err = observationEvent(ctx, tx, o.Command.OperationID, "operation.transitioned", revision, body); err != nil {
		return zero, false, err
	}
	if err = finishOrdinaryCleanupRepairs(ctx, tx, input); err != nil {
		return zero, false, err
	}
	return confirmedRelease(input, false, tx.Commit())
}

// NextOrdinaryResumeCleanup returns only the exact selected cleanup authority. A
// retained result permits acknowledgment recovery without issuing fresh work.
func (s *Store) NextOrdinaryResumeCleanup(ctx context.Context, leaf *x509.Certificate, operation, hash string) (OrdinaryResumeCleanupOperation, error) {
	var zero OrdinaryResumeCleanupOperation
	if !commandID.MatchString(operation) || !commandHash.MatchString(hash) {
		return zero, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	o, r, err := ordinaryCleanupNode(ctx, tx, leaf, operation)
	if err != nil {
		return zero, err
	}
	if o.Command.SHA256() != hash {
		return zero, ErrConflict
	}
	if o.Result == nil {
		if err = ordinaryCleanupCurrent(ctx, tx, o, r); err != nil {
			return zero, err
		}
	}
	if err = tx.Commit(); err != nil {
		return zero, err
	}
	return o, nil
}

func ordinaryCleanupIssuedResult(public string, c hostruntime.OrdinaryResumeCleanupCommand, qRaw, eRaw, gRaw []byte, result hostruntime.OrdinaryResumeCleanupResult) bool {
	e, g, valid := ordinaryCleanupGrantValid(public, c, qRaw, eRaw, gRaw)
	return valid && e.AcceptsResult(result) && !result.CompletedAt.Before(g.Payload.IssuedAt) && result.CompletedAt.Before(g.Payload.ExpiresAt)
}

// Initial and repair executions share the cleanup operation's 16 slots.
// The grant itself must bind to the specific issuing operation. Call only
// after rechecking the issuer, current command and preparation.
func (s *Store) ordinaryCleanupGrant(ctx context.Context, tx *sql.Tx, input hostruntime.OrdinaryResumeCleanupExecution, node, generation, issuingOperation string, now time.Time) (int, *executiongrant.Grant, error) {
	var count int
	var raw []byte
	err := tx.QueryRowContext(ctx, `SELECT count(*),
 (SELECT grant_body FROM checkpoint_ordinary_cleanup_grants WHERE operation_id=$1 AND execution_sha256=$2 ORDER BY sequence DESC LIMIT 1)
 FROM checkpoint_ordinary_cleanup_grants WHERE operation_id=$1`, input.Command.OperationID, input.SHA256()).Scan(&count, &raw)
	if err != nil {
		return 0, nil, err
	}
	var recorded executiongrant.Grant
	if len(raw) > 0 && json.Unmarshal(raw, &recorded) == nil && !recorded.Payload.ExpiresAt.After(input.Preparation.ExpiresAt) &&
		executiongrant.VerifyCheckpointFor(s.signer.PublicKey(), recorded, executiongrant.OrdinaryResumeCleanupScope, input.SHA256(), node, generation, issuingOperation, now) == nil {
		return count, &recorded, nil
	}
	return count, nil, nil
}
