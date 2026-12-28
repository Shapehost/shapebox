package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// authorizeCleanupInspection permanently holds this pending delete before
// returning a read grant. Even an uncertain commit or lost response must
// never fall back to ordinary cleanup. Only the private exchange uses this issuer.
func (s *Store) authorizeCleanupInspection(ctx context.Context, leaf *x509.Certificate, id, hash, challenge, first, previous string) (hostruntime.CleanupInspection, executiongrant.Grant, error) {
	var zero hostruntime.CleanupInspection
	var none executiongrant.Grant
	if s.signer == nil {
		return zero, none, ErrNoCapacity
	}
	if !commandID.MatchString(id) || !commandHash.MatchString(hash) || !commandID.MatchString(challenge) || previous != "" && (!commandID.MatchString(previous) || previous == challenge) {
		return zero, none, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, none, err
	}
	defer tx.Rollback()
	target, err := lockedCleanupDamageTarget(ctx, tx, leaf, id, hash)
	if err != nil {
		return zero, none, err
	}
	history, err := cleanupInspectionHistory(ctx, tx, target)
	if err != nil {
		return zero, none, err
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return zero, none, err
	}
	now = now.UTC()
	if history.first != first || !history.canIssue(previous, now, s.checkpointDamagePolicy()) {
		return zero, none, ErrConflict
	}
	q := hostruntime.CleanupInspection{Target: target, Challenge: challenge, PreviousChallenge: previous, IssuedAt: now, ExpiresAt: now.Add(30 * time.Second)}
	digest := q.SHA256()
	if digest == "" {
		return zero, none, ErrConflict
	}
	c := target.Cleanup
	if history.count == 0 {
		first = challenge
	}
	grantDigest := q.GrantSHA256(first)
	if grantDigest == "" {
		return zero, none, ErrConflict
	}
	g, err := s.signer.SignCheckpoint(executiongrant.CheckpointCleanupInspectionScope, grantDigest, c.NodeID, c.NodeGenerationSHA256, c.OperationID, now, q.ExpiresAt)
	if err != nil {
		return zero, none, err
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO checkpoint_cleanup_inspections
 (checkpoint_id,machine_id,operation_id,challenge,inspection_sha256,issued_at,expires_at,sample_number,previous_challenge)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULLIF($9,'')) ON CONFLICT DO NOTHING`, id, c.MachineID, c.OperationID, challenge, digest, now, q.ExpiresAt, history.count+1, previous)
	if err != nil {
		return zero, none, err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return zero, none, ErrConflict
	}
	if err = tx.Commit(); err != nil {
		return zero, none, err
	}
	if err = ctx.Err(); err != nil {
		return zero, none, err
	}
	if !inspectionGrantCurrent(g, time.Now()) {
		return zero, none, ErrConflict
	}
	return q, g, nil
}

func cleanupDiagnosisBytes(q hostruntime.CleanupInspection, d checkpoint.DamageDiagnosis) ([]byte, error) {
	m := q.Target.Suspended.Manifest
	_, offset := d.ObservedAt.Zone()
	if offset != 0 || q.SHA256() == "" || !d.Valid() || d.Class == checkpoint.DamageIntact || d.Trigger != checkpoint.DamageTriggerCleanup ||
		d.CheckpointID != m.CheckpointID || d.ManifestSHA256 != m.SHA256() || d.ObservedAt.Before(q.IssuedAt) || !d.ObservedAt.Before(q.ExpiresAt) ||
		(!checkpoint.DamageJournalHold(d) && !checkpoint.CleanupDamageSourceExitMatches(d, m, q.Target.Suspended.SourceExit)) {
		return nil, ErrInvalid
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return nil, ErrInvalid
	}
	if _, err = checkpoint.DecodeDamageDiagnosis(raw); err != nil {
		return nil, ErrInvalid
	}
	return raw, nil
}

// recordCleanupDiagnosis accepts at most one authenticated observation.
// A damaged journal can only be recorded as an operator hold.
func (s *Store) recordCleanupDiagnosis(ctx context.Context, leaf *x509.Certificate, q hostruntime.CleanupInspection, d checkpoint.DamageDiagnosis) error {
	raw, err := cleanupDiagnosisBytes(q, d)
	if err != nil {
		return err
	}
	digest := q.SHA256()
	m := q.Target.Suspended.Manifest
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	c := q.Target.Cleanup
	target, err := lockedCleanupDamageTarget(ctx, tx, leaf, m.CheckpointID, c.SHA256())
	if err != nil {
		return err
	}
	q.Target = target
	if q.SHA256() != digest {
		return ErrConflict
	}
	history, err := cleanupInspectionHistory(ctx, tx, target)
	if err != nil {
		return err
	}
	// A lost commit reply may be retried after expiry. Only acknowledge
	// the identical observation for this authenticated inspection.
	var recorded, exact bool
	err = tx.QueryRowContext(ctx, `SELECT diagnosis IS NOT NULL,COALESCE(diagnosis=$1::jsonb,false)
 FROM checkpoint_cleanup_inspections WHERE checkpoint_id=$2 AND machine_id=$3 AND operation_id=$4
 AND challenge=$5 AND inspection_sha256=$6 AND issued_at=$7 AND expires_at=$8 FOR UPDATE`,
		string(raw), m.CheckpointID, c.MachineID, c.OperationID, q.Challenge, digest, q.IssuedAt, q.ExpiresAt).Scan(&recorded, &exact)
	if err == sql.ErrNoRows || recorded && !exact {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if exact {
		return tx.Commit()
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	if history.latest.Challenge != q.Challenge || now.Before(d.ObservedAt) || !now.Before(q.ExpiresAt) {
		return ErrConflict
	}
	result, err := tx.ExecContext(ctx, `UPDATE checkpoint_cleanup_inspections SET diagnosis=$1,recorded_at=$2
 WHERE checkpoint_id=$3 AND machine_id=$4 AND operation_id=$5 AND challenge=$6 AND inspection_sha256=$7
 AND issued_at=$8 AND expires_at=$9 AND diagnosis IS NULL AND clock_timestamp()<expires_at`,
		string(raw), now, m.CheckpointID, c.MachineID, c.OperationID, q.Challenge, digest, q.IssuedAt, q.ExpiresAt)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrConflict
	}
	return tx.Commit()
}

func (h cleanupHistory) canIssue(previous string, now time.Time, policy checkpoint.DamagePolicy) bool {
	if h.count == 0 {
		return previous == ""
	}
	return h.count < checkpointDamageDiagnosisLimit && h.recorded != nil && len(h.diagnoses) == h.count &&
		previous == h.latest.Challenge && previous != "" && h.diagnoses[h.count-1].Class == checkpoint.DamageD5 &&
		policy.Valid() && now.Sub(*h.recorded) >= policy.D5Spacing() && !checkpoint.DamageD5Persistent(h.diagnoses, policy)
}
