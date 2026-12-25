package machines

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

type customerProofChallenge struct {
	Name, Value         string
	IssuedAt, ExpiresAt int64
}

type customerProofAuthority struct {
	scope                 previeworigin.CustomerScope
	checked, authorityEnd time.Time
}

// After admin authorization, lock the session and serialize with rebinds and withdrawals.
// Read the current generation in a separate statement after taking the lock.
func lockCustomerReview(ctx context.Context, tx *sql.Tx, p auth.Principal, installation [32]byte, project string, b customerReservation) (time.Time, error) {
	var until time.Time
	if err := tx.QueryRowContext(ctx, `SELECT expires_at FROM auth_sessions
 WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL AND expires_at>clock_timestamp() FOR SHARE`, p.SessionID, p.User.ID).Scan(&until); err != nil {
		return time.Time{}, customerReservationAuthError(err)
	}
	if installation == [32]byte{} || !commandID.MatchString(project) || !commandID.MatchString(b.BindingID) || b.Generation <= 0 {
		return time.Time{}, ErrInvalid
	}
	if err := execLock(ctx, tx, "preview-project:"+project); err != nil {
		return time.Time{}, err
	}
	return until, nil
}

// Read the customer origin from the latest reservation, never from a DNS
// response or a request field.
func lockCustomerProof(ctx context.Context, tx *sql.Tx, p auth.Principal, installation [32]byte, dashboard, shared, project string, b customerReservation, assignment customerPreviewAssignment) (customerProofAuthority, error) {
	var a customerProofAuthority
	if !text(p.User.ID, 128) || !text(p.SessionID, 128) {
		return a, ErrUnauthorized
	}
	if err := admin(ctx, tx, p.User.ID); err != nil {
		return a, err
	}
	until, err := lockCustomerReview(ctx, tx, p, installation, project, b)
	if err != nil {
		return a, err
	}
	a.authorityEnd = until
	var registration, origin string
	var stored []byte
	err = tx.QueryRowContext(ctx, `SELECT registration,origin,assignment_hash FROM preview_customer_reservations
 WHERE project_id=$1 AND installation=$2 AND binding_id=$3 AND generation=$4
 AND NOT EXISTS (SELECT FROM preview_customer_withdrawals WHERE binding_id=$3)
 AND generation=(SELECT max(generation) FROM preview_customer_reservations WHERE project_id=$1)`,
		project, installation[:], b.BindingID, b.Generation).Scan(&registration, &origin, &stored)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrConflict
	}
	if err != nil {
		return a, err
	}
	if current, err := previeworigin.CustomerRegistration(dashboard, shared, origin); err != nil || current != registration {
		return a, ErrConflict
	}
	// Only static operator configuration is supported. Match the assignment
	// against the locked generation on every issue and verification.
	if !assignment.matches(installation, dashboard, shared, project, origin, registration, b.Generation) {
		return a, ErrUnauthorized
	}
	expected := assignment.commitment(b.BindingID)
	if !bytes.Equal(stored, expected[:]) {
		// Includes claims that predate assignment commitments.
		return a, ErrUnauthorized
	}
	if deadline := assignment.Expires.Truncate(time.Microsecond); deadline.Before(a.authorityEnd) {
		a.authorityEnd = deadline
	}
	a.scope = previeworigin.CustomerScope{Installation: installation, Project: project, Binding: b.BindingID, Generation: uint64(b.Generation), Origin: origin}
	if err = tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&a.checked); err != nil {
		return a, err
	}
	if !a.checked.Before(a.authorityEnd) {
		return a, ErrUnauthorized
	}
	return a, nil
}

func (a customerProofAuthority) event(p auth.Principal, action string, expires int64) audit.Event {
	end := time.Unix(expires, 0)
	if a.authorityEnd.Before(end) {
		end = a.authorityEnd
	}
	return audit.Admin(p.User.ID, action, audit.OutcomeSucceeded).Authn(audit.AuthnSession, p.SessionID).
		Target(a.scope.Project, a.scope.Binding).With("generation", int64(a.scope.Generation)).WithCommitWindow(a.checked, end)
}

// Return the public TXT value only once, after its commitment and audit
// entry commit. Lost responses and expired challenges require a new generation.
func (s *Store) issueReviewedCustomerProof(ctx context.Context, p auth.Principal, dashboard, shared string, review customerDNSReview, ttlSeconds int64) (customerProofChallenge, error) {
	var zero customerProofChallenge
	if !review.current() {
		return zero, ErrConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	set := review.set
	b := set.binding
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	a, err := lockCustomerProof(ctx, tx, p, set.installation, dashboard, shared, set.project, b, set.assignment)
	if err != nil {
		return zero, err
	}
	issued := a.checked.Unix()
	if ttlSeconds <= 0 || ttlSeconds > 1<<53-1-issued {
		return zero, ErrInvalid
	}
	expires := issued + ttlSeconds
	// The public challenge must never advertise time beyond the assignment.
	if expires > set.assignment.Expires.Unix() {
		return zero, ErrUnauthorized
	}
	name, value, hash, err := previeworigin.IssueControlProof(dashboard, a.scope, issued, expires)
	if err != nil {
		return zero, ErrInvalid
	}
	var inserted string
	err = tx.QueryRowContext(ctx, `INSERT INTO preview_customer_challenges
 (binding_id,actor_id,issued_at,expires_at,challenge_hash) VALUES ($1,$2,$3,$4,$5)
 ON CONFLICT DO NOTHING RETURNING binding_id`, b.BindingID, p.User.ID, issued, expires, hash[:]).Scan(&inserted)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrConflict
	}
	if err != nil {
		return zero, err
	}
	// The review may have changed while waiting on a lock or the insert.
	// Keep it current through the same audit and commit as the challenge.
	if set.origin != a.scope.Origin || !review.acquire() {
		return zero, ErrConflict
	}
	defer review.release()
	if err = audit.RecordAndCommit(ctx, tx, a.event(p, "preview.customer.issue", expires)); err != nil {
		return zero, err
	}
	return customerProofChallenge{Name: name, Value: value, IssuedAt: issued, ExpiresAt: expires}, nil
}

type pendingCustomerProof struct {
	issued, expires int64
	hash            [32]byte
}

func (a customerProofAuthority) pending(ctx context.Context, tx *sql.Tx) (pendingCustomerProof, error) {
	var zero pendingCustomerProof
	var issued, expires int64
	var hash []byte
	err := tx.QueryRowContext(ctx, `SELECT issued_at,expires_at,challenge_hash FROM preview_customer_challenges
 WHERE binding_id=$1 AND NOT EXISTS (SELECT FROM preview_customer_proofs WHERE binding_id=$1)`, a.scope.Binding).Scan(&issued, &expires, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrConflict
	}
	if err != nil {
		return zero, err
	}
	now := a.checked.Unix()
	if len(hash) != 32 || now < issued || now >= expires || expires > 1<<53-1 {
		return zero, ErrConflict
	}
	return pendingCustomerProof{issued, expires, [32]byte(hash)}, nil
}

// The observation must come from an independent authoritative resolver
// before opening the transaction. A receipt does not enable traffic.
func (s *Store) verifyReviewedCustomerProof(ctx context.Context, p auth.Principal, dashboard, shared string, review customerDNSReview, answer previeworigin.TXTObservation) (customerProofRecord, error) {
	var zero customerProofRecord
	if !review.current() {
		return zero, ErrConflict
	}
	// Bound the whole verification transaction, including time queued
	// for the audit head. The database commit window may close earlier.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	set := review.set
	b := set.binding
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	a, err := lockCustomerProof(ctx, tx, p, set.installation, dashboard, shared, set.project, b, set.assignment)
	if err != nil {
		return zero, err
	}
	pending, err := a.pending(ctx, tx)
	if err != nil {
		return zero, err
	}
	now := a.checked.Unix()
	issued, expires := pending.issued, pending.expires
	digest, err := previeworigin.CompareControlProof(dashboard, a.scope, issued, expires, pending.hash, answer, now)
	if err != nil {
		return zero, ErrInvalid
	}
	var inserted string
	err = tx.QueryRowContext(ctx, `INSERT INTO preview_customer_proofs
 (binding_id,actor_id,observed_at,verified_at,receipt_digest,issued_at,expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7)
 ON CONFLICT DO NOTHING RETURNING binding_id`, b.BindingID, p.User.ID, answer.ObservedAt, now, digest[:], issued, expires).Scan(&inserted)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrConflict
	}
	if err != nil {
		return zero, err
	}
	record, err := makeCustomerProofRecord(a.scope, dashboard, shared, set.assignment, b.BindingID, digest, expires)
	if err != nil {
		return zero, err
	}
	// The review may have changed while waiting for database locks.
	// Serialize only the final audit and commit with local replacement.
	if set.origin != a.scope.Origin || !review.acquire() {
		return zero, ErrConflict
	}
	defer review.release()
	if err = audit.RecordAndCommit(ctx, tx, a.event(p, "preview.customer.verify", expires)); err != nil {
		return zero, err
	}
	return record, nil
}
