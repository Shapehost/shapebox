package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"time"
)

// Both administrators approve the same digest statement. Keep the candidate
// internal. The approval service receives neither the history nor its detached
// signature, and cannot choose trust pins.
type teardownExportApprover func(context.Context, []byte) ([2][]byte, error)

// A handoff carries the *new* independently witnessed assignment head. It
// cannot substitute for the pre-commit review that both administrators signed.
type teardownAssignmentHandoff struct {
	inventory    teardownSignedReview
	successor    verifiedAssignmentHead
	revalidation teardownRevalidation
}

// Check both recipients before sending the digest statement. The candidate
// review checks the requester alone. Close this snapshot before contacting
// the approvers and still lock both rows again at the audit append.
func (s *Store) checkTeardownApprovers(ctx context.Context, p teardownExportPins) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SET LOCAL row_security = off"); err != nil {
		return err
	}
	if err = pinTeardownInventory(ctx, tx, p.Scope.Schema); err != nil {
		return err
	}
	var active bool
	if err = tx.QueryRowContext(ctx, `SELECT pg_catalog.count(*)=2 FROM auth_users
 WHERE id IN ($1,$2) AND platform_admin AND disabled_at IS NULL`, p.Scope.Actor, p.SecondAdmin).Scan(&active); err != nil {
		return err
	}
	if !active {
		return ErrUnauthorized
	}
	return tx.Commit()
}

// Private composition for ordinary and mixed histories. The issuer alone
// records the mandatory export authorization. The restricted reader remains
// read-only. Never retry a committed event or return a partial result.
func (s *Store) reviewAndReleaseTeardownAssignments(ctx context.Context, reader *Store, authority teardownAssignmentAuthority, p teardownExportPins, source teardownReviewSource, sign teardownReviewSigner, approve teardownExportApprover) (*teardownAssignmentHandoff, error) {
	if ctx == nil || source == nil || !hasTeardownApprover(ctx, p, approve) || !authority.validForRead() {
		return nil, ErrConflict
	}
	if !p.valid() {
		return nil, ErrUnauthorized
	}
	authority.Witness = bytes.Clone(authority.Witness)
	witness := [32]byte(authority.Witness)
	if witness == p.Scope.Key || witness == p.Keys[0] || witness == p.Keys[1] {
		return nil, ErrConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	current := func(ctx context.Context) (teardownReviewScope, error) {
		scope, err := source(ctx)
		if err != nil || scope != p.Scope || assignmentReviewExpired(ctx) {
			return teardownReviewScope{}, ErrConflict
		}
		return scope, nil
	}
	candidate, err := s.reviewTeardownWithAssignments(ctx, reader, authority, current, sign, time.Now)
	if err != nil {
		return nil, err
	}
	statement, err := p.statement(*candidate)
	if err != nil {
		return nil, err
	}
	if err := s.checkTeardownApprovers(ctx, p); err != nil {
		return nil, err
	}
	if assignmentReviewExpired(ctx) {
		return nil, ErrConflict
	}
	releaseCtx, signatures, err := collectTeardownApprovals(ctx, p, statement, candidate.inventory, approve)
	if err != nil || assignmentReviewExpired(ctx) {
		return nil, ErrConflict
	}
	for i, sig := range signatures {
		if len(sig) != ed25519.SignatureSize {
			return nil, ErrUnauthorized
		}
		signatures[i] = bytes.Clone(sig)
	}
	checked, err := p.verify(*candidate, signatures)
	if err != nil {
		return nil, err
	}
	// The approvals may have taken most of the review window. Recheck the
	// original witness before allowing the conditional audit append.
	tip, err := authority.current(ctx)
	if err != nil || tip != p.Tip {
		return nil, ErrConflict
	}
	if _, err = current(ctx); err != nil {
		return nil, err
	}
	released, window, err := s.releaseTeardownExportWindow(releaseCtx, p, *candidate, signatures)
	if err != nil {
		return nil, err
	}
	// From here on a refusal consumes the approvals without a handoff.
	step, stop := context.WithDeadline(ctx, window.end)
	defer stop()
	if !window.liveAt(step, time.Now()) {
		return nil, ErrConflict
	}
	authority.Retained = tip
	head, err := reader.reviewTeardownExportSuccessor(step, authority, p, *candidate, signatures, current)
	if err != nil {
		return nil, err
	}
	if !window.liveAt(step, time.Now()) {
		return nil, ErrConflict
	}
	// The assignment reader cannot see all inventory holds. Reconstruct the
	// original bytes after the last external callback and SQL assignment read.
	body, err := s.teardownInventoryBody(step, p.Scope, head, checked.issued, checked.expires, checked)
	if err != nil || !bytes.Equal(body, released.Body) || !window.liveAt(step, time.Now()) {
		return nil, ErrConflict
	}
	return &teardownAssignmentHandoff{inventory: *released, successor: head, revalidation: teardownRevalidation{
		pins: p, candidate: *candidate, approvals: signatures, witness: witness, expected: checked.observation(head),
	}}, nil
}
