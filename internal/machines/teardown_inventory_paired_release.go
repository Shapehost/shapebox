package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// A paired history has no ordinary assignments. Read the complete chain
// through the restricted reader and keep the resulting audit anchor separate
// from the zero assignment head. Never hold a connection during callbacks.
func (s *Store) pairedExportTip(ctx context.Context, p teardownExportPins, retained teardownAssignmentAnchor, approved *approvedTeardownExport) (teardownAssignmentAnchor, error) {
	var zero teardownAssignmentAnchor
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SET LOCAL row_security = off"); err != nil {
		return zero, err
	}
	var path string
	if err = tx.QueryRowContext(ctx, `SELECT pg_catalog.set_config('search_path',
 pg_catalog.quote_ident(n.nspname) || ', pg_temp', true)
 FROM pg_catalog.pg_namespace n
 WHERE n.nspname OPERATOR(pg_catalog.=) pg_catalog.current_schema()
 AND n.nspname::pg_catalog.text OPERATOR(pg_catalog.=) $1
 AND NOT pg_catalog.starts_with(n.nspname, 'pg_')`, p.Scope.Schema).Scan(&path); err != nil {
		return zero, err
	}
	if err = pinTeardownAssignmentTables(ctx, tx, p.Scope.Schema); err != nil {
		return zero, err
	}
	var ok bool
	if err = tx.QueryRowContext(ctx, `SELECT (SELECT pg_catalog.count(*) FROM auth_users
 WHERE id IN ($1,$2) AND platform_admin AND disabled_at IS NULL)=2
 AND EXISTS(SELECT FROM node_capacities WHERE node_id=$3 AND maintenance AND NOT drain_only)`,
		p.Scope.Actor, p.SecondAdmin, p.Scope.NodeID).Scan(&ok); err != nil || !ok {
		return zero, ErrConflict
	}
	rows, err := audit.ReadAssignmentRows(ctx, tx, p.Scope.Schema, retained.Seq, retained.Hash)
	if err != nil || int64(len(rows)) < p.Tip.Seq || !bytes.Equal(rows[p.Tip.Seq-1].RowHash, p.Tip.Hash[:]) {
		return zero, ErrConflict
	}
	if approved == nil && int64(len(rows)) != p.Tip.Seq || approved != nil && !approved.matches(rows) {
		return zero, ErrConflict
	}
	tip := p.Tip
	tip.Seq, tip.Hash = int64(len(rows)), [32]byte(rows[len(rows)-1].RowHash)
	if err = tx.Commit(); err != nil {
		return zero, err
	}
	return tip, nil
}

// A shorter caller deadline may use a monotonic clock. Independently
// recheck both signed wall-time bounds after every external observation.
func teardownExportLive(ctx context.Context, issued, expires, now int64) bool {
	return !assignmentReviewExpired(ctx) && issued <= now && now < expires
}

// Accept only an internal signed journal review. The event consumes both
// approvals even if later checks fail. No node-side apply authority follows.
func (s *Store) releaseTeardownPairs(ctx context.Context, reader *Store, authority teardownAssignmentAuthority, p teardownExportPins, source teardownReviewSource, inv teardownSignedReview, approve teardownExportApprover) (*teardownSignedReview, error) {
	released, _, err := s.releaseTeardownPairsWithRefresh(ctx, reader, authority, p, source, inv, approve)
	return released, err
}

// Only the issuer retains the revalidation state. Never return it to the
// node or reconstruct it from a disclosure event.
func (s *Store) releaseTeardownPairsWithRefresh(ctx context.Context, reader *Store, authority teardownAssignmentAuthority, p teardownExportPins, source teardownReviewSource, inv teardownSignedReview, approve teardownExportApprover) (*teardownSignedReview, *pairedRevalidation, error) {
	return s.releasePairedWithHandoff(ctx, reader, authority, p, source, inv, approve, nil)
}

func (s *Store) releasePairedWithHandoff(ctx context.Context, reader *Store, authority teardownAssignmentAuthority, p teardownExportPins, source teardownReviewSource, inv teardownSignedReview, approve teardownExportApprover, handoff *coldTeardownHandoff) (*teardownSignedReview, *pairedRevalidation, error) {
	if ctx == nil || assignmentReviewExpired(ctx) || s == nil || s.db == nil || reader == nil || reader.db == nil || reader.db == s.db ||
		source == nil || !hasTeardownApprover(ctx, p, approve) || !authority.validForRead() || !p.valid() || !teardownRequesterMatches(ctx, p.Scope.Actor) ||
		len(inv.Body) > 4<<20 || len(inv.Signature) != ed25519.SignatureSize {
		return nil, nil, ErrConflict
	}
	pin := authority.Retained
	authority.Witness = bytes.Clone(authority.Witness)
	witness := [32]byte(authority.Witness)
	if pin.NodeID != p.Scope.NodeID || pin.InstallPlanSHA256 != p.Scope.InstallPlanSHA256 || pin.GenerationSHA256 != p.Scope.GenerationSHA256 ||
		pin.Seq > p.Tip.Seq || witness == p.Scope.Key || witness == p.Keys[0] || witness == p.Keys[1] {
		return nil, nil, ErrConflict
	}
	inv = teardownSignedReview{Body: bytes.Clone(inv.Body), Signature: bytes.Clone(inv.Signature)}
	var c teardownproof.Claims
	if !ed25519.Verify(p.Scope.Key[:], inv.Body, inv.Signature) || json.Unmarshal(inv.Body, &c) != nil || c.Paired == nil ||
		c.IssuedAt <= 0 || c.ExpiresAt <= c.IssuedAt || c.ExpiresAt-c.IssuedAt > 300 || time.Now().Unix() < c.IssuedAt {
		return nil, nil, ErrConflict
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(c.ExpiresAt, 0))
	defer cancel()
	live := func() bool { return teardownExportLive(ctx, c.IssuedAt, c.ExpiresAt, time.Now().Unix()) }
	refresh := func() bool {
		scope, err := source(ctx)
		return err == nil && scope == p.Scope && live()
	}
	if !live() || !refresh() {
		return nil, nil, ErrConflict
	}
	if _, err := reader.witnessedPairedTip(ctx, authority, p, source, c.IssuedAt, c.ExpiresAt, nil); err != nil {
		return nil, nil, err
	}
	body, err := s.teardownInventoryBody(ctx, p.Scope, verifiedAssignmentHead{}, c.IssuedAt, c.ExpiresAt, nil)
	if err != nil || !bytes.Equal(body, inv.Body) {
		return nil, nil, ErrConflict
	}
	review := teardownAssignmentReview{inventory: inv}
	statement, err := p.statement(review)
	if err != nil {
		return nil, nil, err
	}
	if err = s.checkTeardownApprovers(ctx, p); err != nil || !live() {
		return nil, nil, ErrConflict
	}
	releaseCtx, sigs, err := collectTeardownApprovals(ctx, p, statement, inv, approve)
	if err != nil || !live() {
		return nil, nil, ErrConflict
	}
	for i, sig := range sigs {
		if len(sig) != ed25519.SignatureSize {
			return nil, nil, ErrUnauthorized
		}
		sigs[i] = bytes.Clone(sig)
	}
	approved, err := p.verify(review, sigs)
	if err != nil {
		return nil, nil, err
	}
	tip, err := authority.current(ctx)
	if err != nil || tip != p.Tip || !refresh() {
		return nil, nil, ErrConflict
	}
	released, window, err := s.releaseTeardownExportWindow(releaseCtx, p, review, sigs)
	if err != nil {
		return nil, nil, err
	}

	// Only a confirmed append can cross into the disclosure phase. A
	// failed handoff withholds the export and leaves the event consumed.
	step, stop := context.WithDeadline(ctx, window.end)
	defer stop()
	if !window.liveAt(step, time.Now()) {
		return nil, nil, ErrConflict
	}
	var retained teardownAssignmentAnchor
	if handoff != nil {
		retained, err = handoff.custody.resolve(step, approved, witness)
		if err != nil || !window.liveAt(step, time.Now()) || !exactColdSuccessor(p.Tip, retained) {
			return nil, nil, ErrConflict
		}
		// Keep the issuer's predecessor pin for the independent prefix check.
		after := authority
		after.Retained = retained
		source = handoff.pin.coldInstallationSource(handoff.nodes, handoff.want, p.Scope, handoff.revision, s, reader.db, after, approved, handoff.locked)
	}
	successor, err := s.checkPairedHandoff(step, reader, authority, source, approved, released.Body)
	if !window.liveAt(step, time.Now()) || handoff != nil && (err != nil || successor != retained) {
		return nil, nil, ErrConflict
	}
	if err != nil {
		return nil, nil, err
	}
	if handoff != nil {
		final, err := handoff.custody.resolve(step, approved, witness)
		if err != nil || final != retained || !window.liveAt(step, time.Now()) {
			return nil, nil, ErrConflict
		}
	}
	return released, &pairedRevalidation{
		pins: p, candidate: review, approvals: sigs, witness: witness, expected: approved.pairedObservation(successor),
	}, nil
}

// Bracket fresh witness challenges with separate snapshots. Verify the
// retained prefix as well as the exact predecessor approved for release.
func (reader *Store) witnessedPairedTip(ctx context.Context, authority teardownAssignmentAuthority, p teardownExportPins, source teardownReviewSource, issued, expires int64, approved *approvedTeardownExport) (teardownAssignmentAnchor, error) {
	var zero teardownAssignmentAnchor
	live := func() bool { return teardownExportLive(ctx, issued, expires, time.Now().Unix()) }
	before, err := reader.pairedExportTip(ctx, p, authority.Retained, approved)
	if err != nil || !live() {
		return zero, ErrConflict
	}
	for range 2 {
		tip, err := authority.current(ctx)
		if err != nil || tip != before || !live() {
			return zero, ErrConflict
		}
	}
	scope, err := source(ctx)
	if err != nil || scope != p.Scope || !live() {
		return zero, ErrConflict
	}
	after, err := reader.pairedExportTip(ctx, p, authority.Retained, approved)
	if err != nil || before != after || !live() {
		return zero, ErrConflict
	}
	return after, nil
}

// The restricted reader cannot observe restored reservations. Rebuild the
// exact inventory in a separate issuer snapshot bound to the witnessed tip.
func (s *Store) checkPairedHandoff(ctx context.Context, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, approved *approvedTeardownExport, expected []byte) (teardownAssignmentAnchor, error) {
	var zero teardownAssignmentAnchor
	p := approved.pins
	successor, err := reader.witnessedPairedTip(ctx, authority, p, source, approved.issued, approved.expires, approved)
	if err != nil {
		return zero, err
	}
	evidence, err := s.teardownEvidenceAt(ctx, p.Scope, successor, approved)
	if err != nil {
		return zero, err
	}
	body, err := encodeTeardownInventory(p.Scope, verifiedAssignmentHead{}, approved.issued, approved.expires, evidence)
	if err != nil || !bytes.Equal(body, expected) || !teardownExportLive(ctx, approved.issued, approved.expires, time.Now().Unix()) {
		return zero, ErrConflict
	}
	return successor, nil
}
