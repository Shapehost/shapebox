package machines

import (
	"bytes"
	"context"
	"database/sql"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Each source covers one phase of one cold paired review. Retained must be
// the independently pinned exact head for that phase. After disclosure the
// caller supplies the verified approval and its witnessed successor together.
// The source never learns a new pin from SQL or a witness reply.
//
// The trusted local observer must reread the installation under the same
// continuously held DATA lock. This comparison cannot provide that lock,
// authenticate a remote transport or authorize an apply.
func (pin teardownEnrollmentPin) coldInstallationSource(nodes *enrollment.Store, want enrollment.TicketExpectation, expected teardownReviewScope, revision teardownReviewSource, store *Store, pool *sql.DB, authority teardownAssignmentAuthority, approved *approvedTeardownExport, locked func(context.Context) (teardownproof.Installation, error)) teardownReviewSource {
	refuse := func(context.Context) (teardownReviewScope, error) { return teardownReviewScope{}, ErrConflict }
	head := authority.Retained
	if nodes == nil || revision == nil || store == nil || store.db == nil || pool == nil || pool == store.db || locked == nil ||
		!expected.valid() || !expected.Installation.valid() || !authority.validForRead() ||
		head.NodeID != expected.NodeID || head.InstallPlanSHA256 != expected.InstallPlanSHA256 || head.GenerationSHA256 != expected.GenerationSHA256 ||
		pin.NodeID != expected.NodeID || pin.InstallPlanSHA256 != expected.InstallPlanSHA256 || pin.GenerationSHA256 != expected.GenerationSHA256 ||
		pin.ChallengeID != expected.QualificationChallengeID || [32]byte(authority.Witness) == expected.Key {
		return refuse
	}
	authority.Witness = bytes.Clone(authority.Witness)
	if approved != nil {
		a := *approved
		p := a.pins
		if !p.valid() || p.Scope != expected || head.Seq != p.Tip.Seq+1 || head.Hash == p.Tip.Hash ||
			[32]byte(authority.Witness) == p.Keys[0] || [32]byte(authority.Witness) == p.Keys[1] ||
			a.qualification != pin.ReceiptSHA256 || !commandHash.MatchString(a.inventory) || !commandHash.MatchString(a.approval) ||
			a.issued <= 0 || a.expires <= a.issued || a.expires-a.issued > 300 {
			return refuse
		}
		if a.qualified != nil {
			q := *a.qualified
			if q.pin != pin {
				return refuse
			}
			a.qualified = &q
		}
		approved = &a
	}
	live := func(ctx context.Context) bool {
		return !assignmentReviewExpired(ctx) && (approved == nil || teardownExportLive(ctx, approved.issued, approved.expires, time.Now().Unix()))
	}
	witnessed := func(ctx context.Context) bool {
		if !live(ctx) {
			return false
		}
		got, err := authority.current(ctx)
		return err == nil && got == head && live(ctx)
	}
	observe := func(ctx context.Context, scope teardownReviewScope) (teardownproof.Installation, *teardownInventoryEvidence, error) {
		var zero teardownproof.Installation
		if !live(ctx) {
			return zero, nil, ErrConflict
		}
		local, err := locked(ctx)
		if err != nil || !scope.matchesInstallation(local) || !witnessed(ctx) {
			return zero, nil, ErrConflict
		}
		rows, err := coldInstallationRows(ctx, pool, scope, head, approved)
		if err != nil || !live(ctx) {
			return zero, nil, ErrConflict
		}
		evidence, err := store.teardownEvidenceInSnapshot(ctx, scope, head, approved, true)
		if err != nil || !pin.matchesColdPairs(head, rows, evidence) || !live(ctx) {
			return zero, nil, ErrConflict
		}
		return local, evidence, nil
	}
	source := pin.installationSource(nodes, want, expected, revision, observe)
	return func(ctx context.Context) (teardownReviewScope, error) {
		if ctx == nil || !live(ctx) || !teardownRequesterMatches(ctx, expected.Actor) {
			return refuse(ctx)
		}
		if _, bounded := ctx.Deadline(); !bounded {
			return refuse(ctx)
		}
		if approved != nil {
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(ctx, time.Unix(approved.expires, 0))
			defer cancel()
		}
		// Bracket both the issuer read and the separate consumed ticket
		// reconciliation. No SQL connection is held across callbacks.
		scope, err := source(ctx)
		if err != nil || scope != expected || !witnessed(ctx) {
			return refuse(ctx)
		}
		local, err := locked(ctx)
		if err != nil || !expected.matchesInstallation(local) || !live(ctx) {
			return refuse(ctx)
		}
		// The witness and final local observation run without SQL locks.
		// Recheck the actor, any co-approver and the exact audit tip in a
		// fresh issuer snapshot after the last callback.
		if _, err := store.teardownEvidenceInSnapshot(ctx, scope, head, approved, true); err != nil || !live(ctx) {
			return refuse(ctx)
		}
		return scope, nil
	}
}

// Use the restricted reader for the complete chain, including the exact
// retained row. Never accept a longer chain or trim it to the saved head.
func coldInstallationRows(ctx context.Context, pool *sql.DB, scope teardownReviewScope, head teardownAssignmentAnchor, approved *approvedTeardownExport) ([]audit.Row, error) {
	tx, err := pool.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "SET LOCAL row_security = off"); err != nil {
		return nil, err
	}
	rows, err := audit.ReadAssignmentRows(ctx, tx, scope.Schema, head.Seq, head.Hash)
	if err != nil || int64(len(rows)) != head.Seq || approved != nil && !approved.matches(rows) {
		return nil, ErrConflict
	}
	// A disclosed challenge cannot be reopened as a new pre-approval
	// phase simply by omitting the approval and supplying a later head.
	for i, row := range rows {
		if row.Action == "node.inventory.export" && row.TargetID == scope.NodeID && row.OperationID == scope.Challenge &&
			(approved == nil || i != len(rows)-1) {
			return nil, ErrConflict
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return rows, nil
}
