package machines

import (
	"bytes"
	"context"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Private offline comparison. The assignment head travels independently of
// the signed inventory and must be retained and authenticated separately.
// Neither observation can grant installation or teardown authority.
type teardownAssignmentReview struct {
	inventory teardownSignedReview
	head      verifiedAssignmentHead
}

// Use a dedicated audit reader with no writer privileges. Both assignment
// reviews end before their corresponding inventory snapshot starts. Refresh
// the external revision after each pair of witness round trips, outside SQL.
func (s *Store) reviewTeardownWithAssignments(ctx context.Context, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, sign teardownReviewSigner, clock func() time.Time) (*teardownAssignmentReview, error) {
	if ctx == nil || assignmentReviewExpired(ctx) || s == nil || s.db == nil || reader == nil || reader.db == nil || reader.db == s.db ||
		source == nil || sign == nil || clock == nil || !authority.validForRead() {
		return nil, ErrConflict
	}
	authority.Witness = bytes.Clone(authority.Witness)
	var initial teardownReviewScope
	var head verifiedAssignmentHead
	reads := 0
	combined := func(ctx context.Context) (teardownReviewScope, error) {
		var zero teardownReviewScope
		scope, err := source(ctx)
		pin := authority.Retained
		if err != nil || assignmentReviewExpired(ctx) || !scope.valid() || scope.NodeID != pin.NodeID ||
			scope.InstallPlanSHA256 != pin.InstallPlanSHA256 || scope.GenerationSHA256 != pin.GenerationSHA256 ||
			scope.Key == [32]byte(authority.Witness) || reads > 0 && scope != initial {
			return zero, ErrConflict
		}
		refresh := func(ctx context.Context) error {
			again, err := source(ctx)
			if err != nil || again != scope || assignmentReviewExpired(ctx) {
				return ErrConflict
			}
			return nil
		}
		current, err := reader.readTeardownAssignmentsWithRefresh(ctx, scope.Actor, scope.Schema, authority, refresh, nil)
		if err != nil || assignmentReviewExpired(ctx) || reads > 0 && current != head {
			return zero, ErrConflict
		}
		reads++
		initial, head = scope, current
		return scope, nil
	}
	inventory, err := s.reviewTeardownInventory(ctx, combined, sign, clock, &head)
	if err != nil || inventory == nil || reads != 2 || assignmentReviewExpired(ctx) {
		return nil, ErrConflict
	}
	return &teardownAssignmentReview{*inventory, head}, nil
}

// Match the independent assignment review to the ordinary owners from the
// inventory transaction. The caller has already checked the complete audit
// tip and its continuity across both reviews. Never accept a spare head.
func (e *teardownInventoryEvidence) matchesAssignments(scope teardownReviewScope, head verifiedAssignmentHead) bool {
	if len(e.ordinary) == 0 {
		return e.Paired != nil && head == (verifiedAssignmentHead{})
	}
	a := head.Anchor
	if !a.WithinReviewLimit() || a.Hash == [32]byte{} || a.NodeID != scope.NodeID || a.InstallPlanSHA256 != scope.InstallPlanSHA256 || a.GenerationSHA256 != scope.GenerationSHA256 {
		return false
	}
	expected := teardownproof.Assignments{Kind: teardownproof.AssignmentsKind, NodeID: scope.NodeID, InstallPlanSHA256: scope.InstallPlanSHA256, GenerationSHA256: scope.GenerationSHA256, Owners: e.ordinary}
	return commandHash.MatchString(head.AssignmentsSHA256) && head.AssignmentsSHA256 == expected.SHA256()
}
