package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"time"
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
		source == nil || sign == nil || clock == nil || len(authority.Witness) != ed25519.PublicKeySize ||
		[32]byte(authority.Witness) == [32]byte{} || authority.Fetch == nil ||
		!authority.Retained.WithinReviewLimit() || authority.Retained.Hash == [32]byte{} {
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
		current, err := reader.readTeardownAssignmentsWithRefresh(ctx, scope.Actor, scope.Schema, authority, refresh)
		if err != nil || assignmentReviewExpired(ctx) || reads > 0 && current != head {
			return zero, ErrConflict
		}
		reads++
		initial, head = scope, current
		return scope, nil
	}
	inventory, err := s.reviewTeardown(ctx, combined, sign, clock)
	if err != nil || inventory == nil || reads != 2 || assignmentReviewExpired(ctx) {
		return nil, ErrConflict
	}
	return &teardownAssignmentReview{*inventory, head}, nil
}
