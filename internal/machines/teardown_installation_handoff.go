package machines

import (
	"bytes"
	"context"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// The caller keeps the original DATA lock across both phases. The successor
// comes from independent custody after the audit append. Its reader receives
// no proposed hash, SQL connection or witness response from the issuer.
type coldTeardownHandoff struct {
	pin       teardownEnrollmentPin
	nodes     *enrollment.Store
	want      enrollment.TicketExpectation
	revision  teardownReviewSource
	locked    func(context.Context) (teardownproof.Installation, error)
	successor func(context.Context) (teardownAssignmentAnchor, error)
}

// Only the audit sequence and hash may change. The restricted reader and
// witness must still verify this exact successor and the approved event.
func exactColdSuccessor(before, after teardownAssignmentAnchor) bool {
	if !after.WithinReviewLimit() || after.Hash == [32]byte{} || after.Hash == before.Hash {
		return false
	}
	before.Seq++
	before.Hash = after.Hash
	return before == after
}

// releaseColdTeardownPairs binds a cold source and fork to one consumed
// enrollment and a fixed predecessor. No reply advances the caller's pins.
// The resulting issuer state is private and grants no permission to apply.
func (s *Store) releaseColdTeardownPairs(ctx context.Context, reader *Store, authority teardownAssignmentAuthority, p teardownExportPins, handoff coldTeardownHandoff, inv teardownSignedReview, approve teardownExportApprover) (*teardownSignedReview, *pairedRevalidation, error) {
	if reader == nil || handoff.successor == nil || !authority.validForRead() || authority.Retained != p.Tip ||
		len(handoff.want.CSRPEM) > nodepki.MaxPEMBytes {
		return nil, nil, ErrConflict
	}
	// The second source is constructed after external callbacks. Keep the
	// same enrollment bytes and witness key throughout the comparison.
	handoff.want.CSRPEM = bytes.Clone(handoff.want.CSRPEM)
	authority.Witness = bytes.Clone(authority.Witness)
	source := handoff.pin.coldInstallationSource(handoff.nodes, handoff.want, p.Scope, handoff.revision, s, reader.db, authority, nil, handoff.locked)
	return s.releasePairedWithHandoff(ctx, reader, authority, p, source, inv, approve, &handoff)
}
