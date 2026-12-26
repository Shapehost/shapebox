package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// The caller keeps the original DATA lock across both phases. The successor
// comes from independent custody after the audit append. Its reader receives
// no proposed hash, SQL connection or witness response from the issuer.
type coldTeardownHandoff struct {
	pin      teardownEnrollmentPin
	nodes    *enrollment.Store
	want     enrollment.TicketExpectation
	revision teardownReviewSource
	locked   func(context.Context) (teardownproof.Installation, error)
	custody  coldSuccessorCustody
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
	if reader == nil || !authority.validForRead() || authority.Retained != p.Tip || !handoff.custody.validFor(p, [32]byte(authority.Witness)) ||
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

// Recover from the retained approvals without accepting a successor supplied
// by the issuer. Reconstruct the locked source only after custody identifies
// the exact committed event. No audit append or new approval is permitted.
func (s *Store) recoverColdTeardownPairs(ctx context.Context, reader *Store, authority teardownAssignmentAuthority, p teardownExportPins, handoff coldTeardownHandoff, inv teardownSignedReview, approvals [2][]byte) (*pairedRevalidation, error) {
	if !pairedCustodyLive(ctx) || s == nil || s.db == nil || reader == nil || reader.db == nil || reader.db == s.db ||
		!authority.validForRead() || authority.Retained != p.Tip || !teardownRequesterMatches(ctx, p.Scope.Actor) ||
		!handoff.custody.validFor(p, [32]byte(authority.Witness)) || len(handoff.want.CSRPEM) > nodepki.MaxPEMBytes ||
		len(inv.Body) > 4<<20 || len(inv.Signature) != ed25519.SignatureSize || len(approvals[0]) != ed25519.SignatureSize || len(approvals[1]) != ed25519.SignatureSize {
		return nil, ErrConflict
	}
	authority.Witness = bytes.Clone(authority.Witness)
	witness := [32]byte(authority.Witness)
	handoff.want.CSRPEM = bytes.Clone(handoff.want.CSRPEM)
	inv = teardownSignedReview{Body: bytes.Clone(inv.Body), Signature: bytes.Clone(inv.Signature)}
	for i := range approvals {
		approvals[i] = bytes.Clone(approvals[i])
	}
	approved, err := p.verify(teardownAssignmentReview{inventory: inv}, approvals)
	if err != nil || !teardownExportLive(ctx, approved.issued, approved.expires, time.Now().Unix()) {
		return nil, ErrConflict
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(approved.expires, 0))
	defer cancel()
	head, err := handoff.custody.resolve(ctx, approved, witness)
	if err != nil {
		return nil, ErrConflict
	}
	after := authority
	after.Retained = head
	source := handoff.pin.coldInstallationSource(handoff.nodes, handoff.want, p.Scope, handoff.revision, s, reader.db, after, approved, handoff.locked)
	state, err := s.recoverPairedRevalidation(ctx, reader, authority, source, p, witness, approved.pairedObservation(head), inv, approvals)
	if err != nil {
		return nil, ErrConflict
	}
	final, err := handoff.custody.resolve(ctx, approved, witness)
	if err != nil || final != head || !teardownExportLive(ctx, approved.issued, approved.expires, time.Now().Unix()) {
		return nil, ErrConflict
	}
	return state, nil
}
