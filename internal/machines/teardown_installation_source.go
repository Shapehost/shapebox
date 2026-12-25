package machines

import (
	"context"
	"encoding/hex"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// A trusted offline observer must reconstruct the original locked directory
// and issuer evidence anew. It must authenticate the appropriate witnessed
// history (including any approved successor) independently of the requester.
// These values alone do not prove that the local lock is still held.
type teardownInstallationObserver func(context.Context, teardownReviewScope) (teardownproof.Installation, *teardownInventoryEvidence, error)

// Wrap a revision source without caching a successful comparison between
// signing, approval and handoff. The caller must supply the trusted observer.
func (pin teardownEnrollmentPin) installationSource(nodes *enrollment.Store, want enrollment.TicketExpectation, expected teardownReviewScope, revision teardownReviewSource, observe teardownInstallationObserver) teardownReviewSource {
	if len(want.CSRPEM) > nodepki.MaxPEMBytes {
		want.CSRPEM = nil
	}
	want.CSRPEM = append([]byte(nil), want.CSRPEM...)
	return func(ctx context.Context) (teardownReviewScope, error) {
		var zero teardownReviewScope
		p := expected.Installation
		if ctx == nil || assignmentReviewExpired(ctx) || nodes == nil || revision == nil || observe == nil || !expected.valid() || !p.valid() {
			return zero, ErrConflict
		}
		current := func() bool {
			scope, err := revision(ctx)
			return err == nil && scope == expected && !assignmentReviewExpired(ctx)
		}
		if !current() {
			return zero, ErrConflict
		}
		local, evidence, err := observe(ctx, expected)
		if err != nil || assignmentReviewExpired(ctx) || !expected.matchesInstallation(local) {
			return zero, ErrConflict
		}
		digest, err := pin.enrollmentDigest(ctx, nodes, want, expected, evidence)
		if err != nil || digest != p.Enrollment || !current() {
			return zero, ErrConflict
		}
		return expected, nil
	}
}

func (s teardownReviewScope) matchesInstallation(local teardownproof.Installation) bool {
	p := s.Installation
	return local.NodeID == s.NodeID && local.PlanDigest == s.InstallPlanSHA256 &&
		local.PlanFile == hex.EncodeToString(p.PlanFile[:]) && local.Intent == hex.EncodeToString(p.Intent[:]) &&
		local.Complete == hex.EncodeToString(p.Complete[:]) && local.DataIdentity == p.DataIdentity
}
