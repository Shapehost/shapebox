package nodeteardown

import (
	"context"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

func matchesQualifiedAcceptance(c teardownproof.QualifiedClient, a hostruntime.QualificationProvenanceAcceptance) bool {
	return c.Valid() && a.Valid() && c.NodeID == a.NodeID && c.ChallengeID == a.ChallengeID &&
		c.GenerationSHA256 == a.GenerationSHA256 && c.ReceiptSHA256 == a.ReceiptSHA256 && c.Epoch == a.Epoch &&
		time.UnixMicro(c.AcceptedMicros).Equal(a.AcceptedAt) && time.UnixMicro(c.ValidUntilMicros).Equal(a.ValidUntil)
}

// Compare the installed client with the signed acceptance retained by all
// three history walks. Only the public client fields leave this review.
// The issuer independently checks enrollment and current SQL state.
func (p *planner) confirmQualifiedPairedPlan(ctx context.Context, host Host, installPath, recordPath string, recordPin [32]byte, original teardownproof.Installation, refresh pairedInventoryRevalidation, current inventoryAuthority, fetch qualifiedPlanFetch) error {
	if p == nil || p.pairedOutput == nil || p.pairedOutput.root == nil || p.pairedOutput.verifyAcceptance == nil || fetch == nil || refresh.qualified != nil {
		return errInventoryPreview
	}
	purpose := teardownproof.QualifiedReview
	if refresh.preApply {
		purpose = teardownproof.QualifiedPreApply
	}
	scope := p.pairedOutput
	root, a, verify := scope.root, scope.acceptance, scope.verifyAcceptance
	check := func(step context.Context, c teardownproof.QualifiedClient) bool {
		return p.pairedOutput == scope && scope.root == root && scope.acceptance == a && matchesQualifiedAcceptance(c, a) && verify(step)
	}
	return p.withQualifiedClient(ctx, host, original.NodeID, a.ProvenanceSHA256, check, func(client teardownproof.QualifiedClient, stable func() bool) error {
		refresh.qualified = &client
		checked := func(step context.Context, nonce [32]byte, binding teardownproof.PairedPlan) (teardownproof.PairedRevalidation, []byte, error) {
			if !checkpointLive(step) || !stable() {
				return teardownproof.PairedRevalidation{}, nil, errInventoryPreview
			}
			observed, sig, err := fetch(step, purpose, nonce, binding, client)
			if err != nil || !checkpointLive(step) || !stable() {
				return teardownproof.PairedRevalidation{}, nil, errInventoryPreview
			}
			return observed, sig, nil
		}
		return p.confirmPairedPlan(ctx, host, installPath, recordPath, recordPin, original, refresh, current, checked)
	})
}
