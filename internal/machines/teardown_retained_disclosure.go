package machines

import (
	"context"
	"slices"
	"strings"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Supplied independently by the original verifier and control-plane
// custodian, never populated from the node's comparison request.
type retainedDisclosurePin struct {
	plan, receipt string
	export        teardownExportPins
	successor     teardownAssignmentAnchor
}

// Read only one installation's historical evidence at a time. The source
// owns immutable bytes for the duration of a comparison. It must supply
// the entire audit chain at disclosure and independent enrollment evidence.
type retainedDisclosureSource func(context.Context, int) (teardownAssignmentReview, [2][]byte, [32]byte, []audit.Row, error)

func retainedDisclosureReviewer(pins []retainedDisclosurePin, read retainedDisclosureSource) teardownproof.RetainedDisclosureCheck {
	if len(pins) == 0 || len(pins) > 32 || read == nil {
		return nil
	}
	pins = slices.Clone(pins)
	for i, pin := range pins {
		scope := pin.export.Scope
		if !pin.export.valid() || !commandHash.MatchString(pin.plan) || !commandHash.MatchString(pin.receipt) ||
			pin.plan == pin.receipt || pin.plan == strings.Repeat("0", 64) || pin.receipt == strings.Repeat("0", 64) ||
			scope.Installation.DataIdentity != pins[0].export.Scope.Installation.DataIdentity {
			return nil
		}
		for _, earlier := range pins[:i] {
			prior := earlier.export.Scope
			if pin.plan == earlier.plan || pin.receipt == earlier.receipt ||
				pin.plan == earlier.receipt || pin.receipt == earlier.plan || scope.NodeID == prior.NodeID ||
				scope.InstallPlanSHA256 == prior.InstallPlanSHA256 || scope.Installation.Enrollment == prior.Installation.Enrollment {
				return nil
			}
		}
	}
	// The locked caller controls traversal and requires a match at every
	// index. Never search for another position or cache a prior decision.
	return func(ctx context.Context, req teardownproof.RetainedRequest) bool {
		if ctx == nil || assignmentReviewExpired(ctx) || req.Count != len(pins) || req.Index < 0 || req.Index >= len(pins) {
			return false
		}
		pin := pins[req.Index]
		if pin.plan != req.PlanSHA256 || pin.receipt != req.ReceiptSHA256 || !pin.export.Scope.matchesInstallation(req.Installation) {
			return false
		}
		review, approvals, enrollment, rows, err := read(ctx, req.Index)
		return err == nil && pin.export.matchesRetainedExport(ctx, req.Installation, enrollment, pin.successor, review, approvals, rows)
	}
}
