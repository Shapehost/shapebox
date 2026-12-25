package machines

import (
	"context"
	"slices"
	"time"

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

func retainedDisclosureReviewer(pins []retainedDisclosurePin, read retainedDisclosureSource, custody retainedDisclosureCustody) teardownproof.RetainedDisclosureCheck {
	if len(pins) == 0 || len(pins) > 32 || read == nil {
		return nil
	}
	pins = slices.Clone(pins)
	digest, err := retainedDisclosureDigest(pins, custody.key)
	if err != nil || custody.fetch == nil {
		return nil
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
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if !custody.current(ctx, digest) {
			return false
		}
		review, approvals, enrollment, rows, err := read(ctx, req.Index)
		return err == nil && pin.export.matchesRetainedExport(ctx, req.Installation, enrollment, pin.successor, review, approvals, rows) && custody.current(ctx, digest)
	}
}
