package machines

import (
	"crypto/sha256"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Provision independently from the original completed handoff and approved
// plan. Neither a request nor either retained file may select these values.
type assignmentIssuerAnchor struct {
	Pins                     teardownExportPins
	Expected                 teardownproof.Revalidation
	Witness, ResponseKey     [32]byte
	RecordSHA256, PlanSHA256 [32]byte
}

// The signed approvals cover the predecessor. Only the export event may
// separate it from the witnessed successor, leaving the projection intact.
func (a assignmentIssuerAnchor) binds(review teardownAssignmentReview, approvals [2][]byte, plan teardownproof.AssignmentPlan) bool {
	p, next := a.Pins, a.Expected.Successor
	if !a.validScope() || review.head.Anchor != p.Tip || review.head.AssignmentsSHA256 != next.AssignmentsSHA256 ||
		a.ResponseKey != plan.ResponseKey || sha256.Sum256(review.inventory.Signature) != plan.Signature {
		return false
	}
	install := p.Scope.Installation
	if plan.PlanFile != install.PlanFile || plan.Intent != install.Intent || plan.Complete != install.Complete || plan.DataIdentity != install.DataIdentity {
		return false
	}
	raw, err := a.Expected.EncodeAssignmentRecord(plan)
	if err != nil || sha256.Sum256(raw) != a.PlanSHA256 {
		return false
	}
	checked, err := p.verify(review, approvals)
	return err == nil && checked.observation(next) == a.Expected
}

func (r teardownRevalidation) retainAssignmentIssuer(plan teardownproof.AssignmentPlan) ([]byte, assignmentIssuerAnchor, error) {
	record, err := r.expected.EncodeAssignmentRecord(plan)
	if err != nil {
		return nil, assignmentIssuerAnchor{}, ErrConflict
	}
	a := assignmentIssuerAnchor{Pins: r.pins, Expected: r.expected, Witness: r.witness, ResponseKey: plan.ResponseKey, PlanSHA256: sha256.Sum256(record)}
	if !a.binds(r.candidate, r.approvals, plan) {
		return nil, assignmentIssuerAnchor{}, ErrConflict
	}
	raw, pin, err := encodeAssignmentIssuerRecord(r.candidate.inventory, r.approvals)
	if err != nil {
		return nil, assignmentIssuerAnchor{}, ErrConflict
	}
	a.RecordSHA256 = pin
	return raw, a, nil
}

// Private, independently provisioned paths. Each file has its own directory.
type assignmentIssuerPaths struct{ Issuer, Plan, Anchor string }
