package nodeteardown

import (
	"crypto/sha256"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// A mixed review covers one installation. The locked paired walk verifies
// snapshot and fork journals, then checks every remaining ordinary owner
// against the independent assignment checkpoint. The caller verifies the
// original DATA identity with pairedInstallationMatches under that lock.
// Return only a commitment for custody, never a request or apply authority.
func (r pairedInventoryReview) mixedAssignmentEvidence(candidate Plan, original teardownproof.Installation) (ordinaryAssignmentEvidence, error) {
	j, cp := candidate.Install, candidate.CP
	if !r.paired || r.pairedAuthority != (teardownproof.PairedRevalidation{}) || r.checkpointSHA256 == "" ||
		j.Shape != ShapeComplete || original.PlanDigest != j.PlanDigest || original.PlanFile != j.InstallPlanFileSHA256 ||
		original.Intent != j.IntentSHA256 || original.Complete != j.CompleteSHA256 ||
		cp.NodeID != original.NodeID || cp.Enrollment != EnrollmentEnrolled || cp.Binding != BindingDecisionRecord ||
		cp.Use != UseLabDrill || cp.Verification != VerificationCPUnverified || !hexDigest.MatchString(cp.DecisionSHA256) ||
		r.preview.OldGeneration.SHA256() != r.assignmentAuthority.GenerationSHA256 ||
		r.preview.QualificationReceiptSHA256 != r.assignmentAuthority.QualificationReceiptSHA256 || !r.matchesPlan(candidate) {
		return ordinaryAssignmentEvidence{}, errInventoryPreview
	}
	raw, err := Encode(candidate)
	if err != nil {
		return ordinaryAssignmentEvidence{}, errInventoryPreview
	}
	return r.bindAssignmentPlan(sha256.Sum256(raw), original)
}
