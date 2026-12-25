package machines

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Compare the exact final row of an already verified full chain. An extra
// event makes the export unusable for this comparison even if unrelated.
func (a *approvedTeardownExport) matches(history []audit.Row) bool {
	p := a.pins
	if len(history) == 0 || int64(len(history)) != p.Tip.Seq+1 {
		return false
	}
	r := history[len(history)-1]
	// A user disclosure has either the authenticated session attribution
	// recorded by the HTTP layer or the private review's empty context.
	session := r.AuthnMethod == string(audit.AuthnSession) && commandID.MatchString(r.AuthSessionID)
	offline := r.AuthnMethod == string(audit.AuthnNone) && r.AuthSessionID == ""
	if len(r.NodeCertFingerprint) != 0 || (!session && !offline) {
		return false
	}
	// All keys and values are restricted ASCII, so map key order matches JCS.
	actual, err := audit.CanonicalJSON(r.Details)
	if err != nil {
		return false
	}
	details, err := json.Marshal(map[string]string{
		"second_admin_id": p.SecondAdmin, "install_plan_sha256": p.Scope.InstallPlanSHA256,
		"inventory_sha256": a.inventory, "approval_sha256": a.approval,
	})
	return err == nil && r.Seq == p.Tip.Seq+1 && bytes.Equal(r.PrevHash, p.Tip.Hash[:]) &&
		r.OccurredAt.Unix() >= a.issued && r.OccurredAt.Unix() < a.expires &&
		r.Action == "node.inventory.export" && r.Outcome == "succeeded" && r.ReasonCode == "" &&
		r.ActorKind == "user" && r.ActorID == p.Scope.Actor && r.PlatformAdmin && r.ProjectID == "" &&
		r.TargetKind == "node" && r.TargetID == p.Scope.NodeID && r.OperationID == p.Scope.Challenge && bytes.Equal(actual, details)
}

// Private post-commit comparison for ordinary and mixed histories. Use
// the dedicated reader and an independent witness pinned at the approved
// predecessor. This neither releases another copy nor grants authority.
func (s *Store) reviewTeardownExportSuccessor(ctx context.Context, authority teardownAssignmentAuthority, p teardownExportPins, review teardownAssignmentReview, approvals [2][]byte, source teardownReviewSource) (verifiedAssignmentHead, error) {
	var zero verifiedAssignmentHead
	if ctx == nil || source == nil || assignmentReviewExpired(ctx) || review.head == zero || !authority.validForRead() || authority.Retained != p.Tip {
		return zero, ErrConflict
	}
	witness := [32]byte(authority.Witness)
	if witness == p.Scope.Key || witness == p.Keys[0] || witness == p.Keys[1] {
		return zero, ErrConflict
	}
	approved, err := p.verify(review, approvals)
	if err != nil {
		return zero, err
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(approved.expires, 0))
	defer cancel()
	live := func(ctx context.Context) bool {
		return teardownExportLive(ctx, approved.issued, approved.expires, time.Now().Unix())
	}
	if !live(ctx) {
		return zero, ErrConflict
	}
	refresh := func(ctx context.Context) error {
		scope, err := source(ctx)
		if err != nil || scope != p.Scope || !live(ctx) {
			return ErrConflict
		}
		return nil
	}
	head, err := s.readTeardownAssignmentsWithRefresh(ctx, p.Scope.Actor, p.Scope.Schema, authority, refresh, approved)
	if err != nil {
		return zero, err
	}
	if !live(ctx) || head.Anchor.Seq != p.Tip.Seq+1 || head.AssignmentsSHA256 != review.head.AssignmentsSHA256 {
		return zero, ErrConflict
	}
	return head, nil
}

// matchesRetainedExport compares one historical disclosure only. The caller
// independently supplies the original approval pins, locked installation,
// enrollment digest and authenticated successor. Never derive the successor
// from the supplied rows or trim a later chain to make it fit. This checks
// neither current administrator privileges nor present workload history.
// A match is not a live revalidation or permission to apply a plan.
func (p teardownExportPins) matchesRetainedExport(ctx context.Context, local teardownproof.Installation, enrollment [32]byte, successor teardownAssignmentAnchor, review teardownAssignmentReview, approvals [2][]byte, history []audit.Row) bool {
	if ctx == nil || assignmentReviewExpired(ctx) || !p.valid() ||
		!p.Scope.matchesInstallation(local) || enrollment != p.Scope.Installation.Enrollment ||
		int64(len(history)) != p.Tip.Seq+1 || successor.Hash == [32]byte{} {
		return false
	}
	expected := p.Tip
	expected.Seq++
	expected.Hash = successor.Hash
	if successor != expected {
		return false
	}
	approved, err := p.verify(review, approvals)
	if err != nil {
		return false
	}
	chain := audit.NewVerifier(1)
	for _, row := range history {
		if assignmentReviewExpired(ctx) {
			return false
		}
		chain.Add(row)
		if chain.Failed() {
			return false
		}
	}
	return chain.Finish(successor.Seq, successor.Hash[:]).Failure == nil && approved.matches(history) && !assignmentReviewExpired(ctx)
}
