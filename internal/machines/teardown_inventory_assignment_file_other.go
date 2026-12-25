//go:build !unix

package machines

import (
	"context"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

func (r teardownRevalidation) answerHeldPlan(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan teardownproof.AssignmentPlan, path string, pin [32]byte) (teardownproof.Revalidation, []byte, error) {
	return teardownproof.Revalidation{}, nil, ErrConflict
}

func (a assignmentIssuerAnchor) answerReopenedPlan(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, sign teardownReviewSigner, nonce [32]byte, plan teardownproof.AssignmentPlan, issuerPath, planPath string) (teardownproof.Revalidation, []byte, error) {
	return teardownproof.Revalidation{}, nil, ErrConflict
}

type assignmentAnchorFile struct{ assignmentIssuerAnchor }

func openAssignmentAnchor(context.Context, string, [32]byte) (*assignmentAnchorFile, error) {
	return nil, ErrConflict
}
func (*assignmentAnchorFile) close() {}

func (r teardownRevalidation) publishAssignmentIssuer(context.Context, teardownproof.AssignmentPlan, assignmentIssuerPaths) ([32]byte, error) {
	return [32]byte{}, ErrConflict
}

func (f *assignmentAnchorFile) answerReopened(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, sign teardownReviewSigner, nonce [32]byte, plan teardownproof.AssignmentPlan, issuerPath, planPath string, preApply bool) (teardownproof.Revalidation, []byte, error) {
	return teardownproof.Revalidation{}, nil, ErrConflict
}
