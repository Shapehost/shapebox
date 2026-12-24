//go:build unix

package machines

import (
	"context"
	"path/filepath"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// answerHeldPlan verifies an ordinary or mixed request against the issuer's
// private record. The issuer supplies path and pin independently of the
// request, along with the already verified export and approvals in r.
// A record alone cannot recreate a review or authorize teardown.
func (r teardownRevalidation) answerHeldPlan(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan teardownproof.AssignmentPlan, path string, pin [32]byte) (teardownproof.Revalidation, []byte, error) {
	var zero teardownproof.Revalidation
	live := func(step context.Context) bool {
		return teardownExportLive(step, r.expected.IssuedAt, r.expected.ExpiresAt, time.Now().Unix())
	}
	if ctx == nil || sign == nil || pin == [32]byte{} || !live(ctx) {
		return zero, nil, ErrConflict
	}
	const size = teardownproof.AssignmentRecordBytes
	file, err := openPairedPrivate(ctx, path, int64(size), int64(size))
	if err != nil {
		return zero, nil, ErrConflict
	}
	defer file.close()

	custody := func(step context.Context) ([32]byte, error) {
		var raw [size]byte
		if !live(step) || !file.intact() {
			return [32]byte{}, ErrConflict
		}
		if n, err := file.file.ReadAt(raw[:], 0); err != nil || n != size {
			return [32]byte{}, ErrConflict
		}
		retained, err := r.expected.DecodeAssignmentRecord(raw[:], pin)
		if err != nil || retained != plan {
			return [32]byte{}, ErrConflict
		}
		commitment, err := r.expected.PlanCommitment(retained)
		resolved, resolveErr := filepath.EvalSymlinks(path)
		if err != nil || resolveErr != nil || resolved != path || !file.intact() || !live(step) {
			return [32]byte{}, ErrConflict
		}
		return commitment, nil
	}

	// A witness can block after the last custody read on either side of
	// signing. Recheck the same descriptors before signing and disclosure.
	guarded := func(step context.Context, message []byte) ([]byte, error) {
		if _, err := custody(step); err != nil {
			return nil, ErrConflict
		}
		return sign(step, message)
	}
	got, sig, err := r.answerPlan(ctx, issuer, reader, authority, source, key, guarded, nonce, plan, custody)
	if err != nil || got != r.expected {
		return zero, nil, ErrConflict
	}
	if _, err := custody(ctx); err != nil {
		return zero, nil, ErrConflict
	}
	return got, sig, nil
}
