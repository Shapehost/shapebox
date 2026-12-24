//go:build unix

package machines

import (
	"context"
	"crypto/sha256"
	"path/filepath"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// answerHeldPlan verifies an ordinary or mixed request against the issuer's
// private record. The issuer supplies path and pin independently of the
// request, along with the already verified export and approvals in r.
// A record alone cannot recreate a review or authorize teardown.
func (r teardownRevalidation) answerHeldPlan(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan teardownproof.AssignmentPlan, path string, pin [32]byte) (teardownproof.Revalidation, []byte, error) {
	return r.answerWithRecords(ctx, issuer, reader, authority, source, key, sign, nonce, plan, path, pin, nil)
}

func (r teardownRevalidation) answerWithRecords(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan teardownproof.AssignmentPlan, path string, pin [32]byte, issuerIntact func() bool) (teardownproof.Revalidation, []byte, error) {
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
		if err != nil || resolveErr != nil || resolved != path || (issuerIntact != nil && !issuerIntact()) || !file.intact() || !live(step) {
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

// Reconstruct the private inputs for one challenge. The only output is
// the result of a fresh witnessed comparison. Never repeat the export.
func (a assignmentIssuerAnchor) answerReopenedPlan(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, sign teardownReviewSigner, nonce [32]byte, plan teardownproof.AssignmentPlan, issuerPath, planPath string) (teardownproof.Revalidation, []byte, error) {
	var zero teardownproof.Revalidation
	if ctx == nil || sign == nil || nonce == [32]byte{} || a.RecordSHA256 == [32]byte{} ||
		!teardownRequesterMatches(ctx, a.Pins.Scope.Actor) ||
		!teardownExportLive(ctx, a.Expected.IssuedAt, a.Expected.ExpiresAt, time.Now().Unix()) {
		return zero, nil, ErrConflict
	}
	file, err := openPairedPrivate(ctx, issuerPath, int64(assignmentIssuerFixed)+1, int64(maxAssignmentIssuerSize))
	if err != nil {
		return zero, nil, ErrConflict
	}
	defer file.close()
	raw := make([]byte, file.record.size)
	defer clear(raw)
	// The signer and witness can both block. Recheck the named path and
	// the bytes of the original descriptor alongside each plan comparison.
	issuerIntact := func() bool {
		resolved, err := filepath.EvalSymlinks(issuerPath)
		if err != nil || resolved != issuerPath || !file.intact() {
			return false
		}
		n, err := file.file.ReadAt(raw, 0)
		return err == nil && n == len(raw) && sha256.Sum256(raw) == a.RecordSHA256 && file.intact()
	}
	if !issuerIntact() {
		return zero, nil, ErrConflict
	}
	inventory, approvals, err := decodeAssignmentIssuerRecord(raw, a.RecordSHA256)
	if err != nil {
		return zero, nil, ErrConflict
	}
	candidate := teardownAssignmentReview{inventory: inventory, head: verifiedAssignmentHead{Anchor: a.Pins.Tip, AssignmentsSHA256: a.Expected.Successor.AssignmentsSHA256}}
	if !a.binds(candidate, approvals, plan) {
		return zero, nil, ErrConflict
	}
	r := teardownRevalidation{pins: a.Pins, candidate: candidate, approvals: approvals, witness: a.Witness, expected: a.Expected}
	return r.answerWithRecords(ctx, issuer, reader, authority, source, a.ResponseKey, sign, nonce, plan, planPath, a.PlanSHA256, issuerIntact)
}
