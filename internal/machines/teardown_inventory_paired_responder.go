//go:build unix

package machines

import (
	"context"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// The digest comes from a separate issuer-controlled source. An anchor
// carries no paths, credentials or signing material. Keep this descriptor
// through the last witness comparison, just like the other three files.
type pairedAnchorFile struct {
	*pairedPrivateFile
	pins pairedIssuerAnchor
}

func openPairedAnchor(ctx context.Context, path string, pin [32]byte) (*pairedAnchorFile, error) {
	if ctx == nil || assignmentReviewExpired(ctx) || pin == [32]byte{} {
		return nil, ErrConflict
	}
	file, err := openPairedPrivate(ctx, path, int64(len(pairedIssuerAnchorDomain))+1, maxPairedIssuerAnchorSize)
	if err != nil {
		return nil, ErrConflict
	}
	raw := make([]byte, file.record.size)
	if n, err := file.file.ReadAt(raw, 0); err != nil || n != len(raw) {
		file.close()
		return nil, ErrConflict
	}
	a, err := decodePairedIssuerAnchor(raw, pin)
	if err != nil || !file.intact() || !teardownExportLive(ctx, a.Expected.IssuedAt, a.Expected.ExpiresAt, time.Now().Unix()) {
		file.close()
		return nil, ErrConflict
	}
	return &pairedAnchorFile{file, a}, nil
}

// A challenge owns one file set. The issuer opens the private record before
// recovering the reviewer and retains it through the final witness reply.
// Neither the paths nor the locked review pin come from the requester.
type pairedChallengeFiles struct {
	record *pairedRecordFile
	source pairedCustodyFiles
	anchor *pairedAnchorFile
	pair   *pairedCustodyRead
}

func (f *pairedChallengeFiles) read(ctx context.Context) ([32]byte, error) {
	if !f.bound() {
		return [32]byte{}, ErrConflict
	}
	return f.record.checkedCommitment(ctx, f.source.Observation, func(ctx context.Context) ([32]byte, error) {
		if f.pair == nil {
			opened, err := f.source.open(ctx)
			if err != nil {
				return [32]byte{}, ErrConflict
			}
			f.pair = opened
		}
		return f.pair.commitmentFor(ctx, f.anchor.pins.LockedReview)
	})
}

func (f *pairedChallengeFiles) bound() bool {
	if f == nil || f.anchor == nil || f.record == nil || !f.anchor.intact() {
		return false
	}
	a := f.anchor.pins
	return f.record.expected == a.Expected && f.record.pin == a.RecordPin && f.source.Pin == a.ReferencePin && f.source.Observation == a.Expected
}

func (f *pairedChallengeFiles) intact(r pairedRevalidation, key [32]byte) bool {
	return f.bound() && f.anchor.pins.Pins == r.pins && f.anchor.pins.Witness == r.witness && f.anchor.pins.ResponseKey == key && f.record.expected == r.expected && f.pair != nil && f.record.intact() && f.pair.reference.intact() && f.pair.envelope.intact()
}

func (f *pairedChallengeFiles) close() {
	if f.pair != nil {
		f.pair.close()
	}
	if f.record != nil {
		f.record.close()
	}
}

type pairedChallengeCustody interface {
	read(context.Context) ([32]byte, error)
	intact(pairedRevalidation, [32]byte) bool
}

func (r pairedRevalidation) answerHeldPlan(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan teardownproof.PairedPlan, files pairedChallengeCustody) (teardownproof.PairedRevalidation, []byte, error) {
	return r.answerHeldObservation(ctx, issuer, reader, authority, source, key, sign, nonce, plan, files, nil)
}

// Keep the qualified domain mandatory even for an empty review. The issuer
// rechecks the enrollment and client against its pinned SQL snapshot.
func (r pairedRevalidation) answerHeldQualifiedPlan(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan teardownproof.PairedPlan, files pairedChallengeCustody, review qualifiedPlanReview) (teardownproof.PairedRevalidation, []byte, error) {
	if !review.client.Valid() || review.pin.InstallPlanSHA256 != r.pins.Scope.InstallPlanSHA256 {
		return teardownproof.PairedRevalidation{}, nil, ErrConflict
	}
	return r.answerHeldObservation(ctx, issuer, reader, authority, source, key, sign, nonce, plan, files, &review)
}

// The last witness call can block after the fourth read. Check the original
// file identities and the signed window again before releasing any signature.
func (r pairedRevalidation) answerHeldObservation(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan teardownproof.PairedPlan, files pairedChallengeCustody, qualified *qualifiedPlanReview) (teardownproof.PairedRevalidation, []byte, error) {
	var zero teardownproof.PairedRevalidation
	if files == nil || ctx == nil || sign == nil {
		return zero, nil, ErrConflict
	}
	// The sixth witness reply follows the last pre-sign custody read.
	// A replacement in that interval must never reach the external signer.
	live := func(ctx context.Context) bool {
		return files.intact(r, key) && teardownExportLive(ctx, r.expected.IssuedAt, r.expected.ExpiresAt, time.Now().Unix())
	}
	guarded := func(ctx context.Context, message []byte) ([]byte, error) {
		if !live(ctx) {
			return nil, ErrConflict
		}
		return sign(ctx, message)
	}
	got, sig, err := r.answerObservation(ctx, issuer, reader, authority, source, key, guarded, nonce, &plan, files.read, qualified)
	if err != nil || got != r.expected || !live(ctx) {
		return zero, nil, ErrConflict
	}
	return got, sig, nil
}
