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
	// A qualified request can outlive its opening authority during witness reads.
	issuerLive func(*qualifiedSelectorFile) bool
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
	return &pairedAnchorFile{pairedPrivateFile: file, pins: a}, nil
}

// openIssuerAnchor borrows the separately pinned selector until the caller
// closes the returned anchor. The issuer supplies the path and the custody
// transport. Neither the request nor the anchor can select the trust key.
func (s *qualifiedSelectorFile) openIssuerAnchor(ctx context.Context, path string, fetch func(context.Context, [32]byte) (pairedCustodyProof, []byte, error)) (*pairedAnchorFile, teardownReviewSource, error) {
	if s == nil || !s.intact() || !s.selector.valid() {
		return nil, nil, ErrConflict
	}
	pins := s.selector
	authority := pairedCustodyAuthority{Key: pins.Key, Installation: pins.Installation, Challenge: pins.Challenge, Fetch: fetch}
	anchor, err := authority.openCurrentAnchor(ctx, path)
	if err != nil {
		return nil, nil, ErrConflict
	}
	live := func(step context.Context) bool {
		return s.intact() && anchor.intact() && pairedCustodyLive(ctx) && pairedCustodyLive(step) &&
			teardownExportLive(step, anchor.pins.Expected.IssuedAt, anchor.pins.Expected.ExpiresAt, time.Now().Unix())
	}
	if !pins.matches(anchor.pins) || !live(ctx) {
		anchor.close()
		return nil, nil, ErrConflict
	}
	anchor.issuerLive = func(held *qualifiedSelectorFile) bool { return held == s && pairedCustodyLive(ctx) }
	refresh := authority.source(anchor.pins)
	source := func(step context.Context) (teardownReviewScope, error) {
		if !live(step) {
			return teardownReviewScope{}, ErrConflict
		}
		scope, err := refresh(step)
		if err != nil || !live(step) {
			return teardownReviewScope{}, ErrConflict
		}
		return scope, nil
	}
	return anchor, source, nil
}

func (a pairedCustodyAuthority) openCurrentAnchor(ctx context.Context, path string) (*pairedAnchorFile, error) {
	proof, err := a.refresh(ctx)
	if err != nil {
		return nil, ErrConflict
	}
	anchor, err := openPairedAnchor(ctx, path, proof.Anchor)
	if err != nil {
		return nil, ErrConflict
	}
	if !proof.matches(anchor.pins, a.Key) || !anchor.intact() || !pairedCustodyLive(ctx) {
		anchor.close()
		return nil, ErrConflict
	}
	return anchor, nil
}

// A challenge owns one file set. The issuer opens the private record before
// recovering the reviewer and retains it through the final witness reply.
// Neither the paths nor the locked review pin come from the requester.
type pairedChallengeFiles struct {
	// Borrowed from the qualified issuer for the whole response.
	selector *qualifiedSelectorFile
	record   *pairedRecordFile
	source   pairedCustodyFiles
	anchor   *pairedAnchorFile
	pair     *pairedCustodyRead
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
	if f.anchor.issuerLive != nil && !f.anchor.issuerLive(f.selector) {
		return false
	}
	if f.selector != nil && (f.anchor.issuerLive == nil || !f.selector.intact() || !f.selector.selector.matches(a)) {
		return false
	}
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

func (f *pairedChallengeFiles) enrollment() (teardownEnrollmentPin, bool) {
	if f == nil || f.selector == nil || !f.bound() {
		return teardownEnrollmentPin{}, false
	}
	return f.selector.selector.Enrollment, true
}

type qualifiedChallengeCustody interface {
	pairedChallengeCustody
	enrollment() (teardownEnrollmentPin, bool)
}

func (f *pairedChallengeFiles) qualified() bool { return f != nil && f.selector != nil }

type pairedChallengeCustody interface {
	qualified() bool
	read(context.Context) ([32]byte, error)
	intact(pairedRevalidation, [32]byte) bool
}

func (r pairedRevalidation) answerHeldPlan(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan teardownproof.PairedPlan, files pairedChallengeCustody) (teardownproof.PairedRevalidation, []byte, error) {
	return r.answerHeldObservation(ctx, issuer, reader, authority, source, key, sign, nonce, plan, files, nil, false)
}

// Keep the qualified domain mandatory even for an empty review. The issuer
// rechecks the enrollment and client against its pinned SQL snapshot.
func (r pairedRevalidation) answerHeldQualifiedPlan(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan teardownproof.PairedPlan, files qualifiedChallengeCustody, client teardownproof.QualifiedClient) (teardownproof.PairedRevalidation, []byte, error) {
	return r.answerHeldQualified(ctx, issuer, reader, authority, source, key, sign, nonce, plan, files, client, false)
}

// The supervisor selects this comparison independently of the request.
// Keep the original enrollment and all custody files pinned until return.
func (r pairedRevalidation) answerHeldQualifiedPreApply(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan teardownproof.PairedPlan, files qualifiedChallengeCustody, client teardownproof.QualifiedClient) (teardownproof.PairedRevalidation, []byte, error) {
	return r.answerHeldQualified(ctx, issuer, reader, authority, source, key, sign, nonce, plan, files, client, true)
}

func (r pairedRevalidation) answerHeldQualified(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan teardownproof.PairedPlan, files qualifiedChallengeCustody, client teardownproof.QualifiedClient, preApply bool) (teardownproof.PairedRevalidation, []byte, error) {
	if files == nil || !client.Valid() {
		return teardownproof.PairedRevalidation{}, nil, ErrConflict
	}
	pin, ok := files.enrollment()
	if !ok || pin.InstallPlanSHA256 != r.pins.Scope.InstallPlanSHA256 {
		return teardownproof.PairedRevalidation{}, nil, ErrConflict
	}
	return r.answerHeldObservation(ctx, issuer, reader, authority, source, key, sign, nonce, plan, files, &qualifiedPlanReview{pin: pin, client: client}, preApply)
}

// The last witness call can block after the fourth read. Check the original
// file identities and the signed window again before releasing any signature.
func (r pairedRevalidation) answerHeldObservation(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan teardownproof.PairedPlan, files pairedChallengeCustody, qualified *qualifiedPlanReview, preApply bool) (teardownproof.PairedRevalidation, []byte, error) {
	var zero teardownproof.PairedRevalidation
	if files == nil || ctx == nil || sign == nil || files.qualified() != (qualified != nil) {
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
	got, sig, err := r.answerObservation(ctx, issuer, reader, authority, source, key, guarded, nonce, &plan, files.read, qualified, preApply)
	if err != nil || got != r.expected || !live(ctx) {
		return zero, nil, ErrConflict
	}
	return got, sig, nil
}
