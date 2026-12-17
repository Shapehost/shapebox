//go:build unix

package machines

import (
	"context"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// A challenge owns one file set. The issuer opens the private record before
// recovering the reviewer and retains it through the final witness reply.
// Neither the paths nor the locked review pin come from the requester.
type pairedChallengeFiles struct {
	record       *pairedRecordFile
	source       pairedCustodyFiles
	lockedReview [32]byte
	pair         *pairedCustodyRead
}

func (f *pairedChallengeFiles) read(ctx context.Context) ([32]byte, error) {
	if f == nil || f.record == nil || f.record.expected != f.source.Observation || f.lockedReview == [32]byte{} {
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
		return f.pair.commitmentFor(ctx, f.lockedReview)
	})
}

func (f *pairedChallengeFiles) intact(expected teardownproof.PairedRevalidation) bool {
	return f != nil && f.record != nil && f.record.expected == expected && f.pair != nil && f.record.intact() && f.pair.reference.intact() && f.pair.envelope.intact()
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
	intact(teardownproof.PairedRevalidation) bool
}

// The last witness call can block after the fourth read. Check the original
// file identities and the signed window again before releasing any signature.
func (r pairedRevalidation) answerHeldPlan(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan teardownproof.PairedPlan, files pairedChallengeCustody) (teardownproof.PairedRevalidation, []byte, error) {
	var zero teardownproof.PairedRevalidation
	if files == nil || ctx == nil || sign == nil {
		return zero, nil, ErrConflict
	}
	// The sixth witness reply follows the last pre-sign custody read.
	// A replacement in that interval must never reach the external signer.
	live := func(ctx context.Context) bool {
		return files.intact(r.expected) && teardownExportLive(ctx, r.expected.IssuedAt, r.expected.ExpiresAt, time.Now().Unix())
	}
	guarded := func(ctx context.Context, message []byte) ([]byte, error) {
		if !live(ctx) {
			return nil, ErrConflict
		}
		return sign(ctx, message)
	}
	got, sig, err := r.answerPlan(ctx, issuer, reader, authority, source, key, guarded, nonce, plan, files.read)
	if err != nil || got != r.expected || !live(ctx) {
		return zero, nil, ErrConflict
	}
	return got, sig, nil
}
