package audit

import (
	"context"
	"crypto/ed25519"
	"errors"
	"math"
	"testing"
)

// A nil DB makes an accidental query before checking the signed range fail.
func TestReviewDatabaseRetainedExpiryBoundaryRefusesBeforeQuery(t *testing.T) {
	key := fixtureKey(2)
	pin := [32]byte(key.Public().(ed25519.PublicKey))
	signed := func(seq int64) SignedCheckpoint {
		c := SignedCheckpoint{Seq: seq, RowHash: checkpointBytes(9), CreatedMicros: 10, MACKeyID: checkpointBytes(4)}
		signFixture(&c, key)
		return c
	}
	first, previous, head := signed(1), signed(3), signed(5)
	history := []SignedCheckpoint{first, previous, head}
	refuse := func(ctx context.Context, cs []SignedCheckpoint, prior, cut int64, want error) {
		t.Helper()
		got, err := ReviewDatabaseRetainedExpiryBoundary(ctx, nil, checkpointBytes(1), pin, cs, prior, cut)
		if got != (ExpiryReview{}) || err == nil || want != nil && !errors.Is(err, want) {
			t.Fatalf("after %d through %d: %+v %v", prior, cut, got, err)
		}
	}
	ctx := t.Context()
	refuse(ctx, history, 0, 3, nil)
	refuse(ctx, history, -1, 3, nil)
	refuse(ctx, history, 3, 1, nil)
	refuse(ctx, history, 2, 3, ErrCheckpointMismatch)
	refuse(ctx, history, 3, 4, ErrCheckpointMismatch)
	refuse(ctx, history, 3, 6, ErrCheckpointMismatch)
	refuse(ctx, []SignedCheckpoint{signed(math.MaxInt64)}, math.MaxInt64, math.MaxInt64, nil)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	refuse(canceled, history, 3, 5, context.Canceled)
	for i := range history {
		history[i].Signature[0] ^= 1
		refuse(ctx, history, 3, 5, ErrCheckpointSignature)
		history[i].Signature[0] ^= 1
	}
}

func TestExpiryRetainedHeadUsesAbsoluteSequence(t *testing.T) {
	scan := retentionScan{previousBoundary: 10, boundary: 12, expiredThroughBoundary: 1}
	report := RetentionReport{Events: 3, Expired: 2}
	got, err := scan.expiry(report, CheckpointReview{LastSignedSeq: 13})
	if err != nil || got.WouldRemoveYounger != 1 || got.WouldKeepExpired != 1 {
		t.Fatal(got, err)
	}
	for _, coverage := range []CheckpointReview{{LastSignedSeq: 3}, {LastSignedSeq: 12, UnsignedEvents: 1}} {
		got, err = scan.expiry(report, coverage)
		var failure *CheckpointError
		if got != (ExpiryReview{}) || !errors.Is(err, ErrCheckpointMismatch) || !errors.As(err, &failure) || failure.Seq != 13 {
			t.Fatal(got, err)
		}
	}
}
