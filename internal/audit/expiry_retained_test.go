package audit

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// The first two events are absent from this hypothetical second review.
// The actor lookup is unavailable. Event three was 390 days old when the
// account disappeared, so its original clock reaches expiry ten days later.
func TestReviewExpiryBoundaryRetained(t *testing.T) {
	deleted := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	now := deleted.AddDate(0, 0, 10)
	cutoff := deleted.AddDate(0, 0, -390)
	rows := chain(5)
	old, next := fixtureKey(2), fixtureKey(3)
	id, pin := checkpointBytes(1), [32]byte(old.Public().(ed25519.PublicKey))
	var history []SignedCheckpoint
	for i, at := range []time.Time{cutoff.AddDate(0, 0, -12), cutoff.AddDate(0, 0, -11), cutoff, cutoff.Add(time.Microsecond), cutoff.Add(-time.Hour)} {
		r := &rows[i]
		r.ActorID = strings.Repeat("a", 32)
		r.OccurredAt = at
		if i > 0 {
			r.PrevHash = rows[i-1].RowHash
		}
		r.RowHash = Hash(*r, r.PrevHash)
		c := SignedCheckpoint{Seq: r.Seq, RowHash: [32]byte(r.RowHash), CreatedMicros: deleted.UnixMicro() - 6 + r.Seq, MACKeyID: checkpointBytes(4)}
		if r.Seq == 2 {
			c.NextPublicKey = [32]byte(next.Public().(ed25519.PublicKey))
			c.NextKeyID = sha256.Sum256(c.NextPublicKey[:])
		}
		if r.Seq <= 2 {
			signFixture(&c, old)
		} else {
			signFixture(&c, next)
		}
		history = append(history, c)
	}
	suffix := rows[2:]
	review := func(cs []SignedCheckpoint, input []Row, checked time.Time, previous, boundary int64) (ExpiryReview, error) {
		return ReviewRetainedExpiryBoundary(t.Context(), id, pin, cs, checked, previous, boundary, func(yield func(Row, error) bool) {
			for _, r := range input {
				if !yield(r, nil) {
					return
				}
			}
		})
	}
	for _, tc := range []struct {
		at                                          time.Time
		boundary, expired, prefix, younger, overdue int64
	}{
		{deleted, 3, 0, 0, 1, 0},
		{now.Add(-time.Microsecond), 3, 1, 0, 1, 1},
		{now, 2, 2, 1, 0, 2},
		{now, 3, 2, 1, 0, 1},
		{now, 4, 2, 1, 1, 1},
		{now, 5, 2, 1, 1, 0},
		{now.Add(time.Microsecond), 5, 3, 3, 0, 0},
	} {
		got, err := review(history, suffix, tc.at, 2, tc.boundary)
		if err != nil || got.PreviousBoundary != 2 || got.Boundary != tc.boundary || got.Events != 3 ||
			got.Expired != tc.expired || got.ExpiredPrefix != tc.prefix || got.BlockedExpired != tc.expired-tc.prefix ||
			got.WouldRemoveYounger != tc.younger || got.WouldKeepExpired != tc.overdue || got.Future != 0 ||
			got.DeletionAuthorized || got.HoldStatus != "unknown" {
			t.Fatalf("case %+v: %+v %v", tc, got, err)
		}
	}
	empty, err := review(history, nil, now, 5, 5)
	if err != nil || empty.Events != 0 || empty.WouldRemoveYounger != 0 || empty.WouldKeepExpired != 0 || empty.DeletionAuthorized {
		t.Fatal(empty, err)
	}
	reject := func(cs []SignedCheckpoint, input []Row, previous, boundary int64, want error) {
		t.Helper()
		got, err := review(cs, input, now, previous, boundary)
		if got != (ExpiryReview{}) || err == nil || (want != nil && !errors.Is(err, want)) {
			t.Fatalf("retained after %d, cut at %d: %+v %v", previous, boundary, got, err)
		}
	}
	reject(history, rows, 0, 3, nil)
	reject(history, suffix, 2, 1, nil)
	reject(history, suffix[1:], 2, 3, ErrBrokenChain)
	reject(history, suffix[:2], 2, 3, ErrBrokenChain)
	reject(history[:4], suffix, 2, 3, ErrBrokenChain)
	reject(slices.Delete(slices.Clone(history), 2, 3), suffix, 2, 3, ErrCheckpointMismatch)
	reject(history[1:], rows[1:], 1, 3, ErrCheckpointMismatch)
	bad := slices.Clone(history)
	bad[1].RowHash[0] ^= 1
	signFixture(&bad[1], old)
	reject(bad, suffix, 2, 3, ErrBrokenChain)
	bad = slices.Clone(history)
	bad[0].Signature[0] ^= 1
	reject(bad, suffix, 2, 3, ErrCheckpointSignature)
	badRows := slices.Clone(suffix)
	badRows[0].OccurredAt = cutoff.Add(time.Nanosecond)
	reject(history, badRows, 2, 3, ErrBrokenChain)
}
