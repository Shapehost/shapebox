package audit

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"io"
	"slices"
	"testing"
	"time"
)

func TestReviewExpiryBoundary(t *testing.T) {
	now := time.Date(2025, 3, 1, 0, 0, 0, 0, time.UTC)
	cutoff := time.Date(2024, 1, 26, 0, 0, 0, 0, time.UTC)
	key := fixtureKey(2)
	pin := [32]byte(key.Public().(ed25519.PublicKey))
	rows := chain(5)
	var history []SignedCheckpoint
	for i, at := range []time.Time{cutoff.Add(-time.Hour), cutoff, cutoff.Add(time.Microsecond), cutoff, now.Add(time.Microsecond)} {
		r := &rows[i]
		r.OccurredAt = at
		if i > 0 {
			r.PrevHash = rows[i-1].RowHash
		}
		r.RowHash = Hash(*r, r.PrevHash)
		c := SignedCheckpoint{Seq: r.Seq, RowHash: [32]byte(r.RowHash), CreatedMicros: now.UnixMicro() + r.Seq, MACKeyID: checkpointBytes(4)}
		signFixture(&c, key)
		history = append(history, c)
	}
	check := func(cs []SignedCheckpoint, input []Row, boundary, younger, overdue, future int64, readErr, wantErr error) {
		t.Helper()
		stream := func(yield func(Row, error) bool) {
			for _, row := range input {
				if !yield(row, nil) {
					return
				}
			}
			if readErr != nil {
				yield(Row{}, readErr)
			}
		}
		got, err := ReviewExpiryBoundary(t.Context(), checkpointBytes(1), pin, cs, now, boundary, stream)
		if !errors.Is(err, wantErr) {
			t.Fatalf("got %v, want %v", err, wantErr)
		}
		if wantErr != nil {
			if got != (ExpiryReview{}) {
				t.Fatal("partial report", got)
			}
			return
		}
		if got.Events != int64(len(input)) || got.Boundary != boundary || got.WouldRemoveYounger != younger || got.WouldKeepExpired != overdue || got.Future != future || got.HoldStatus != "unknown" || got.DeletionAuthorized || !got.Cutoff.Equal(cutoff) {
			t.Fatalf("unexpected expiry review %+v", got)
		}
	}
	check(history[:3], rows[:3], 2, 0, 0, 0, nil, nil)
	check(history[:2], rows[:2], 2, 0, 0, 0, nil, nil)
	check(history, rows, 0, 0, 3, 1, nil, nil)
	check(history, rows, 2, 0, 1, 1, nil, nil)
	check(history, rows, 3, 1, 1, 1, nil, nil)
	check(history, rows, 5, 2, 0, 1, nil, nil)
	check(history[2:], rows, 2, 0, 0, 0, nil, ErrCheckpointMismatch)
	check(history[:4], rows, 2, 0, 0, 0, nil, ErrBrokenChain)
	check(history, rows[:4], 2, 0, 0, 0, nil, ErrBrokenChain)
	check(history, rows, 2, 0, 0, 0, io.ErrUnexpectedEOF, io.ErrUnexpectedEOF)
	bad := slices.Clone(history)
	bad[1].Signature[0] ^= 1
	check(bad, rows, 2, 0, 0, 0, nil, ErrCheckpointSignature)
	bad[1].RowHash[0] ^= 1
	signFixture(&bad[1], key)
	check(bad, rows, 2, 0, 0, 0, nil, ErrCheckpointMismatch)
	// Cancellation after the final row must also suppress the report.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stream := func(yield func(Row, error) bool) {
		for _, row := range rows {
			if !yield(row, nil) {
				return
			}
		}
		cancel()
	}
	got, err := ReviewExpiryBoundary(ctx, checkpointBytes(1), pin, history, now, 2, stream)
	if !errors.Is(err, context.Canceled) || got != (ExpiryReview{}) {
		t.Fatal(got, err)
	}

	// Hashing truncates to microseconds. The signed digest still matches.
	rows[1].OccurredAt = cutoff.Add(time.Nanosecond)
	check(history, rows, 2, 0, 0, 0, nil, ErrBrokenChain)
}

func TestReviewExpiryBoundarySparseRotation(t *testing.T) {
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	rows := chain(6)
	for i := range rows {
		r := &rows[i]
		r.OccurredAt = now.AddDate(0, 0, -404+int(r.Seq)) // Row four is exactly 400 days old.
		if i > 0 {
			r.PrevHash = rows[i-1].RowHash
		}
		r.RowHash = Hash(*r, r.PrevHash)
	}
	stream := func(yield func(Row, error) bool) {
		for _, row := range rows {
			if !yield(row, nil) {
				return
			}
		}
	}
	old, next := fixtureKey(2), fixtureKey(3)
	id, pin := checkpointBytes(1), [32]byte(old.Public().(ed25519.PublicKey))
	anchor := func(seq int64, mac byte) SignedCheckpoint {
		row := rows[seq-1]
		return SignedCheckpoint{Seq: seq, RowHash: [32]byte(row.RowHash), CreatedMicros: row.OccurredAt.UnixMicro() + 1, MACKeyID: checkpointBytes(mac)}
	}
	first, cut, head := anchor(2, 4), anchor(4, 5), anchor(6, 5)
	first.NextPublicKey = [32]byte(next.Public().(ed25519.PublicKey))
	first.NextKeyID = sha256.Sum256(first.NextPublicKey[:])
	first.NextMACKeyID = cut.MACKeyID
	signFixture(&first, old)
	signFixture(&cut, next)
	signFixture(&head, next)
	review := func(middle SignedCheckpoint, boundary int64) (ExpiryReview, error) {
		t.Helper()
		raw := checkpointLine(first) + "\n" + checkpointLine(middle) + "\n" + checkpointLine(head) + "\n"
		history, err := ParseCheckpoints([]byte(raw), id)
		if err != nil {
			t.Fatal(err)
		}
		return ReviewExpiryBoundary(t.Context(), id, pin, history, now, boundary, stream)
	}
	got, err := review(cut, 4)
	if err != nil || got.Events != 6 || got.Expired != 4 || got.ExpiredPrefix != 4 || got.Boundary != 4 ||
		got.WouldKeepExpired != 0 || got.WouldRemoveYounger != 0 || got.DeletionAuthorized || got.HoldStatus != "unknown" {
		t.Fatal(got, err)
	}
	refuse := func(middle SignedCheckpoint, boundary int64, want error) {
		t.Helper()
		report, err := review(middle, boundary)
		var failure *CheckpointError
		if report != (ExpiryReview{}) || !errors.Is(err, want) || !errors.As(err, &failure) || failure.Seq != boundary {
			t.Fatalf("boundary %d: report %+v, error %v, want %v", boundary, report, err, want)
		}
	}
	refuse(cut, 3, ErrCheckpointMismatch) // No signature on the proposed cut.
	// A valid head cannot repair a conflicting boundary signed by the correct successor.
	bad := cut
	bad.RowHash[0] ^= 1
	signFixture(&bad, next)
	refuse(bad, 4, ErrCheckpointMismatch)
	bad = cut
	signFixture(&bad, old)
	refuse(bad, 4, ErrCheckpointSignature)
	bad.MACKeyID = first.MACKeyID
	signFixture(&bad, next)
	refuse(bad, 4, ErrCheckpointSignature)
}

func TestReviewDatabaseExpiryBoundaryRefusesBeforeQuery(t *testing.T) {
	key := fixtureKey(2)
	pin := [32]byte(key.Public().(ed25519.PublicKey))
	c := SignedCheckpoint{Seq: 2, RowHash: checkpointBytes(9), CreatedMicros: 10, MACKeyID: checkpointBytes(4)}
	signFixture(&c, key)
	// No database handle is needed for an absent or invalid signature.
	for _, boundary := range []int64{-1, 1, 3} {
		got, err := ReviewDatabaseExpiryBoundary(t.Context(), nil, checkpointBytes(1), pin, []SignedCheckpoint{c}, boundary)
		var failure *CheckpointError
		if got != (ExpiryReview{}) || !errors.Is(err, ErrCheckpointMismatch) || !errors.As(err, &failure) || failure.Seq != boundary {
			t.Fatal(got, err)
		}
	}
	c.Signature[0] ^= 1
	got, err := ReviewDatabaseExpiryBoundary(t.Context(), nil, checkpointBytes(1), pin, []SignedCheckpoint{c}, 2)
	if got != (ExpiryReview{}) || !errors.Is(err, ErrCheckpointSignature) {
		t.Fatal(got, err)
	}
}

func TestExpiryRequiresSignedHead(t *testing.T) {
	s := retentionScan{boundary: 2, expiredThroughBoundary: 1}
	report := RetentionReport{Events: 3, Expired: 2}
	got, err := s.expiry(report, CheckpointReview{LastSignedSeq: 2, UnsignedEvents: 1})
	var failure *CheckpointError
	if got != (ExpiryReview{}) || !errors.Is(err, ErrCheckpointMismatch) || !errors.As(err, &failure) || failure.Seq != 3 {
		t.Fatal(got, err)
	}
}
