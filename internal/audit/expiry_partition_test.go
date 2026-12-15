package audit

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"testing"
	"time"
)

// A cryptographically valid suffix can still represent the wrong age cut.
// Model the proposed sequence ranges without a database or any pruning.
func TestReviewExpiryBoundaryMixedPartition(t *testing.T) {
	size := int64(10)
	if os.Getenv("SHAPEBOX_TEST_AUDIT_MILLION") == "1" {
		size = 1_000_000
	}
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	cutoff := now.AddDate(0, 0, -400)
	stream := func(yield func(Row, error) bool) {
		r := goldenRow()
		r.Details = []byte("{}")
		r.RowHash = make([]byte, 32)
		for seq := int64(1); seq <= size+2; seq++ {
			r.Seq = seq
			r.EventID = fmt.Sprintf("%032x", seq)
			r.OccurredAt = cutoff.Add(-time.Hour)
			switch seq {
			case size:
				r.OccurredAt = cutoff.Add(time.Microsecond)
			case size + 1:
				r.OccurredAt = cutoff // A clock correction crosses the cutoff.
			case size + 2:
				r.OccurredAt = now.Add(-time.Hour)
			}
			r.PrevHash = r.RowHash
			r.RowHash = Hash(r, r.PrevHash)
			if !yield(r, nil) {
				return
			}
		}
	}

	key := fixtureKey(2)
	id, pin := checkpointBytes(1), [32]byte(key.Public().(ed25519.PublicKey))
	var history []SignedCheckpoint
	var suffix []Row
	for row := range stream {
		if row.Seq > size {
			suffix = append(suffix, row)
		}
		if row.Seq == size || row.Seq == size+2 {
			c := SignedCheckpoint{Seq: row.Seq, RowHash: [32]byte(row.RowHash),
				CreatedMicros: now.UnixMicro() - (size + 2 - row.Seq), MACKeyID: checkpointBytes(4)}
			signFixture(&c, key)
			history = append(history, c)
		}
	}

	ages, err := ReviewExpiryBoundary(t.Context(), id, pin, history, now, size, stream)
	if err != nil || ages.Events != size+2 || ages.Expired != size || ages.ExpiredPrefix != size-1 ||
		ages.BlockedExpired != 1 || ages.Future != 0 || ages.WouldRemoveYounger != 1 ||
		ages.WouldKeepExpired != 1 || ages.HoldStatus != "unknown" || ages.DeletionAuthorized {
		t.Fatal(ages, err)
	}
	head := history[1]
	retained := func(yield func(Row, error) bool) {
		for _, row := range suffix {
			if !yield(row, nil) {
				return
			}
		}
	}
	review, err := VerifyRetainedExport(t.Context(), id, pin, history, size, head.Seq, head.RowHash, retained)
	if err != nil || review.LastSignedSeq != size+2 || review.UnsignedEvents != 0 {
		t.Fatal(review, err)
	}
	t.Logf("%d events, signed cut at %d would remove one younger event and keep one expired event", ages.Events, size)
}
