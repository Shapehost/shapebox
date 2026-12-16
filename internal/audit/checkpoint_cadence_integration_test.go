//go:build integration

package audit

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/rolesplittest"
	"github.com/shapehost/shapebox/migrations"
)

// Model one signed checkpoint per five-minute interval over 400 days.
// Only the checkpoint timestamps simulate elapsed time. The recorder uses
// the database clock and the normal append-only triggers throughout.
func TestCheckpointCadencePostgreSQL(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_AUDIT_CADENCE") != "1" {
		t.Skip("opt in to full checkpoint cadence test")
	}
	f := rolesplittest.New(t)
	ctx := t.Context()
	if _, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}
	const count = 400 * 24 * 12
	recorder := Recorder{Schema: f.Schema}
	for start := 0; start < count; start += 1000 {
		events := make([]Event, min(1000, count-start))
		for i := range events {
			events[i] = revokeEvent(start + i + 1)
		}
		tx, err := f.Runtime.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := recorder.RecordAndCommit(ctx, tx, events...); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{"REVOKE INSERT ON audit_events FROM " + f.RuntimeRole, "REVOKE UPDATE ON audit_chain_head FROM " + f.RuntimeRole} {
		if _, err := f.Owner.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := f.Runtime.QueryContext(ctx, "SELECT seq,row_hash FROM audit_events ORDER BY seq")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	key := fixtureKey(2)
	id, pin := checkpointBytes(1), [32]byte(key.Public().(ed25519.PublicKey))
	start := time.Now().UnixMicro()
	var data bytes.Buffer
	data.Grow(MaxCheckpointBytes)
	for rows.Next() {
		var seq int64
		var hash []byte
		if err := rows.Scan(&seq, &hash); err != nil {
			t.Fatal(err)
		}
		if len(hash) != 32 {
			t.Fatal("unexpected hash length", len(hash))
		}
		c := SignedCheckpoint{Seq: seq, RowHash: [32]byte(hash), CreatedMicros: start + seq*(5*time.Minute).Microseconds(), MACKeyID: checkpointBytes(4)}
		signFixture(&c, key)
		data.WriteString(checkpointLine(c))
		data.WriteByte('\n')
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	checkpoints, err := ParseCheckpoints(data.Bytes(), id)
	if err != nil || len(checkpoints) != count {
		t.Fatalf("parsed %d checkpoints: %v", len(checkpoints), err)
	}
	got, err := VerifyCheckpoints(ctx, f.Runtime, id, pin, checkpoints)
	if err != nil || got != (CheckpointReview{LastSignedSeq: count}) {
		t.Fatal(got, err)
	}
	t.Logf("verified %d events and %d checkpoint bytes with no unsigned tail", got.LastSignedSeq, data.Len())

	// Signed checkpoint timestamps model the proposed cadence. Event ages
	// must use the restored rows and database clock, even at this scale.
	review, err := ReviewRestoredSourceRetention(ctx, f.Runtime, id, pin, checkpoints, checkpoints[count-1])
	if err != nil || review.BackupSeq != count || review.LostWithSource.Count != 0 ||
		review.Events != count || review.Expired != 0 || review.Future != 0 ||
		review.Candidate != nil || review.HoldStatus != "unknown" || review.DeletionAuthorized {
		t.Fatal("restored source cadence", review, err)
	}
	t.Logf("verified backup sequence %d with %d current events", review.BackupSeq, review.Events)

	// The earlier rows remain intact. Start after a signed checkpoint
	// that is deliberately not aligned to the verifier's page size.
	const previous, proposed = count/2 + 1, count/2 + 101
	suffix, err := ReviewDatabaseRetainedExpiryBoundary(ctx, f.Runtime, id, pin, checkpoints, previous, proposed)
	if err != nil || suffix.Events != count-previous || suffix.PreviousBoundary != previous || suffix.Boundary != proposed ||
		suffix.WouldRemoveYounger != proposed-previous || suffix.WouldKeepExpired != 0 ||
		suffix.Future != 0 || suffix.HoldStatus != "unknown" || suffix.DeletionAuthorized {
		t.Fatal("retained cadence", suffix, err)
	}
	t.Logf("verified %d retained events and identified %d younger events in the proposed cut", suffix.Events, suffix.WouldRemoveYounger)

	// An authentic but conflicting final anchor must invalidate all coverage.
	last := &checkpoints[count-1]
	last.RowHash[0] ^= 1
	signFixture(last, key)
	got, err = VerifyCheckpoints(ctx, f.Runtime, id, pin, checkpoints)
	var failure *CheckpointError
	if !errors.Is(err, ErrCheckpointMismatch) || !errors.As(err, &failure) || failure.Seq != count || failure.Kind != "anchor_mismatch" || got != (CheckpointReview{}) {
		t.Fatal(got, err)
	}
	t.Logf("refused %v with no coverage", failure)
	review, err = ReviewRestoredSourceRetention(ctx, f.Runtime, id, pin, checkpoints, *last)
	if !errors.Is(err, ErrCheckpointMismatch) || review != (RestoredSourceRetentionReview{}) {
		t.Fatal("conflicting backup returned evidence", review, err)
	}
}
