//go:build integration

package audit

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"time"
)

// PostgreSQL accepts year one as a finite timestamptz. Keep the chain,
// head and signatures valid so that only the age calculation must refuse.
func TestRetentionPostgreSQLZeroEventTime(t *testing.T) {
	f := retentionCheckpointReader(t)
	ctx := t.Context()
	rows := chain(2)
	rows[1].OccurredAt = time.Time{}
	rows[1].RowHash = Hash(rows[1], rows[1].PrevHash)
	key := fixtureKey(2)
	id, pin := checkpointBytes(1), [32]byte(key.Public().(ed25519.PublicKey))
	var history []SignedCheckpoint
	tx, err := f.Owner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	tables := tablesIn(f.Schema)
	for _, r := range rows {
		if _, err := tx.ExecContext(ctx, tables.insert, r.Seq, r.EventID, r.Schema, r.OccurredAt,
			r.ActorKind, r.ActorID, r.AuthnMethod, r.AuthSessionID, r.NodeCertFingerprint, r.PlatformAdmin,
			r.Action, r.Outcome, r.ReasonCode, r.ProjectID, r.TargetKind, r.TargetID, r.OperationID, r.RequestID,
			string(r.Details), r.PrevHash, r.RowHash); err != nil {
			t.Fatal(err)
		}
		c := SignedCheckpoint{Seq: r.Seq, RowHash: [32]byte(r.RowHash), CreatedMicros: time.Now().UnixMicro(), MACKeyID: checkpointBytes(4)}
		signFixture(&c, key)
		history = append(history, c)
	}
	if _, err := tx.ExecContext(ctx, "UPDATE "+tables.head+" SET seq=$1,row_hash=$2", rows[1].Seq, rows[1].RowHash); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	coverage, err := VerifyCheckpoints(ctx, f.Runtime, id, pin, history)
	if err != nil || coverage != (CheckpointReview{LastSignedSeq: 2}) {
		t.Fatal("ordinary checkpoint replay", coverage, err)
	}
	refuse := func(empty bool, err error) {
		t.Helper()
		var failure *CheckpointError
		if !empty || !errors.Is(err, ErrBrokenChain) || !errors.As(err, &failure) || failure.Kind != KindRowInvalid || failure.Seq != 2 {
			t.Fatalf("expected no age evidence and invalid row 2, empty=%v err=%v", empty, err)
		}
	}
	if got, err := ReviewRestoredSource(ctx, f.Runtime, id, pin, history, history[1]); err != nil || got.BackupSeq != 2 {
		t.Fatal("ordinary source review", got, err)
	}
	restored, err := ReviewRestoredSourceRetention(ctx, f.Runtime, id, pin, history, history[1])
	refuse(restored == (RestoredSourceRetentionReview{}), err)
	report, err := CheckRetention(ctx, f.Runtime)
	refuse(report == (RetentionReport{}), err)
	full, err := ReviewDatabaseExpiryBoundary(ctx, f.Runtime, id, pin, history, 2)
	refuse(full == (ExpiryReview{}), err)
	suffix, err := ReviewDatabaseRetainedExpiryBoundary(ctx, f.Runtime, id, pin, history, 1, 2)
	refuse(suffix == (ExpiryReview{}), err)
	exported, err := ReviewRetainedExpiryBoundary(ctx, id, pin, history, time.Now(), 1, 2, func(yield func(Row, error) bool) { yield(rows[1], nil) })
	refuse(exported == (ExpiryReview{}), err)
}
