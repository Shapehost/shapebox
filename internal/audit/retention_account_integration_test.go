//go:build integration

package audit

import (
	"crypto/ed25519"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Model the loss of the actor lookup only. The fixture has no memberships,
// sessions or other dependencies and does not exercise an account deletion API.
func TestRetentionAfterAccountDeletionPostgreSQL(t *testing.T) {
	f := retentionCheckpointReader(t)
	ctx := t.Context()
	actor := strings.Repeat("a", 32)
	var now time.Time
	if err := f.Owner.QueryRowContext(ctx, `INSERT INTO auth_users(id,email,password_hash,created_at)
 VALUES ($1,'actor@example.test','unused',clock_timestamp()-interval '410 days') RETURNING clock_timestamp()`, actor).Scan(&now); err != nil {
		t.Fatal(err)
	}

	// Seed an overdue event and one with ten days left on its original clock.
	// Keep the append-only and chain-link triggers enabled.
	tx, err := f.Owner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	prev := make([]byte, 32)
	var boundary CheckpointCandidate
	for i, days := range []time.Duration{401, 390} {
		seq := int64(i + 1)
		row := Row{Seq: seq, EventID: fmt.Sprintf("%032x", seq), Schema: Schema, OccurredAt: now.Add(-days * 24 * time.Hour),
			ActorKind: "user", ActorID: actor, AuthnMethod: "session", Action: "auth.logout", Outcome: "succeeded",
			TargetKind: "session", TargetID: fmt.Sprintf("session-%d", seq), Details: []byte("{}")}
		hash := Hash(row, prev)
		if _, err := tx.ExecContext(ctx, tablesIn(f.Schema).insert, row.Seq, row.EventID, row.Schema, row.OccurredAt,
			row.ActorKind, row.ActorID, row.AuthnMethod, "", []byte{}, false, row.Action, row.Outcome, "", "", row.TargetKind, row.TargetID, "", "", "{}", prev, hash); err != nil {
			t.Fatal(err)
		}
		if seq == 1 {
			boundary = CheckpointCandidate{Seq: seq, RowHash: fmt.Sprintf("%x", hash), FirstRetainedSeq: 2}
		}
		prev = hash
	}
	if _, err := tx.ExecContext(ctx, "UPDATE audit_chain_head SET seq=2,row_hash=$1", prev); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	// Keep the signed backup identity independent of the actor lookup.
	key := fixtureKey(2)
	pin := [32]byte(key.Public().(ed25519.PublicKey))
	backup := SignedCheckpoint{Seq: 2, RowHash: [32]byte(prev), CreatedMicros: now.UnixMicro(), MACKeyID: checkpointBytes(4)}
	signFixture(&backup, key)
	check := func() {
		t.Helper()
		r, err := ReviewRetention(ctx, f.Runtime)
		if err != nil {
			t.Fatal(err)
		}
		if r.Events != 2 || r.Expired != 1 || r.ExpiredPrefix != 1 || r.BlockedExpired != 0 || r.Future != 0 ||
			r.Candidate == nil || *r.Candidate != boundary || r.Chain != ResultPassUnanchoredTail || r.DeletionAuthorized || r.HoldStatus != "unknown" ||
			!r.Cutoff.Equal(r.CheckedAt.Add(-400*24*time.Hour)) {
			t.Fatal("unexpected retention review", r)
		}
		// Account removal must not restart the ten days left on event two.
		for days, want := range map[time.Duration]int64{9: 0, 10: 1} {
			warning, err := ReviewRetentionWarning(ctx, f.Runtime, days*24*time.Hour)
			if err != nil || warning.DueSoon != want || warning.Expired != 1 || warning.DeletionAuthorized {
				t.Fatal("account lookup changed expiry warning", days, warning, err)
			}
		}
		combined, err := ReviewRestoredSourceRetention(ctx, f.Runtime, checkpointBytes(1), pin, []SignedCheckpoint{backup}, backup)
		if err != nil || combined.RestoredSourceReview != (RestoredSourceReview{BackupSeq: 2}) ||
			combined.Events != 2 || combined.Expired != 1 || combined.ExpiredPrefix != 1 || combined.BlockedExpired != 0 ||
			combined.Candidate == nil || *combined.Candidate != boundary || combined.DeletionAuthorized ||
			combined.HoldStatus != "unknown" || !combined.Cutoff.Equal(combined.CheckedAt.Add(-400*24*time.Hour)) {
			t.Fatal("account lookup changed signed review", combined, err)
		}
		if count(t, ctx, f.Runtime, `SELECT count(*) FROM audit_events WHERE actor_id=$1
 AND ((seq=1 AND occurred_at=$2) OR (seq=2 AND occurred_at=$3))`, actor, now.Add(-401*24*time.Hour), now.Add(-390*24*time.Hour)) != 2 {
			t.Fatal("audit actor or event age changed")
		}
	}
	check()
	var removed string
	if err := f.Owner.QueryRowContext(ctx, "DELETE FROM auth_users WHERE id=$1 RETURNING id", actor).Scan(&removed); err != nil {
		t.Fatal(err)
	}
	if removed != actor || count(t, ctx, f.Owner, "SELECT count(*) FROM auth_users WHERE id=$1", actor) != 0 {
		t.Fatal("actor still present")
	}
	check()
}
