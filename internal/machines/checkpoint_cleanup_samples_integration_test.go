//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func testCleanupSamples(t *testing.T, ctx context.Context, db *sql.DB, s *Store, leaf *x509.Certificate, target hostruntime.CleanupDamageTarget, changed bool) {
	t.Helper()
	c, m := target.Cleanup, target.Suspended.Manifest
	// Seed two historical observations in this disposable database only.
	// Keep the chain, spacing, reboot and row constraints active throughout.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "ALTER TABLE checkpoint_cleanup_inspections DISABLE TRIGGER checkpoint_cleanup_inspection_immutable"); err != nil {
		t.Fatal(err)
	}
	previous := ""
	for i := 1; i <= 2; i++ {
		at := target.Suspended.CompletedAt.Add(time.Duration(i) * 15 * time.Minute).Truncate(time.Microsecond)
		q := hostruntime.CleanupInspection{Target: target, Challenge: fmt.Sprintf("%032x", i), PreviousChallenge: previous, IssuedAt: at, ExpiresAt: at.Add(30 * time.Second)}
		d := damageDiagnosisKind(t, m, checkpoint.DamageTriggerCleanup, at, "d5")
		if changed && i == 2 {
			d.Objects[1].Errno = 6
		}
		bindCandidateJournal(t, ctx, db, &d)
		raw, err := cleanupDiagnosisBytes(q, d)
		if err != nil {
			t.Fatal("history", err)
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_cleanup_inspections
 (checkpoint_id,machine_id,operation_id,challenge,inspection_sha256,issued_at,expires_at,diagnosis,recorded_at,sample_number,previous_challenge)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$6,$9,NULLIF($10,''))`, m.CheckpointID, c.MachineID, c.OperationID, q.Challenge, q.SHA256(), q.IssuedAt, q.ExpiresAt, string(raw), i, previous); err != nil {
			t.Fatal(err)
		}
		previous = q.Challenge
	}
	if _, err = tx.ExecContext(ctx, "ALTER TABLE checkpoint_cleanup_inspections ENABLE TRIGGER checkpoint_cleanup_inspection_immutable"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	check := func(samples int, persistent bool) {
		t.Helper()
		report, err := s.CheckpointDamageDiagnoses(ctx, "admin", c.MachineID)
		h := report.CleanupHold
		if err != nil || h == nil || h.Samples != samples || h.D5Persistent != persistent || h.State != "recorded" || h.Class != checkpoint.DamageD5 {
			t.Fatal("sample report", h, err)
		}
	}
	check(2, false)
	nonce := fmt.Sprintf("%032x", 3)
	for _, stale := range []string{"", fmt.Sprintf("%032x", 1)} {
		if _, _, err = s.authorizeCleanupInspection(ctx, leaf, m.CheckpointID, c.SHA256(), nonce, stale); !errors.Is(err, ErrConflict) {
			t.Fatal("stale previous challenge", err)
		}
	}
	request := cleanupInspectionRequest{CheckpointID: m.CheckpointID, CommandSHA256: c.SHA256(), Challenge: nonce, PreviousChallenge: previous}
	q, err := hostruntime.ReceiveCleanupInspectionFixture(ctx, target, s.signer.PublicKey(), nonce, previous, func(call context.Context, challenge string) (io.ReadCloser, error) {
		if challenge != nonce {
			t.Fatal("changed follow-up challenge")
		}
		raw, err := json.Marshal(request)
		if err != nil {
			return nil, err
		}
		reply, err := s.cleanupInspectionReply(call, leaf, raw)
		if err != nil {
			return nil, err
		}
		return io.NopCloser(bytes.NewReader(reply)), nil
	})
	if err != nil || q.PreviousChallenge != previous {
		t.Fatal("third sample", err)
	}
	d := damageDiagnosisKind(t, m, checkpoint.DamageTriggerCleanup, q.IssuedAt, "d5")
	bindCandidateJournal(t, ctx, db, &d)
	diagnosis, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(cleanupInspectionReport{request, q.SHA256(), q.IssuedAt, q.ExpiresAt, diagnosis})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = s.acceptCleanupReport(ctx, leaf, body); err != nil {
			t.Fatal(err)
		}
	}
	check(3, !changed)
	tx, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	history, err := cleanupInspectionHistory(ctx, tx, target)
	tx.Rollback()
	if err != nil || history.recorded == nil {
		t.Fatal("history", err)
	}
	policy := s.checkpointDamagePolicy()
	due := history.recorded.Add(policy.D5Spacing())
	if history.canIssue(nonce, due.Add(-time.Microsecond), policy) || history.canIssue(nonce, due, policy) != changed {
		t.Fatal("spacing or persistent stop")
	}
	policy.D5SpacingSeconds *= 2
	if history.canIssue(nonce, due, policy) {
		t.Fatal("ignored stricter spacing")
	}
	if err = s.SetCheckpointDamagePolicy(checkpoint.DamagePolicy{D5Diagnoses: 4}); err != nil {
		t.Fatal(err)
	}
	check(3, false)
	if err = s.SetCheckpointDamagePolicy(checkpoint.DefaultDamagePolicy()); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.authorizeCleanupInspection(ctx, leaf, m.CheckpointID, c.SHA256(), fmt.Sprintf("%032x", 4), nonce); !errors.Is(err, ErrConflict) {
		t.Fatal("unspaced grant", err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE checkpoint_cleanup_inspections SET diagnosis=NULL,recorded_at=NULL WHERE checkpoint_id=$1`, m.CheckpointID); err == nil {
		t.Fatal("rewrote history")
	}
}
