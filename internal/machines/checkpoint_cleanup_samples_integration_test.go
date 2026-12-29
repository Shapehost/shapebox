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
		raw, err := q.DiagnosisBytes(d)
		if err != nil {
			t.Fatal("history", err)
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_cleanup_inspections
 (checkpoint_id,machine_id,operation_id,challenge,inspection_sha256,issued_at,expires_at,diagnosis,recorded_at,sample_number,previous_challenge)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$6,$9,NULLIF($10,''))`, m.CheckpointID, c.MachineID, c.OperationID, q.Challenge, q.SHA256(), q.IssuedAt, q.ExpiresAt, string(raw), i, previous); err != nil {
			t.Fatal(err)
		}
		if changed && i == 2 {
			testCleanupSampleBoundaries(t, ctx, tx, q, d)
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
	query, err := json.Marshal(cleanupLookup{m.CheckpointID, c.SHA256(), fmt.Sprintf("%032x", 1)})
	if err != nil {
		t.Fatal(err)
	}
	progress, err := s.cleanupProgressReply(ctx, leaf, query)
	var position cleanupProgress
	if err != nil || !canonicalCleanupMessage(progress, cleanupRequestLimit, &position) || position != (cleanupProgress{fmt.Sprintf("%032x", 1), previous, "recorded", true}) {
		t.Fatal("due continuation", position, err)
	}
	nonce := fmt.Sprintf("%032x", 3)
	for _, stale := range []string{"", fmt.Sprintf("%032x", 1)} {
		if _, _, err = s.authorizeCleanupInspection(ctx, leaf, m.CheckpointID, c.SHA256(), nonce, fmt.Sprintf("%032x", 1), stale); !errors.Is(err, ErrConflict) {
			t.Fatal("stale previous challenge", err)
		}
	}
	request := cleanupInspectionRequest{CheckpointID: m.CheckpointID, CommandSHA256: c.SHA256(), Challenge: nonce, PreviousChallenge: previous}
	q, err := hostruntime.ReceiveCleanupInspectionFixture(ctx, target, s.signer.PublicKey(), nonce, fmt.Sprintf("%032x", 1), previous, func(call context.Context, challenge string) (io.ReadCloser, error) {
		if challenge != nonce {
			t.Fatal("changed follow-up challenge")
		}
		grantRequest := struct {
			cleanupInspectionRequest
			FirstChallenge string `json:"first_challenge,omitempty"`
		}{request, fmt.Sprintf("%032x", 1)}
		wrong := grantRequest
		wrong.FirstChallenge = fmt.Sprintf("%032x", 9)
		bad, err := json.Marshal(wrong)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.cleanupInspectionReply(call, leaf, bad); !errors.Is(err, ErrConflict) {
			t.Fatal("wrong original marker", err)
		}
		raw, err := hostruntime.CleanupGrantRequestFixture(target, challenge, grantRequest.FirstChallenge, previous)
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
	body, err := hostruntime.CleanupReportMessageFixture(q, d)
	if err != nil {
		t.Fatal(err)
	}
	invalid := d
	invalid.ObservedAt = q.ExpiresAt
	if raw, err := hostruntime.CleanupReportMessageFixture(q, invalid); err == nil || raw != nil {
		t.Fatal("encoded an expired observation")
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
	if _, _, err = s.authorizeCleanupInspection(ctx, leaf, m.CheckpointID, c.SHA256(), fmt.Sprintf("%032x", 4), fmt.Sprintf("%032x", 1), nonce); !errors.Is(err, ErrConflict) {
		t.Fatal("unspaced grant", err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE checkpoint_cleanup_inspections SET diagnosis=NULL,recorded_at=NULL WHERE checkpoint_id=$1`, m.CheckpointID); err == nil {
		t.Fatal("rewrote history")
	}
}

// Exercise the reader independently of the insert trigger. Roll back every
// mutation before the fixture restores immutability and commits two samples.
func testCleanupSampleBoundaries(t *testing.T, ctx context.Context, tx *sql.Tx, second hostruntime.CleanupInspection, d checkpoint.DamageDiagnosis) {
	t.Helper()
	target := second.Target
	id := target.Suspended.Manifest.CheckpointID
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := tx.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("SAVEPOINT two_samples")
	q := second
	policy := checkpoint.DefaultDamagePolicy()
	// Alternate the errno so persistence cannot be the reason to stop.
	for i := 3; i <= 64; i++ {
		q.PreviousChallenge, q.Challenge = q.Challenge, fmt.Sprintf("%032x", i)
		q.IssuedAt = q.IssuedAt.Add(10 * time.Minute)
		q.ExpiresAt = q.IssuedAt.Add(30 * time.Second)
		d.ObservedAt, d.Objects[1].Errno = q.IssuedAt, 6-i%2
		raw, err := q.DiagnosisBytes(d)
		if err != nil {
			t.Fatal("sample", i, err)
		}
		exec(`INSERT INTO checkpoint_cleanup_inspections
 (checkpoint_id,machine_id,operation_id,challenge,inspection_sha256,issued_at,expires_at,diagnosis,recorded_at,sample_number,previous_challenge)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$6,$9,$10)`, id, target.Cleanup.MachineID, target.Cleanup.OperationID, q.Challenge, q.SHA256(), q.IssuedAt, q.ExpiresAt, string(raw), i, q.PreviousChallenge)
		if i >= 63 {
			h, err := cleanupInspectionHistory(ctx, tx, target)
			if err != nil || h.count != i || len(h.diagnoses) != i || checkpoint.DamageD5Persistent(h.diagnoses, policy) ||
				h.canIssue(q.Challenge, h.now, policy) != (i == 63) {
				t.Fatal("sample limit", i, h.count, err)
			}
		}
	}
	reject := func(name, mutation string, args ...any) {
		t.Helper()
		exec("SAVEPOINT valid_chain")
		exec("UPDATE checkpoint_cleanup_inspections SET "+mutation+" WHERE checkpoint_id=$1 AND sample_number=2", append([]any{id}, args...)...)
		if _, err := cleanupInspectionHistory(ctx, tx, target); !errors.Is(err, ErrConflict) {
			t.Fatal("accepted malformed history", name, err)
		}
		exec("ROLLBACK TO SAVEPOINT valid_chain")
		exec("RELEASE SAVEPOINT valid_chain")
	}
	reject("pending predecessor", "diagnosis=NULL, recorded_at=NULL")
	reject("short spacing", "recorded_at=recorded_at+interval '1 microsecond'")
	reject("unknown field", `diagnosis=diagnosis || '{"extra":true}'::jsonb`)
	// Recompute the digest so the third sample's predecessor is the only
	// broken link. All challenges remain well formed and unique.
	replacement := second
	replacement.Challenge = fmt.Sprintf("%032x", 99)
	reject("replaced predecessor", "challenge=$2, inspection_sha256=$3", replacement.Challenge, replacement.SHA256())
	journal := damageDiagnosisKind(t, target.Suspended.Manifest, checkpoint.DamageTriggerCleanup, second.IssuedAt, "journal")
	journal.Objects[1] = d.Objects[1]
	raw, err := second.DiagnosisBytes(journal)
	if err != nil {
		t.Fatal(err)
	}
	reject("continued after journal damage", "diagnosis=$2", string(raw))
	exec("ROLLBACK TO SAVEPOINT two_samples")
	// The reboot trigger returns NEW on DELETE, suppressing the deletion.
	// Move the second row instead, keeping its predecessor and digest valid.
	var moved int
	if err := tx.QueryRowContext(ctx, "UPDATE checkpoint_cleanup_inspections SET sample_number=3 WHERE checkpoint_id=$1 AND sample_number=2 RETURNING sample_number", id).Scan(&moved); err != nil || moved != 3 {
		t.Fatal("create sample gap", moved, err)
	}
	if _, err := cleanupInspectionHistory(ctx, tx, target); !errors.Is(err, ErrConflict) {
		t.Fatal("accepted sample gap", err)
	}
	exec("ROLLBACK TO SAVEPOINT two_samples")
	exec("RELEASE SAVEPOINT two_samples")
}
