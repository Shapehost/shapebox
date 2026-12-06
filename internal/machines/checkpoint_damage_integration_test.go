//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/transitiontest"
)

// CKP-10 slice S1 on PostgreSQL: the damage probe challenge, the diagnosis
// record, its retention, and the operator read.

func damageObservationFor(q hostruntime.CheckpointDamageProbe) hostruntime.CheckpointDamageObservation {
	return hostruntime.CheckpointDamageObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Diagnosis: transitiontest.DamageDiagnosis(q.Resume.Manifest, q.Trigger, q.IssuedAt)}
}

// ageDamageDiagnoses moves every recorded diagnosis of the checkpoint back by
// d, as the passage of time would. The test owns the table, so it may switch
// the retention guard off for this one statement; the product role may not.
func ageDamageDiagnoses(t *testing.T, ctx context.Context, db *sql.DB, checkpointID string, d time.Duration) {
	t.Helper()
	for _, q := range []string{`ALTER TABLE checkpoint_damage_diagnoses DISABLE TRIGGER checkpoint_damage_diagnosis_immutable`, `UPDATE checkpoint_damage_diagnoses SET recorded_at=recorded_at-make_interval(secs=>$1) WHERE checkpoint_id=$2`, `ALTER TABLE checkpoint_damage_diagnoses ENABLE TRIGGER checkpoint_damage_diagnosis_immutable`} {
		var e error
		if strings.HasPrefix(q, "UPDATE") {
			_, e = db.ExecContext(ctx, q, d.Seconds(), checkpointID)
		} else {
			_, e = db.ExecContext(ctx, q)
		}
		if e != nil {
			t.Fatal(q, e)
		}
	}
}

// damageOtherNode enrolls node-b, a second node of the pool that holds no
// record of the fixture, and returns its certificate.
func damageOtherNode(t *testing.T, ctx context.Context, db *sql.DB) *x509.Certificate {
	t.Helper()
	var manifest string
	if e := db.QueryRowContext(ctx, `SELECT manifest::text FROM node_artifact_policies LIMIT 1`).Scan(&manifest); e != nil {
		t.Fatal(e)
	}
	addQualifiedNode(t, db, ctx, "node-b", strings.Repeat("b", 32), "bb", manifest)
	return deliveryCert(t, db, ctx, "node-b")
}

func TestCheckpointDamageDiagnosisRecordedOnceAndRetained(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
	other := damageOtherNode(t, ctx, db)
	if _, _, e := s.CheckpointDamageProbe(ctx, cert, current.OperationID, strings.Repeat("0", 64)); !errors.Is(e, ErrConflict) {
		t.Fatal("another command's hash", e)
	}
	if _, _, e := s.CheckpointDamageProbe(ctx, cert, strings.Repeat("0", 32), current.SHA256()); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("unknown resume", e)
	}
	if _, _, e := s.CheckpointDamageProbe(ctx, other, current.OperationID, current.SHA256()); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("another node", e)
	}
	q, g, e := s.CheckpointDamageProbe(ctx, cert, current.OperationID, current.SHA256())
	if e != nil || !q.Valid() || q.Trigger != checkpoint.DamageTriggerResumePreclaim || q.Resume.SHA256() != current.CheckpointResume.SHA256() {
		t.Fatal("damage probe", e)
	}
	if e = executiongrant.VerifyCheckpointFor(s.signer.PublicKey(), g, executiongrant.CheckpointDamageProbeScope, q.SHA256(), current.NodeID, current.NodeGeneration, current.OperationID, time.Now().UTC()); e != nil || g.Payload.ExpiresAt.After(q.ExpiresAt) {
		t.Fatal("damage probe grant", e)
	}
	again, _, e := s.CheckpointDamageProbe(ctx, cert, current.OperationID, current.SHA256())
	if e != nil || again.SHA256() != q.SHA256() {
		t.Fatal("a valid pending challenge was not re-issued", e)
	}
	o := damageObservationFor(q)
	if _, _, e = s.ObserveCheckpointDamage(ctx, other, o); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("another node's report", e)
	}
	unknown := damageObservationFor(func() hostruntime.CheckpointDamageProbe { x := q; x.ChallengeID = strings.Repeat("1", 32); return x }())
	if _, _, e = s.ObserveCheckpointDamage(ctx, cert, unknown); !errors.Is(e, ErrConflict) {
		t.Fatal("a challenge the CP never issued", e)
	}
	var before string
	if e = db.QueryRowContext(ctx, `SELECT m.observed_state||'/'||c.state||'/'||(c.refusal_observation IS NULL)::text||'/'||(r.compute_released_at IS NULL)::text FROM machines m JOIN machine_checkpoints c ON c.machine_id=m.id JOIN machine_reservations r ON r.machine_id=m.id WHERE m.id=$1 AND c.id=$2`, current.MachineID, q.Resume.Manifest.CheckpointID).Scan(&before); e != nil {
		t.Fatal(e)
	}
	got, replay, e := s.ObserveCheckpointDamage(ctx, cert, o)
	if e != nil || replay || got.SHA256() != o.SHA256() {
		t.Fatal("diagnosis", e)
	}
	got, replay, e = s.ObserveCheckpointDamage(ctx, cert, o)
	if e != nil || !replay || got.SHA256() != o.SHA256() {
		t.Fatal("replay", e)
	}
	changed := o
	changed.Diagnosis.ObservedAt = changed.Diagnosis.ObservedAt.Add(time.Nanosecond)
	if _, _, e = s.ObserveCheckpointDamage(ctx, cert, changed); !errors.Is(e, ErrConflict) {
		t.Fatal("another diagnosis for a recorded challenge", e)
	}
	var after string
	if e = db.QueryRowContext(ctx, `SELECT m.observed_state||'/'||c.state||'/'||(c.refusal_observation IS NULL)::text||'/'||(r.compute_released_at IS NULL)::text FROM machines m JOIN machine_checkpoints c ON c.machine_id=m.id JOIN machine_reservations r ON r.machine_id=m.id WHERE m.id=$1 AND c.id=$2`, current.MachineID, q.Resume.Manifest.CheckpointID).Scan(&after); e != nil || after != before || after != "resuming/resuming/true/true" {
		t.Fatal("the diagnosis changed state or holds", before, after, e)
	}
	// The D5 spacing: no new challenge until 10 minutes after the last
	// diagnosis.
	if _, _, e = s.CheckpointDamageProbe(ctx, cert, current.OperationID, current.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("a diagnosis inside the spacing", e)
	}
	ageDamageDiagnoses(t, ctx, db, q.Resume.Manifest.CheckpointID, 9*time.Minute)
	if _, _, e = s.CheckpointDamageProbe(ctx, cert, current.OperationID, current.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("a diagnosis nine minutes after the last", e)
	}
	ageDamageDiagnoses(t, ctx, db, q.Resume.Manifest.CheckpointID, time.Minute+time.Second)
	next, _, e := s.CheckpointDamageProbe(ctx, cert, current.OperationID, current.SHA256())
	if e != nil || next.ChallengeID == q.ChallengeID {
		t.Fatal("an answered challenge was re-issued, or none after the spacing", e)
	}
	if _, _, e = s.ObserveCheckpointDamage(ctx, cert, damageObservationFor(next)); e != nil {
		t.Fatal("second diagnosis", e)
	}
	// Retained: no UPDATE, DELETE or TRUNCATE.
	for _, stmt := range []string{`UPDATE checkpoint_damage_diagnoses SET class='intact'`, `DELETE FROM checkpoint_damage_diagnoses`, `TRUNCATE checkpoint_damage_diagnoses`} {
		if _, e = db.ExecContext(ctx, stmt); e == nil || !strings.Contains(e.Error(), "retained") {
			t.Fatal(stmt, e)
		}
	}
	// The operator read.
	if _, e = s.CheckpointDamageDiagnoses(ctx, "operator", current.MachineID); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("a project operator read diagnoses", e)
	}
	if _, e = s.CheckpointDamageDiagnoses(ctx, "admin", strings.Repeat("0", 32)); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("unknown machine", e)
	}
	report, e := s.CheckpointDamageDiagnoses(ctx, "admin", current.MachineID)
	if e != nil || report.MachineID != current.MachineID || len(report.Diagnoses) != 2 || len(report.Checkpoints) != 1 || report.Policy != checkpoint.DefaultDamagePolicy() {
		t.Fatal("operator read", e, len(report.Diagnoses), len(report.Checkpoints))
	}
	if report.Diagnoses[0].ChallengeID != next.ChallengeID || report.Diagnoses[1].ChallengeID != q.ChallengeID || report.Diagnoses[0].DiagnosisSHA256 != report.Diagnoses[0].Diagnosis.SHA256() {
		t.Fatal("diagnoses are not newest first", report.Diagnoses)
	}
	summary := report.Checkpoints[0]
	if summary.CheckpointID != q.Resume.Manifest.CheckpointID || summary.Diagnoses != 2 || summary.LatestClass != checkpoint.DamageD1 || summary.D5Persistent || summary.RecoverySource != checkpoint.DamageSourceOwnerDisks || summary.TenantNotice == nil || *summary.TenantNotice != (checkpoint.DamageTenantNotice{Reason: checkpoint.DamageReasonArtifactDamaged, DiskDataPreserved: true}) {
		t.Fatalf("summary %+v", summary)
	}
}

// A refusal the helper answered is not damage evidence: no damage probe is
// issued for it, and no diagnosis is accepted after it.
func TestCheckpointDamageProbeRefusedAfterRefusalObservation(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
	q, _, e := s.CheckpointDamageProbe(ctx, cert, current.OperationID, current.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	rq, _, e := s.CheckpointRefusalProbe(ctx, cert, current.OperationID, current.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	r, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, rq.Resume.Manifest.CheckpointID))
	if e != nil {
		t.Fatal(e)
	}
	compat := rq.Resume.CurrentCompatibility
	compat.CPUFingerprintSHA256 = strings.Repeat("f", 64)
	refused := hostruntime.CheckpointResumeRefusalResult{Version: 1, Probe: rq, RequestSHA256: rq.SHA256(), CurrentCompatibility: compat, SourceExit: r.SuspendReceipt.SourceExit, OwnershipRevision: 1, ObservedAt: rq.IssuedAt, Classification: hostruntime.CheckpointResumeRefusalClassification}
	if _, _, e = s.ObserveCheckpointRefusal(ctx, cert, refused); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CheckpointDamageProbe(ctx, cert, current.OperationID, current.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("damage probe after an answered refusal", e)
	}
	if _, _, e = s.ObserveCheckpointDamage(ctx, cert, damageObservationFor(q)); !errors.Is(e, ErrConflict) {
		t.Fatal("diagnosis after an answered refusal", e)
	}
	var n int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_damage_diagnoses`).Scan(&n); e != nil || n != 0 {
		t.Fatal(n, e)
	}
}

func TestCheckpointDamagePolicyConfiguration(t *testing.T) {
	s := NewStore(nil)
	if s.checkpointDamagePolicy() != checkpoint.DefaultDamagePolicy() {
		t.Fatal("unset policy is not the decided default")
	}
	if e := s.SetCheckpointDamagePolicy(checkpoint.DamagePolicy{D5Diagnoses: 1}); !errors.Is(e, ErrInvalid) {
		t.Fatal("one-diagnosis persistence accepted", e)
	}
	if e := s.SetCheckpointDamagePolicy(checkpoint.DamagePolicy{RecordRetentionSeconds: 86400}); !errors.Is(e, ErrInvalid) {
		t.Fatal("records kept under a year", e)
	}
	if e := s.SetCheckpointDamagePolicy(checkpoint.DamagePolicy{D5SpacingSeconds: 1800}); e != nil || s.checkpointDamagePolicy().D5SpacingSeconds != 1800 || s.checkpointDamagePolicy().D5Diagnoses != 3 {
		t.Fatal("configured spacing", e)
	}
}
