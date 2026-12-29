//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/transitiontest"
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
	return damageOtherNodeWithCert(t, ctx, db, deliveryCert)
}

func damageOtherNodeWithCert(t *testing.T, ctx context.Context, db *sql.DB, enroll func(*testing.T, *sql.DB, context.Context, string) *x509.Certificate) *x509.Certificate {
	t.Helper()
	var manifest string
	if e := db.QueryRowContext(ctx, `SELECT manifest::text FROM node_artifact_policies LIMIT 1`).Scan(&manifest); e != nil {
		t.Fatal(e)
	}
	addQualifiedNode(t, db, ctx, "node-b", strings.Repeat("b", 32), "bb", manifest)
	return enroll(t, db, ctx, "node-b")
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

// Review rv988: an expired challenge is never answered, the read refuses a
// row whose digest is not its diagnosis's, and the 64-diagnosis cap holds.
func TestCheckpointDamageExpiredChallengeTamperedRowAndLimit(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
	q, _, e := s.CheckpointDamageProbe(ctx, cert, current.OperationID, current.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	id := q.Resume.Manifest.CheckpointID
	count := func() int {
		var n int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_damage_diagnoses WHERE checkpoint_id=$1`, id).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	// A pending challenge with a one-second window, answered after it.
	short := q
	short.ExpiresAt = short.IssuedAt.Add(time.Second)
	body, _ := json.Marshal(short)
	if _, e = db.ExecContext(ctx, `UPDATE checkpoint_damage_probes SET probe=$2,expires_at=$3 WHERE checkpoint_id=$1`, id, string(body), short.ExpiresAt); e != nil {
		t.Fatal(e)
	}
	time.Sleep(time.Until(short.ExpiresAt) + 200*time.Millisecond)
	if _, _, e = s.ObserveCheckpointDamage(ctx, cert, damageObservationFor(short)); !errors.Is(e, ErrConflict) || count() != 0 {
		t.Fatal("a diagnosis for an expired challenge", e, count())
	}
	q2, _, e := s.CheckpointDamageProbe(ctx, cert, current.OperationID, current.SHA256())
	if e != nil || q2.ChallengeID == q.ChallengeID {
		t.Fatal("no fresh challenge after expiry", e)
	}
	if _, _, e = s.ObserveCheckpointDamage(ctx, cert, damageObservationFor(q2)); e != nil {
		t.Fatal(e)
	}
	// Only the stored diagnosis digest is wrong. The challenge and
	// request digest remain consistent so neither can mask this check.
	alternate := q2
	alternate.ChallengeID = strings.Repeat("f", 32)
	valid := damageObservationFor(alternate)
	if !validDamageReport(valid) {
		t.Fatal("invalid alternate challenge")
	}
	encoded, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO checkpoint_damage_diagnoses(challenge_id,checkpoint_id,machine_id,project_id,node_id,trigger,class,diagnosis_sha256,observation) SELECT $2,checkpoint_id,machine_id,project_id,node_id,trigger,class,repeat('a',64),$3::jsonb FROM checkpoint_damage_diagnoses WHERE challenge_id=$1`, q2.ChallengeID, alternate.ChallengeID, string(encoded)); e != nil {
		t.Fatal(e)
	}
	if _, e = s.CheckpointDamageDiagnoses(ctx, "admin", current.MachineID); !errors.Is(e, ErrConflict) {
		t.Fatal("the read accepted a row whose digest does not match", e)
	}
	// The cap: 63 recorded diagnoses still admit a challenge, 64 do not.
	ageDamageDiagnoses(t, ctx, db, id, 11*time.Minute)
	fake := func(from, to int) {
		if _, e := db.ExecContext(ctx, `INSERT INTO checkpoint_damage_diagnoses(challenge_id,checkpoint_id,machine_id,project_id,node_id,trigger,class,diagnosis_sha256,observation,recorded_at) SELECT lpad(to_hex(g),32,'0'),c.id,c.machine_id,c.project_id,c.node_id,'resume_preclaim','intact',repeat('a',64),jsonb_build_object('probe',jsonb_build_object('challenge_id',lpad(to_hex(g),32,'0')),'diagnosis',jsonb_build_object('checkpoint_id',c.id,'class','intact','trigger','resume_preclaim')),clock_timestamp()-interval '1 day' FROM machine_checkpoints c, generate_series($2::int,$3::int) g WHERE c.id=$1`, id, from, to); e != nil {
			t.Fatal(e)
		}
	}
	fake(1, 63-count())
	if n := count(); n != 63 {
		t.Fatal("fixture count", n)
	}
	if _, _, e = s.CheckpointDamageProbe(ctx, cert, current.OperationID, current.SHA256()); e != nil {
		t.Fatal("63 diagnoses refused a challenge", e)
	}
	fake(1000, 1000)
	if _, _, e = s.CheckpointDamageProbe(ctx, cert, current.OperationID, current.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("a challenge after 64 diagnoses", e)
	}
}
