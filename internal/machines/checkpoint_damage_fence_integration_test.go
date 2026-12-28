//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

// CKP-10 slice S2 on PostgreSQL: the fence admission, delivery and
// completion, the tenant states, the class-level event, the operator-class
// delete and the Q7 platform attribution.

// damageDiagnosisKind is a valid diagnosis of m of one shape:
//   - d1: memory digest mismatch, authentic source pair (preserved, typed);
//   - d2-lost: root digest mismatch, source pair differs (lost, typed);
//   - d4: substituted root inode, authentic source pair (preserved, operator);
//   - d5: unreadable data disk (typed, needs persistence).
func damageDiagnosisKind(t *testing.T, m checkpoint.Manifest, trigger string, at time.Time, kind string) checkpoint.DamageDiagnosis {
	t.Helper()
	d := transitiontest.DamageDiagnosis(m, trigger, at)
	d.Objects[2].State = checkpoint.ObjectIntact
	switch kind {
	case "journal":
		d.Objects[6].State = checkpoint.ObjectDigestMismatch
		d.OwnershipPhase, d.OwnershipRevision = "", 0
	case "d1":
		d.Objects[2].State = checkpoint.ObjectDigestMismatch
	case "d2-lost":
		d.Objects[0].State = checkpoint.ObjectDigestMismatch
		d.SourceRoot = checkpoint.SourceDiskObservation{Status: checkpoint.SourceDiskDiffers}
	case "d4":
		d.Objects[0].State = checkpoint.ObjectSubstituted
	case "d5":
		d.Objects[1].State, d.Objects[1].Errno, d.Objects[1].Observed = checkpoint.ObjectUnreadable, 5, nil
	default:
		t.Fatal("kind", kind)
	}
	d.Class = checkpoint.DeriveDamageClass(d.Objects, d.Directory)
	if !d.Valid() {
		t.Fatalf("invalid %s diagnosis", kind)
	}
	return d
}

// recordDamage records one diagnosis of the given kind through the S1
// routes, aging the earlier ones past the CP's pacing first.
func recordDamage(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, current Command, kind string) hostruntime.CheckpointDamageObservation {
	t.Helper()
	ageDamageDiagnoses(t, ctx, db, current.CheckpointResume.Manifest.CheckpointID, 11*time.Minute)
	q, _, e := s.CheckpointDamageProbe(ctx, cert, current.OperationID, current.SHA256())
	if e != nil {
		t.Fatal("damage probe", e)
	}
	o := hostruntime.CheckpointDamageObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Diagnosis: damageDiagnosisKind(t, q.Resume.Manifest, q.Trigger, q.IssuedAt, kind)}
	if kind == "d2-lost" {
		for i := range o.Diagnosis.Objects[:5] {
			obj := &o.Diagnosis.Objects[i]
			obj.Expected = *obj.Observed
		}
		o.Diagnosis.Objects[0].Expected.SHA256 = strings.Repeat("d", 64)
		bindCandidateJournal(t, ctx, db, &o.Diagnosis)
	}
	if _, _, e = s.ObserveCheckpointDamage(ctx, cert, o); e != nil {
		t.Fatal("diagnosis", e)
	}
	return o
}

// completeDamageFence runs the node side against the CP: next, authorize,
// and the helper's receipt (the same diagnosis re-run).
func completeDamageFence(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, inject bool) (CheckpointDamageFenceOperation, hostruntime.CheckpointDamageFenceResult) {
	t.Helper()
	next, e := s.NextCheckpointDamageFence(ctx, cert)
	if e != nil || next == nil || next.Result != nil {
		t.Fatal("next fence", e, next)
	}
	g, e := s.AuthorizeCheckpointDamageFence(ctx, cert, next.CheckpointID, next.CommandSHA256)
	resume := next.Command.Resume()
	if e != nil || executiongrant.VerifyCheckpointFor(s.signer.PublicKey(), g, executiongrant.CheckpointDamageFenceScope, next.CommandSHA256, resume.Manifest.Source.NodeID, resume.Identity.NodeGenerationSHA256, next.OperationID, time.Now().UTC()) != nil {
		t.Fatal("fence grant", e)
	}
	d := next.Command.Observation.Diagnosis
	d.ObservedAt = time.Now().UTC()
	r := hostruntime.CheckpointDamageFenceResult{Version: 1, Command: next.Command, CommandSHA256: next.CommandSHA256, Diagnosis: d, CompletedAt: d.ObservedAt}
	if !r.ValidFor(next.Command) {
		t.Fatal("receipt fixture")
	}
	done := checkpointReleaseCommit(t, ctx, s, inject, next.OperationID, func(store *Store) (CheckpointDamageFenceOperation, bool, error) {
		return store.CompleteCheckpointDamageFence(ctx, cert, r)
	})
	if !sameCheckpointJSON(done.Result, r) {
		t.Fatal("confirmed damage receipt changed")
	}
	return *next, r
}

func damageMachineState(t *testing.T, ctx context.Context, db *sql.DB, machine string) string {
	t.Helper()
	var out string
	if e := db.QueryRowContext(ctx, `SELECT m.desired_state||'/'||m.observed_state||'/'||c.state||'/'||(r.compute_released_at IS NOT NULL)::text||'/'||(r.disk_released_at IS NULL AND r.released_at IS NULL)::text||'/'||(SELECT count(*) FROM machine_checkpoint_reservations v JOIN machine_checkpoints x ON x.id=v.checkpoint_id WHERE x.machine_id=m.id AND v.released_at IS NULL)::text FROM machines m JOIN machine_checkpoints c ON c.machine_id=m.id AND c.resume_operation_id=m.current_operation_id JOIN machine_reservations r ON r.machine_id=m.id WHERE m.id=$1`, machine).Scan(&out); e != nil {
		t.Fatal(e)
	}
	return out
}

func TestCheckpointDamageJournalHoldSurvivesLaterDiagnoses(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
	damageFenceCapable(t, ctx, db, current.NodeID, true)
	for i, kind := range []string{"journal", "d1", "d4"} {
		o := recordDamage(t, s, db, ctx, cert, current, kind)
		report, err := s.CheckpointDamageDiagnoses(ctx, "admin", current.MachineID)
		if err != nil || len(report.Diagnoses) != i+1 || len(report.Checkpoints) != 1 || len(report.Fences) != 0 {
			t.Fatal("missing history or unexpected fence", kind, err)
		}
		v := report.Checkpoints[0]
		if !v.JournalHold || v.LatestClass != o.Diagnosis.Class || v.RecoverySource != "" || v.TenantNotice != nil {
			t.Fatalf("unexpected operator summary after %s: %+v", kind, v)
		}
		if i > 0 {
			// The original journal observation is outside this page.
			page, err := s.checkpointDamagePage(ctx, "admin", current.MachineID, 1)
			if err != nil || len(page.Diagnoses) != 1 || page.Diagnoses[0].Class != o.Diagnosis.Class || len(page.Checkpoints) != 1 {
				t.Fatal("wrong latest diagnosis page", kind, err)
			}
			summary := page.Checkpoints[0]
			if !summary.JournalHold || summary.RecoverySource != "" || summary.TenantNotice != nil {
				t.Fatal("journal hold lost outside page", kind)
			}
		}
		if _, err := s.CheckpointDamageDiagnoses(ctx, "viewer", current.MachineID); !errors.Is(err, ErrUnauthorized) {
			t.Fatal("tenant could read operator evidence", err)
		}
		list, err := s.List(ctx, "viewer", execProject)
		if err != nil || len(list) != 1 || list[0].CheckpointDamage != nil {
			t.Fatal("operator hold exposed to tenant", kind, err)
		}
		if _, _, err := s.FenceCheckpointDamage(ctx, "operator", execProject, current.MachineID, kind); !errors.Is(err, ErrConflict) {
			t.Fatal("expected journal hold to block fence", kind, err)
		}
		if got := damageMachineState(t, ctx, db, current.MachineID); got != "running/resuming/resuming/false/true/1" {
			t.Fatal("journal hold changed state or released reservations", got)
		}
	}
}

func TestCheckpointDamageFenceRequiresSourceExitedRevisionOne(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
	damageFenceCapable(t, ctx, db, current.NodeID, true)
	for _, tc := range []struct {
		name, phase string
		revision    int64
	}{
		{"claimed", "resume_claimed", 1},
		{"advanced", "source_exited", 2},
		{"missing", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ageDamageDiagnoses(t, ctx, db, current.CheckpointResume.Manifest.CheckpointID, 11*time.Minute)
			q, _, err := s.CheckpointDamageProbe(ctx, cert, current.OperationID, current.SHA256())
			if err != nil {
				t.Fatal(err)
			}
			d := damageDiagnosisKind(t, q.Resume.Manifest, q.Trigger, q.IssuedAt, "d1")
			d.OwnershipPhase, d.OwnershipRevision = tc.phase, tc.revision
			o := hostruntime.CheckpointDamageObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Diagnosis: d}
			if _, _, err := s.ObserveCheckpointDamage(ctx, cert, o); err != nil {
				t.Fatal("valid diagnostic observation refused", err)
			}
			cmd := hostruntime.CheckpointDamageFenceCommand{Version: 1, OperationID: strings.Repeat("f2", 16), Observation: o, IssuedAt: d.ObservedAt}
			receipt := hostruntime.CheckpointDamageFenceResult{Version: 1, Command: cmd, CommandSHA256: cmd.SHA256(), Diagnosis: d, CompletedAt: d.ObservedAt}
			if !cmd.Valid() || receipt.ValidFor(cmd) || receipt.SHA256() != "" {
				t.Fatal("invalid ownership produced a valid receipt or lost command compatibility")
			}
			list, err := s.List(ctx, "viewer", execProject)
			if err != nil || len(list) != 1 || list[0].CheckpointDamage == nil || list[0].CheckpointDamage.State != "diagnosed" || list[0].CheckpointDamage.FenceAvailable {
				t.Fatal("expected a single machine without a fence offer", err)
			}
			if _, _, err := s.FenceCheckpointDamage(ctx, "operator", execProject, current.MachineID, tc.name); !errors.Is(err, ErrConflict) {
				t.Fatal("expected fence conflict", err)
			}
			if got := damageMachineState(t, ctx, db, current.MachineID); got != "running/resuming/resuming/false/true/1" {
				t.Fatal("refusal changed machine, checkpoint or holds", got)
			}
		})
	}
	// A new pre-claim diagnosis can proceed. Refusal did not consume the key.
	recordDamage(t, s, db, ctx, cert, current, "d1")
	if _, replay, err := s.FenceCheckpointDamage(ctx, "operator", execProject, current.MachineID, "missing"); err != nil || replay {
		t.Fatal("fresh ownership refused", err, replay)
	}
	completeDamageFence(t, s, ctx, cert, false)
}

func TestCheckpointDamageFenceOperatorClassToPlatformAccount(t *testing.T) {
	testCheckpointDamageFenceIncident(t, false)
}

func TestCheckpointDamageFenceIncidentCommitFailure(t *testing.T) {
	testCheckpointDamageFenceIncident(t, true)
}

func testCheckpointDamageFenceIncident(t *testing.T, inject bool) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
	damageFenceCapable(t, ctx, db, current.NodeID, true)
	other := damageOtherNode(t, ctx, db)
	// No diagnosis yet: nothing to fence, and the tenant sees nothing.
	if _, _, e := s.FenceCheckpointDamage(ctx, "operator", execProject, current.MachineID, "f1"); !errors.Is(e, ErrConflict) {
		t.Fatal("fence without a diagnosis", e)
	}
	list, e := s.List(ctx, "operator", execProject)
	if e != nil || len(list) != 1 || list[0].CheckpointDamage != nil {
		t.Fatal("view before a diagnosis", e)
	}
	o := recordDamage(t, s, db, ctx, cert, current, "d4")
	// A node that does not advertise the fence is offered none.
	damageFenceCapable(t, ctx, db, current.NodeID, false)
	if list, e = s.List(ctx, "viewer", execProject); e != nil || list[0].CheckpointDamage == nil || list[0].CheckpointDamage.FenceAvailable {
		t.Fatalf("fence offered on an incapable node %+v %v", list[0].CheckpointDamage, e)
	}
	if _, _, e = s.FenceCheckpointDamage(ctx, "operator", execProject, current.MachineID, "f1"); !errors.Is(e, ErrConflict) {
		t.Fatal("fence admitted for an incapable node", e)
	}
	damageFenceCapable(t, ctx, db, current.NodeID, true)
	list, e = s.List(ctx, "viewer", execProject)
	if e != nil || list[0].CheckpointDamage == nil || *list[0].CheckpointDamage != (MachineCheckpointDamage{State: "diagnosed", Reason: checkpoint.DamageReasonIntegritySuspect, DiskDataPreserved: true, FenceAvailable: true, OperatorDisposal: true, QuotaAttribution: "project"}) {
		t.Fatalf("diagnosed view %+v %v", list[0].CheckpointDamage, e)
	}
	raw, _ := json.Marshal(list[0])
	if strings.Contains(string(raw), "inode") || strings.Contains(string(raw), checkpoint.DamageD4) || strings.Contains(string(raw), o.Diagnosis.Objects[0].Observed.SHA256) {
		t.Fatal("the tenant view carries host evidence", string(raw))
	}
	for _, actor := range []string{"viewer", "foreign", "admin"} {
		if _, _, e = s.FenceCheckpointDamage(ctx, actor, execProject, current.MachineID, "f1"); !errors.Is(e, ErrUnauthorized) {
			t.Fatal(actor, "fenced", e)
		}
	}
	before := damageMachineState(t, ctx, db, current.MachineID)
	f, replay, e := s.FenceCheckpointDamage(ctx, "operator", execProject, current.MachineID, "f1")
	if e != nil || replay || f.Notice.Reason != checkpoint.DamageReasonIntegritySuspect || !f.OperatorDisposal || f.Command.Observation.Probe.ChallengeID != o.Probe.ChallengeID {
		t.Fatal("fence admission", e)
	}
	again, replay, e := s.FenceCheckpointDamage(ctx, "operator", execProject, current.MachineID, "f1")
	if e != nil || !replay || again.OperationID != f.OperationID {
		t.Fatal("fence replay", e)
	}
	if _, _, e = s.FenceCheckpointDamage(ctx, "operator", execProject, current.MachineID, "f2"); !errors.Is(e, ErrConflict) {
		t.Fatal("a second fence", e)
	}
	// ShapeboxCheckpointDamageFencePending uses the checkpoint count.
	// The observed machine state alone cannot distinguish this wait.
	checkFenceCounts := func(pending, fenced int64) {
		t.Helper()
		snapshot, err := s.ObservabilitySnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		counts := stateCounts(snapshot.Checkpoints)
		waiting, ok := counts["damage_fencing"]
		finished, seen := counts["damage_fenced"]
		if !ok || !seen || waiting != pending || finished != fenced {
			t.Fatalf("damage fence counts pending=%d fenced=%d, want %d/%d", waiting, finished, pending, fenced)
		}
	}
	checkFenceCounts(1, 0)
	// Admission changes only the checkpoint row: holds and machine stay.
	if got := damageMachineState(t, ctx, db, current.MachineID); before != "running/resuming/resuming/false/true/1" || got != "running/resuming/damage_fencing/false/true/1" {
		t.Fatal("admission changed holds or the machine", before, got)
	}
	// Another node sees nothing and cannot authorize or complete.
	if next, e := s.NextCheckpointDamageFence(ctx, other); e != nil || next != nil {
		t.Fatal("another node's next", next, e)
	}
	if _, e = s.AuthorizeCheckpointDamageFence(ctx, other, f.CheckpointID, f.CommandSHA256); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("another node authorized", e)
	}
	if _, e = s.AuthorizeCheckpointDamageFence(ctx, cert, f.CheckpointID, strings.Repeat("0", 64)); !errors.Is(e, ErrConflict) {
		t.Fatal("another command authorized", e)
	}
	list, _ = s.List(ctx, "operator", execProject)
	if v := list[0].CheckpointDamage; v == nil || v.State != "fencing" || v.FenceAvailable || list[0].LifecycleOperationID != f.OperationID {
		t.Fatalf("fencing view %+v", v)
	}
	fence, result := completeDamageFence(t, s, ctx, cert, inject)
	if fence.OperationID != f.OperationID {
		t.Fatal("delivered another fence")
	}
	if _, replay, e = s.CompleteCheckpointDamageFence(ctx, cert, result); e != nil || !replay {
		t.Fatal("completion replay", e)
	}
	changed := result
	changed.CompletedAt = changed.CompletedAt.Add(time.Nanosecond)
	if _, _, e = s.CompleteCheckpointDamageFence(ctx, cert, changed); !errors.Is(e, ErrConflict) {
		t.Fatal("another receipt", e)
	}
	if _, _, e = s.CompleteCheckpointDamageFence(ctx, other, result); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("another node completed", e)
	}
	checkFenceCounts(0, 1)
	// Compute released, every disk and checkpoint hold kept.
	if got := damageMachineState(t, ctx, db, current.MachineID); got != "suspended/checkpoint_damaged/damage_fenced/true/true/1" {
		t.Fatal("fenced state", got)
	}
	// Q5: a D4 fence is a security incident: the node is cordoned by a
	// checkpoint_damage transition of the requester, and audited once.
	if got := damageNodeIncident(t, ctx, db, current.NodeID, current.MachineID); got != "true/false/checkpoint_damage/operator/active>cordoned/1" {
		t.Fatal("incident", got)
	}
	var resumeStatus, fenceStatus, event string
	if e = db.QueryRowContext(ctx, `SELECT (SELECT status FROM operations WHERE id=$1),(SELECT status FROM operations WHERE id=$2),(SELECT payload::text FROM outbox_events WHERE operation_id=$2 AND event_type='machine.checkpoint_damaged')`, current.OperationID, f.OperationID).Scan(&resumeStatus, &fenceStatus, &event); e != nil || resumeStatus != "canceled" || fenceStatus != "succeeded" {
		t.Fatal("operations", resumeStatus, fenceStatus, e)
	}
	var payload map[string]any
	if json.Unmarshal([]byte(event), &payload) != nil || payload["reason"] != checkpoint.DamageReasonIntegritySuspect || payload["disk_data_preserved"] != true || len(payload) != 5 || strings.Contains(event, "inode") {
		t.Fatal("tenant event", event)
	}
	// The strict resume paths no longer see a resuming row.
	if _, _, e = s.CheckpointDamageProbe(ctx, cert, current.OperationID, current.SHA256()); e == nil {
		t.Fatal("probe after the fence")
	}
	if _, _, e = s.AbortCheckpointResume(ctx, "operator", execProject, current.MachineID, "a1"); !errors.Is(e, ErrConflict) {
		t.Fatal("abort after the fence", e)
	}
	list, _ = s.List(ctx, "operator", execProject)
	if v := list[0].CheckpointDamage; v == nil || v.State != "fenced" || !v.DeleteAvailable || v.QuotaAttribution != "project" {
		t.Fatalf("fenced view %+v", v)
	}
	projectBefore, e := usageFor(ctx, db, "project_id", execProject)
	if e != nil {
		t.Fatal(e)
	}
	nodeBefore, e := usageFor(ctx, db, "node_id", current.NodeID)
	if e != nil || projectBefore.DiskMiB == 0 {
		t.Fatal(e, projectBefore)
	}
	// Q7: the tenant's delete hands the bytes to an operator.
	if _, _, e = s.DeleteCheckpointMachine(ctx, "viewer", execProject, current.MachineID, "d1"); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer deleted", e)
	}
	deleted, _, e := s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "d1")
	if e != nil {
		t.Fatal("delete", e)
	}
	var deletionID string
	if err := db.QueryRowContext(ctx, `SELECT id FROM operations WHERE project_id=$1 AND action='machine.checkpoint.delete' AND idempotency_key='d1'`, execProject).Scan(&deletionID); err != nil || deleted.AdmissionOperationID != deletionID {
		t.Fatal("delete operation correlation", err)
	}
	if again, replay, e := s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "d1"); e != nil || !replay || again.AdmissionOperationID != deletionID {
		t.Fatal("delete replay", e)
	}
	if _, _, e = s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "d2"); !errors.Is(e, ErrConflict) {
		t.Fatal("a second delete", e)
	}
	if got := damageMachineState(t, ctx, db, current.MachineID); got != "suspended/awaiting_operator_disposal/damage_fenced/true/true/1" {
		t.Fatal("awaiting state: holds must stay unreleased", got)
	}
	projectAfter, e := usageFor(ctx, db, "project_id", execProject)
	if e != nil {
		t.Fatal(e)
	}
	nodeAfter, e := usageFor(ctx, db, "node_id", current.NodeID)
	if e != nil || nodeAfter != nodeBefore {
		t.Fatal("node accounting changed", nodeBefore, nodeAfter, e)
	}
	if projectAfter.DiskMiB != 0 || projectAfter.Machines != projectBefore.Machines-1 || projectAfter.VCPUs != 0 {
		t.Fatal("the project still pays for the operator's hold", projectBefore, projectAfter)
	}
	list, _ = s.List(ctx, "operator", execProject)
	if v := list[0].CheckpointDamage; v == nil || v.State != "awaiting_operator_disposal" || v.QuotaAttribution != "platform" || v.DeleteAvailable {
		t.Fatalf("awaiting view %+v", v)
	}
	// The ordinary machine delete still refuses while a hold remains (§4.2).
	if _, _, e = s.Delete(ctx, "operator", execProject, current.MachineID, "plain"); e == nil {
		t.Fatal("machine delete with a held checkpoint")
	}
	report, e := s.CheckpointDamageDiagnoses(ctx, "admin", current.MachineID)
	if e != nil || len(report.Fences) != 1 || report.Fences[0].State != "awaiting_operator_disposal" || report.Fences[0].QuotaAttribution != "platform" || report.Fences[0].Class != checkpoint.DamageD4 {
		t.Fatalf("operator report %+v %v", report.Fences, e)
	}
	// Retained: no DELETE or TRUNCATE; the command, receipt and delete
	// are written once.
	for _, stmt := range []string{`DELETE FROM checkpoint_damage_fences`, `TRUNCATE checkpoint_damage_fences`, `UPDATE checkpoint_damage_fences SET reason='artifact_damaged'`, `UPDATE checkpoint_damage_fences SET receipt=NULL,completed_at=NULL`, `UPDATE checkpoint_damage_fences SET deletion_requested_at=clock_timestamp()`} {
		if _, e = db.ExecContext(ctx, stmt); e == nil {
			t.Fatal(stmt, "accepted")
		}
	}
}

func TestCheckpointDamageFenceTypedClassesAndD5Persistence(t *testing.T) {
	testCheckpointDamageFenceTyped(t, false)
}

func TestCheckpointDamageFenceTypedCommitFailure(t *testing.T) {
	testCheckpointDamageFenceTyped(t, true)
}

func testCheckpointDamageFenceTyped(t *testing.T, inject bool) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
	damageFenceCapable(t, ctx, db, current.NodeID, true)
	// Two D5 diagnoses taken minutes apart in real time are not persistent
	// (Q4e: 3 diagnoses at least 10 minutes apart by their own clock): the
	// machine stays held, with the reason shown and no fence.
	old := recordDamage(t, s, db, ctx, cert, current, "d5")
	recordDamage(t, s, db, ctx, cert, current, "d5")
	list, e := s.List(ctx, "operator", execProject)
	if e != nil || list[0].CheckpointDamage == nil || list[0].CheckpointDamage.State != "diagnosed" || list[0].CheckpointDamage.FenceAvailable || list[0].CheckpointDamage.Reason != checkpoint.DamageReasonArtifactUnreadable {
		t.Fatalf("held D5 view %+v %v", list[0].CheckpointDamage, e)
	}
	if _, _, e = s.FenceCheckpointDamage(ctx, "operator", execProject, current.MachineID, "f1"); !errors.Is(e, ErrConflict) {
		t.Fatal("a transient read failure fenced", e)
	}
	// A later D2 with no authentic pair: fenced as lost, typed class.
	recordDamage(t, s, db, ctx, cert, current, "d2-lost")
	f, _, e := s.FenceCheckpointDamage(ctx, "operator", execProject, current.MachineID, "f1")
	if e != nil || f.OperatorDisposal || f.Notice != (checkpoint.DamageTenantNotice{Reason: checkpoint.DamageReasonArtifactDamaged, DiskDataPreserved: false}) {
		t.Fatal("lost fence", e, f.Notice)
	}
	if _, _, err := s.authorizeDamageInspection(ctx, cert, f.CheckpointID, strings.Repeat("c", 64), strings.Repeat("cd", 16)); !errors.Is(err, ErrConflict) {
		t.Fatal("pending fence inspection", err)
	}
	_, receipt := completeDamageFence(t, s, ctx, cert, inject)
	if got := damageMachineState(t, ctx, db, current.MachineID); got != "suspended/checkpoint_lost/damage_fenced/true/true/1" {
		t.Fatal("lost state", got)
	}
	if !inject {
		testDamageInspectionAuthority(t, s, db, ctx, cert, current, receipt, old)
		testDamageHistoryView(t, s, db, ctx, current, old)
	}
	// A typed class is no security incident.
	if got := damageNodeIncident(t, ctx, db, current.NodeID, current.MachineID); got != "false/false/capacity/admin/unconfigured>active/0" {
		t.Fatal("a typed class opened an incident", got)
	}
	list, _ = s.List(ctx, "operator", execProject)
	if v := list[0].CheckpointDamage; v == nil || v.State != "fenced" || v.DeleteAvailable || v.DiskDataPreserved {
		t.Fatalf("lost view %+v", v)
	}
	// The typed damaged collection is slice S4: delete refuses, nothing
	// changes, and the project keeps paying for its own typed hold.
	projectBefore, _ := usageFor(ctx, db, "project_id", execProject)
	if _, _, e = s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "d1"); !errors.Is(e, ErrConflict) {
		t.Fatal("typed-class delete before S4", e)
	}
	if projectAfter, _ := usageFor(ctx, db, "project_id", execProject); projectAfter != projectBefore {
		t.Fatal("a refused delete changed the quota")
	}
	if got := damageMachineState(t, ctx, db, current.MachineID); got != "suspended/checkpoint_lost/damage_fenced/true/true/1" {
		t.Fatal("refused delete changed state", got)
	}
}

// A fence delivered to a helper whose receipt re-ran another diagnosis is
// refused: the receipt must observe exactly the accepted diagnosis.
func TestCheckpointDamageFenceRefusesChangedDamage(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
	damageFenceCapable(t, ctx, db, current.NodeID, true)
	recordDamage(t, s, db, ctx, cert, current, "d1")
	if _, _, e := s.FenceCheckpointDamage(ctx, "operator", execProject, current.MachineID, "f1"); e != nil {
		t.Fatal(e)
	}
	next, e := s.NextCheckpointDamageFence(ctx, cert)
	if e != nil || next == nil {
		t.Fatal(e)
	}
	d := damageDiagnosisKind(t, next.Command.Resume().Manifest, checkpoint.DamageTriggerResumePreclaim, time.Now().UTC(), "d2-lost")
	r := hostruntime.CheckpointDamageFenceResult{Version: 1, Command: next.Command, CommandSHA256: next.CommandSHA256, Diagnosis: d, CompletedAt: d.ObservedAt}
	if r.ValidFor(next.Command) {
		t.Fatal("a changed diagnosis is a valid receipt")
	}
	if _, _, e = s.CompleteCheckpointDamageFence(ctx, cert, r); !errors.Is(e, ErrInvalid) {
		t.Fatal("changed damage completed", e)
	}
	if got := damageMachineState(t, ctx, db, current.MachineID); !strings.HasPrefix(got, "running/resuming/damage_fencing/false/") {
		t.Fatal("refused completion changed state", got)
	}
}

// rv995: the completion binds the receipt to the admitted command, and the
// Q5 incident cordons only an active node: a node already draining keeps its
// mode and gets no maintenance transition, while the incident is still
// audited with the mode it found.
func TestCheckpointDamageFenceReceiptBindingAndDrainingNode(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
	damageFenceCapable(t, ctx, db, current.NodeID, true)
	recordDamage(t, s, db, ctx, cert, current, "d4")
	if _, _, e := s.FenceCheckpointDamage(ctx, "operator", execProject, current.MachineID, "f1"); e != nil {
		t.Fatal(e)
	}
	next, e := s.NextCheckpointDamageFence(ctx, cert)
	if e != nil || next == nil {
		t.Fatal(e)
	}
	// A self-consistent receipt of another fence command for the same
	// checkpoint is refused and changes nothing.
	otherCmd := next.Command
	otherCmd.OperationID = strings.Repeat("e7", 16)
	d := otherCmd.Observation.Diagnosis
	d.ObservedAt = time.Now().UTC()
	foreign := hostruntime.CheckpointDamageFenceResult{Version: 1, Command: otherCmd, CommandSHA256: otherCmd.SHA256(), Diagnosis: d, CompletedAt: d.ObservedAt}
	if !foreign.ValidFor(otherCmd) {
		t.Fatal("receipt fixture")
	}
	if _, _, e = s.CompleteCheckpointDamageFence(ctx, cert, foreign); !errors.Is(e, ErrConflict) {
		t.Fatal("a receipt of another command completed the fence", e)
	}
	if got := damageMachineState(t, ctx, db, current.MachineID); !strings.HasPrefix(got, "running/resuming/damage_fencing/false/") {
		t.Fatal("refused completion changed state", got)
	}
	if _, e = db.ExecContext(ctx, `UPDATE node_capacities SET maintenance=true,drain_only=true WHERE node_id=$1`, current.NodeID); e != nil {
		t.Fatal(e)
	}
	completeDamageFence(t, s, ctx, cert, false)
	// A completed fence leaves the node's queue.
	if again, e := s.NextCheckpointDamageFence(ctx, cert); e != nil || again != nil {
		t.Fatal("a completed fence is delivered again", again, e)
	}
	if got := damageNodeIncident(t, ctx, db, current.NodeID, current.MachineID); got != "true/true/capacity/admin/unconfigured>active/1" {
		t.Fatal("a draining node was re-moded or its incident lost", got)
	}
	var sequence sql.NullInt64
	if e = db.QueryRowContext(ctx, `SELECT incident_sequence FROM checkpoint_damage_fences WHERE machine_id=$1`, current.MachineID).Scan(&sequence); e != nil || sequence.Valid {
		t.Fatal("adopted existing drain", e)
	}
	var mode string
	if e = db.QueryRowContext(ctx, `SELECT details->>'node_mode' FROM audit_events WHERE action='checkpoint.damage.incident' AND target_id=$1`, current.MachineID).Scan(&mode); e != nil || mode != NodeModeDraining {
		t.Fatal("incident node_mode", mode, e)
	}
}

// damageNodeIncident reads the node's maintenance flags, its latest
// transition and the machine's incident audit events.
func damageNodeIncident(t *testing.T, ctx context.Context, db *sql.DB, node, machine string) string {
	t.Helper()
	var out string
	if e := db.QueryRowContext(ctx, `SELECT c.maintenance::text||'/'||c.drain_only::text||'/'||COALESCE((SELECT source||'/'||actor_id||'/'||from_mode||'>'||to_mode FROM node_maintenance_transitions WHERE node_id=$1 ORDER BY sequence DESC LIMIT 1),'none/none/none')||'/'||(SELECT count(*) FROM audit_events WHERE action='checkpoint.damage.incident' AND target_id=$2)::text FROM node_capacities c WHERE c.node_id=$1`, node, machine).Scan(&out); e != nil {
		t.Fatal(e)
	}
	return out
}

// damageFenceCapable sets or clears the node's damage fence capability, as
// its heartbeat would.
func damageFenceCapable(t *testing.T, ctx context.Context, db *sql.DB, node string, on bool) {
	t.Helper()
	q := `UPDATE nodes SET capabilities=COALESCE(capabilities,'{}'::jsonb)-$2::text WHERE id=$1`
	if on {
		q = `UPDATE nodes SET capabilities=COALESCE(capabilities,'{}'::jsonb)||jsonb_build_object($2::text,1) WHERE id=$1`
	}
	if _, e := db.ExecContext(ctx, q, node, CheckpointDamageFenceCapability); e != nil {
		t.Fatal(e)
	}
}

// usageFor is the quota a project or node is charged.
func usageFor(ctx context.Context, db *sql.DB, column, key string) (Quota, error) {
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		return Quota{}, e
	}
	defer tx.Rollback()
	return usage(ctx, tx, column, key)
}

func TestCheckpointJournalHoldBlocksDelayedResume(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, receipt := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
	id := current.CheckpointResume.Manifest.CheckpointID
	next, e := s.NextCheckpoint(ctx, cert)
	if e != nil || next == nil || next.ID != id {
		t.Fatal("missing initial delivery", e)
	}
	rq, _, e := s.CheckpointRefusalProbe(ctx, cert, current.OperationID, current.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	compat := rq.Resume.CurrentCompatibility
	compat.CPUFingerprintSHA256 = strings.Repeat("f", 64)
	refused := hostruntime.CheckpointResumeRefusalResult{Version: 1, Probe: rq, RequestSHA256: rq.SHA256(), CurrentCompatibility: compat, SourceExit: next.SuspendReceipt.SourceExit, OwnershipRevision: 1, ObservedAt: rq.IssuedAt, Classification: hostruntime.CheckpointResumeRefusalClassification}
	if !refused.ValidFor(rq) {
		t.Fatal("invalid refusal fixture")
	}
	for _, kind := range []string{"journal", "d1"} {
		o := recordDamage(t, s, db, ctx, cert, current, kind)
		if _, replay, err := s.ObserveCheckpointDamage(ctx, cert, o); err != nil || !replay {
			t.Fatal("diagnosis replay", kind, err)
		}
		if next, err := s.NextCheckpoint(ctx, cert); err != nil || next != nil {
			t.Fatal("held command redelivered", kind, err)
		}
		if _, err := s.AuthorizeResume(ctx, cert, id, current.SHA256()); !errors.Is(err, ErrConflict) {
			t.Fatal("resume grant", kind, err)
		}
		if _, _, err := s.CompleteResume(ctx, cert, receipt); !errors.Is(err, ErrConflict) {
			t.Fatal("late resume", kind, err)
		}
		if _, _, err := s.ObserveCheckpointRefusal(ctx, cert, refused); !errors.Is(err, ErrConflict) {
			t.Fatal("late refusal", kind, err)
		}
		if _, _, err := s.CheckpointRefusalProbe(ctx, cert, current.OperationID, current.SHA256()); !errors.Is(err, ErrConflict) {
			t.Fatal("refusal probe", kind, err)
		}
		if got := damageMachineState(t, ctx, db, current.MachineID); got != "running/resuming/resuming/false/true/1" {
			t.Fatal("state or reservations changed", kind, got)
		}
	}
}

func TestCheckpointDamageFenceStoredBinding(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
	damageFenceCapable(t, ctx, db, current.NodeID, true)
	recordDamage(t, s, db, ctx, cert, current, "d4")
	f, _, err := s.FenceCheckpointDamage(ctx, "operator", execProject, current.MachineID, "f1")
	if err != nil {
		t.Fatal(err)
	}
	// Alter only the SELECT projection. The retained row and its
	// immutability trigger must stay intact.
	check := func() {
		t.Helper()
		for _, column := range []string{"checkpoint_id", "machine_id", "node_id", "project_id", "resume_operation_id", "challenge_id", "class", "operation_id", "reason", "disk_data_preserved", "operator_disposal"} {
			expr := column + " || '_other'"
			if column == "disk_data_preserved" || column == "operator_disposal" {
				expr = "NOT " + column
			}
			cols := strings.Split(checkpointDamageFenceColumns, ",")
			for i, name := range cols {
				if name == column {
					cols[i] = expr
				}
			}
			if _, e := scanCheckpointDamageFence(db.QueryRowContext(ctx, `SELECT `+strings.Join(cols, ",")+` FROM checkpoint_damage_fences WHERE checkpoint_id=$1`, f.CheckpointID)); !errors.Is(e, ErrConflict) {
				t.Fatal("inconsistent fence", column, e)
			}
		}
	}
	check()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	r, err := checkpointNode(ctx, tx, cert, f.CheckpointID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = checkpointDamageFenceCurrent(ctx, tx, r, f); err != nil {
		t.Fatal("current fence", err)
	}
	other := f
	other.Command.Observation.Probe.Resume.Identity.AssignmentID = strings.Repeat("a", 32)
	other.Command.Observation.RequestSHA256 = other.Command.Observation.Probe.SHA256()
	other.CommandSHA256 = other.Command.SHA256()
	if other.CommandSHA256 == "" || other.CommandSHA256 == f.CommandSHA256 {
		t.Fatal("expected a distinct valid fence for another assignment")
	}
	if _, err = checkpointDamageFenceCurrent(ctx, tx, r, other); !errors.Is(err, ErrConflict) {
		t.Fatal("wrong resume", err)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if got := damageMachineState(t, ctx, db, current.MachineID); got != "running/resuming/damage_fencing/false/true/1" {
		t.Fatal("changed reservation", got)
	}
	_, receipt := completeDamageFence(t, s, ctx, cert, false)
	// A stale assignment must not transfer the retained charges, even if
	// the operation ID still matches. Leave the persisted machine intact.
	stale, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stale.Rollback()
	m, err := scanMachine(stale.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 FOR UPDATE`, current.MachineID))
	if err != nil {
		t.Fatal(err)
	}
	if !damageResumeAssigned(m, r.ResumeCommand) {
		t.Fatal("missing fenced assignment")
	}
	m.AssignmentEpoch++
	if _, _, err = s.deleteDamagedCheckpointMachine(ctx, stale, execProject, "stale", nil, nil, m); !errors.Is(err, ErrConflict) {
		t.Fatal("stale quota transfer", err)
	}
	if err = stale.Rollback(); err != nil {
		t.Fatal(err)
	}
	drift, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer drift.Rollback()
	if _, err = drift.ExecContext(ctx, "CREATE TEMP TABLE checkpoint_damage_diagnoses ON COMMIT DROP AS SELECT * FROM checkpoint_damage_diagnoses"); err != nil {
		t.Fatal(err)
	}
	if _, err = drift.ExecContext(ctx, "UPDATE pg_temp.checkpoint_damage_diagnoses SET diagnosis_sha256=repeat('f',64) WHERE checkpoint_id=$1", f.CheckpointID); err != nil {
		t.Fatal(err)
	}
	m, err = scanMachine(drift.QueryRowContext(ctx, "SELECT "+machineColumns+" FROM machines WHERE id=$1 FOR UPDATE", current.MachineID))
	if err != nil {
		t.Fatal(err)
	}
	if _, op, err := s.deleteDamagedCheckpointMachine(ctx, drift, execProject, "history", make([]byte, 32), []byte("{}"), m); !errors.Is(err, ErrConflict) || op != "" {
		t.Fatal("unverified quota transfer", err)
	}
	var retained bool
	if err = drift.QueryRowContext(ctx, "SELECT deletion_operation_id IS NULL FROM checkpoint_damage_fences WHERE checkpoint_id=$1", f.CheckpointID).Scan(&retained); err != nil || !retained {
		t.Fatal("changed attribution", err)
	}
	if err = drift.Rollback(); err != nil {
		t.Fatal(err)
	}
	check()
	if _, replay, err := s.CompleteCheckpointDamageFence(ctx, cert, receipt); err != nil || !replay {
		t.Fatal("receipt replay", err)
	}
}

func TestCheckpointDamageManifestFallback(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
	damageFenceCapable(t, ctx, db, current.NodeID, true)
	q, _, err := s.CheckpointDamageProbe(ctx, cert, current.OperationID, current.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	o := damageObservationFor(q)
	d := &o.Diagnosis
	bindCandidateJournal(t, ctx, db, d)
	d.SourceData = checkpoint.SourceDiskObservation{Status: checkpoint.SourceDiskMissing}
	d.Objects[5] = checkpoint.ObjectObservation{Name: checkpoint.ProvenanceObjectName, State: checkpoint.ObjectMissing}
	d.Class = checkpoint.DeriveDamageClass(d.Objects, d.Directory)
	m := q.Resume.Manifest
	for i, a := range []checkpoint.Artifact{m.Artifacts.Root, m.Artifacts.Data} {
		id := checkpoint.ObjectIdentity{Bytes: a.Bytes, SHA256: a.SHA256}
		d.Objects[i].Expected = id
		id.Device, id.Inode, id.Mode, id.Links = 1, uint64(10+i), 0100600, 1
		d.Objects[i].Observed = &id
	}
	// A syntactically valid "intact" report with the wrong DATA length
	// cannot consume the challenge or create a recovery offer.
	d.Objects[1].Observed.Bytes++
	if !o.ValidFor(q) || d.Class != checkpoint.DamageD6 {
		t.Fatal("invalid fallback fixture")
	}
	if _, _, err = s.ObserveCheckpointDamage(ctx, cert, o); !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted conflicting disk size", err)
	}
	var recorded bool
	if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_damage_diagnoses WHERE challenge_id=$1)`, q.ChallengeID).Scan(&recorded); err != nil || recorded {
		t.Fatal("invalid observation retained", err)
	}
	d.Objects[1].Observed.Bytes--
	if _, replay, err := s.ObserveCheckpointDamage(ctx, cert, o); err != nil || replay {
		t.Fatal("valid legacy pair", err)
	}
	report, err := s.CheckpointDamageDiagnoses(ctx, "admin", current.MachineID)
	if err != nil || len(report.Checkpoints) != 1 || report.Checkpoints[0].RecoverySource != checkpoint.DamageSourceCheckpointDisks {
		t.Fatal("operator source", err)
	}
	list, err := s.List(ctx, "viewer", execProject)
	if err != nil || len(list) != 1 || list[0].CheckpointDamage == nil || !list[0].CheckpointDamage.DiskDataPreserved || !list[0].CheckpointDamage.FenceAvailable {
		t.Fatal("tenant notice", err)
	}
	f, _, err := s.FenceCheckpointDamage(ctx, "operator", execProject, current.MachineID, "legacy")
	if err != nil || !f.OperatorDisposal || !f.Notice.DiskDataPreserved {
		t.Fatal("legacy policy", err)
	}
	_, receipt := completeDamageFence(t, s, ctx, cert, false)
	checkDamageCandidate(t, s, ctx, db, current, receipt, checkpoint.DamageSourceCheckpointDisks)
	if got := damageMachineState(t, ctx, db, current.MachineID); got != "suspended/checkpoint_damaged/damage_fenced/true/true/1" {
		t.Fatal("legacy holds", got)
	}
	checkReservedDamageRecovery(t, s, db, ctx, cert, current, receipt, checkpoint.DamageSourceCheckpointDisks)
}

func testDamageInspectionAuthority(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, current Command, receipt hostruntime.CheckpointDamageFenceResult, old hostruntime.CheckpointDamageObservation) {
	t.Helper()
	onCheckpointBoot(t, ctx, db, current.NodeID, current.CheckpointResume.Manifest.Compatibility)
	id, sha, challenge := receipt.Diagnosis.CheckpointID, receipt.SHA256(), strings.Repeat("cd", 16)
	other := damageOtherNode(t, ctx, db)
	refuse := func(leaf *x509.Certificate, checkpointID, pin, nonce string, want error) {
		t.Helper()
		c, g, err := s.authorizeDamageInspection(ctx, leaf, checkpointID, pin, nonce)
		if !errors.Is(err, want) || c.History != nil || c.Challenge != "" || g.Signature != "" {
			t.Fatal("unexpected inspection authority", err)
		}
	}
	refuse(other, id, sha, challenge, ErrUnauthorized)
	refuse(cert, strings.Repeat("9", 32), sha, challenge, ErrUnauthorized)
	refuse(cert, id, receipt.CommandSHA256, challenge, ErrConflict)
	refuse(cert, id, sha, old.Probe.ChallengeID, ErrConflict)
	refuse(cert, id, sha, "", ErrInvalid)
	policy := checkpoint.DefaultDamagePolicy()
	policy.D5SpacingSeconds++
	if err := s.SetCheckpointDamagePolicy(policy); err != nil {
		t.Fatal(err)
	}
	gen := current.CheckpointResume.Identity.NodeGenerationSHA256
	before, err := usageFor(ctx, db, "project_id", execProject)
	if err != nil {
		t.Fatal(err)
	}
	for _, commit := range []bool{false, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		c, g, e := fault.authorizeDamageInspection(ctx, cert, id, sha, challenge)
		if !errors.Is(e, errReleaseCommit) || c.History != nil || g.Signature != "" {
			t.Fatal("unconfirmed inspection", commit, e)
		}
	}
	var saved []byte
	var first string
	exchange := func(ctx context.Context, pin string, fetch func(context.Context, string) (io.ReadCloser, error)) (hostruntime.CheckpointDamageInspection, executiongrant.Grant, error) {
		return hostruntime.RequestDamageInspectionFixture(ctx, s.signer.PublicKey(), current.NodeID, gen, id, pin, fetch)
	}
	issue := func(call context.Context, nonce string) (io.ReadCloser, error) {
		c, g, e := s.authorizeDamageInspection(call, cert, id, sha, nonce)
		if e != nil {
			return nil, e
		}
		raw, e := hostruntime.EncodeDamageInspection(c, g)
		if e != nil {
			return nil, e
		}
		if saved == nil {
			saved = raw
			first = nonce
		}
		return io.NopCloser(bytes.NewReader(raw)), nil
	}
	inspection, grant, err := exchange(ctx, sha, issue)
	if err != nil || len(inspection.History) != 3 || inspection.History[0].SHA256() != old.SHA256() || inspection.Fence.SHA256() != sha || inspection.Policy != policy ||
		inspection.VerifyGrant(s.signer.PublicKey(), current.NodeID, gen, first, grant, time.Now().UTC()) != nil {
		t.Fatal("retained inspection", err)
	}
	if inspectionGrantCurrent(grant, grant.Payload.ExpiresAt) || inspectionGrantCurrent(grant, grant.Payload.IssuedAt.Add(-time.Nanosecond)) || !inspectionGrantCurrent(grant, grant.Payload.IssuedAt) {
		t.Fatal("inspection grant time boundary")
	}
	for _, kind := range []string{"replay", "other_receipt", "cancel_after_issue"} {
		t.Run(kind, func(t *testing.T) {
			call, cancel := context.WithCancel(ctx)
			defer cancel()
			pin := sha
			if kind == "other_receipt" {
				pin = receipt.CommandSHA256
			}
			delivered := false
			got, g, e := exchange(call, pin, func(inner context.Context, nonce string) (io.ReadCloser, error) {
				if nonce == first {
					t.Fatal("reused inspection nonce")
				}
				if kind == "replay" {
					delivered = true
					return io.NopCloser(bytes.NewReader(saved)), nil
				}
				body, e := issue(inner, nonce)
				if e != nil {
					t.Fatal(e)
				}
				delivered = true
				if kind == "cancel_after_issue" {
					cancel()
				}
				return body, nil
			})
			if !delivered || e == nil || got.History != nil || g.Signature != "" {
				t.Fatal("accepted inconsistent delivery", kind, e)
			}
		})
	}
	if after, e := usageFor(ctx, db, "project_id", execProject); e != nil || after != before {
		t.Fatal("inspection changed project usage", e)
	}
	if got := damageMachineState(t, ctx, db, current.MachineID); got != "suspended/checkpoint_lost/damage_fenced/true/true/1" {
		t.Fatal("changed hold", got)
	}
	inspection.History = inspection.History[1:]
	if inspection.VerifyGrant(s.signer.PublicKey(), current.NodeID, gen, first, grant, time.Now().UTC()) == nil {
		t.Fatal("accepted truncated inspection")
	}
}

// Simulate inconsistent retained rows in a disposable transaction only.
// Even a valid latest observation cannot repair an earlier journal hold.
func testDamageHistoryView(t *testing.T, s *Store, db *sql.DB, ctx context.Context, c Command, old hostruntime.CheckpointDamageObservation) {
	t.Helper()
	for _, kind := range []string{"valid", "digest", "journal", "assignment", "newer", "missing"} {
		t.Run(kind, func(t *testing.T) {
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			m, err := scanMachine(tx.QueryRowContext(ctx, "SELECT "+machineColumns+" FROM machines WHERE id=$1", c.MachineID))
			if err != nil {
				t.Fatal(err)
			}
			o := old
			switch kind {
			case "journal":
				o.Diagnosis = damageDiagnosisKind(t, o.Probe.Resume.Manifest, o.Probe.Trigger, o.Probe.IssuedAt, "journal")
			case "assignment":
				o.Probe.Resume.Identity.AssignmentID = strings.Repeat("a", 32)
				o.RequestSHA256 = o.Probe.SHA256()
			}
			if !validDamageReport(o) {
				t.Fatal("invalid fixture")
			}
			body, err := json.Marshal(o)
			if err != nil {
				t.Fatal(err)
			}
			sha := o.Diagnosis.SHA256()
			if kind == "digest" {
				sha = strings.Repeat("f", 64)
			}
			// Shadow the table for this connection without touching the
			// retained rows or switching off their immutability trigger.
			if _, err = tx.ExecContext(ctx, "CREATE TEMP TABLE checkpoint_damage_diagnoses ON COMMIT DROP AS SELECT * FROM checkpoint_damage_diagnoses WHERE $1", kind != "missing"); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.ExecContext(ctx, "UPDATE pg_temp.checkpoint_damage_diagnoses SET observation=$1,class=$2,diagnosis_sha256=$3,recorded_at=CASE WHEN $4 THEN clock_timestamp() ELSE recorded_at END WHERE challenge_id=$5", string(body), o.Diagnosis.Class, sha, kind == "newer", o.Probe.ChallengeID); err != nil {
				t.Fatal(err)
			}
			f, err := scanCheckpointDamageFence(tx.QueryRowContext(ctx, "SELECT "+checkpointDamageFenceColumns+" FROM checkpoint_damage_fences WHERE checkpoint_id=$1", o.Diagnosis.CheckpointID))
			if err != nil {
				t.Fatal(err)
			}
			history, err := checkpointDamageHistory(ctx, tx, f)
			if kind == "valid" {
				if err != nil || len(history) != 3 || history[0].SHA256() != old.SHA256() || history[2].SHA256() != f.Command.Observation.SHA256() {
					t.Fatal("wrong accepted history", err)
				}
			} else if !errors.Is(err, ErrConflict) || history != nil {
				t.Fatal("partial or accepted history", err)
			}
			if err = s.checkpointDamageView(ctx, tx, &m); err != nil {
				t.Fatal(err)
			}
			if (m.CheckpointDamage != nil) != (kind == "valid") {
				t.Fatalf("tenant notice with %s history: %+v", kind, m.CheckpointDamage)
			}
		})
	}
}
