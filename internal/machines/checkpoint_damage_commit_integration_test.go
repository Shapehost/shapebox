//go:build integration

package machines

import (
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestCheckpointDamageCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	c, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "damage")
	damageFenceCapable(t, ctx, db, c.NodeID, true)
	before := damageMachineState(t, ctx, db, c.MachineID)
	checkpointID := c.CheckpointResume.Manifest.CheckpointID
	var id string
	for _, commit := range []bool{false, true, true} {
		q, g, err := unconfirmedRelease(t, ctx, s, commit).CheckpointDamageProbe(ctx, cert, c.OperationID, c.SHA256())
		checkRecoveryError(t, "damage probe", err, q, g)
		var current string
		err = db.QueryRowContext(ctx, `SELECT COALESCE((SELECT challenge_id FROM checkpoint_damage_probes WHERE checkpoint_id=$1),'')`, checkpointID).Scan(&current)
		if err != nil || (current != "") != commit || (id != "" && current != id) {
			t.Fatal("challenge persistence", commit, err)
		}
		id = current
	}
	q, g, err := s.CheckpointDamageProbe(ctx, cert, c.OperationID, c.SHA256())
	if err != nil || q.ChallengeID != id || g.Payload.CommandSHA256 != q.SHA256() {
		t.Fatal("probe retry", err)
	}
	input := hostruntime.CheckpointDamageObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Diagnosis: damageDiagnosisKind(t, q.Resume.Manifest, q.Trigger, q.IssuedAt, "d4")}
	for _, commit := range []bool{false, true, true} {
		got, replay, err := unconfirmedRelease(t, ctx, s, commit).ObserveCheckpointDamage(ctx, cert, input)
		checkRecoveryError(t, "damage diagnosis", err, got, replay)
		report, err := s.CheckpointDamageDiagnoses(ctx, "admin", c.MachineID)
		n := 0
		if commit {
			n = 1
		}
		if err != nil || len(report.Diagnoses) != n || (commit && report.Diagnoses[0].ChallengeID != id) || damageMachineState(t, ctx, db, c.MachineID) != before {
			t.Fatal("diagnosis persistence", commit, err)
		}
	}
	got, replay, err := s.ObserveCheckpointDamage(ctx, cert, input)
	if err != nil || !replay || got.SHA256() != input.SHA256() {
		t.Fatal("diagnosis replay", err)
	}
	initial := auditCount(t, ctx, db)
	admit := func(store *Store) (CheckpointDamageFenceOperation, bool, error) {
		return store.FenceCheckpointDamage(ctx, "operator", execProject, c.MachineID, "fence")
	}
	var operation string
	for _, commit := range []bool{false, true, true} {
		f, replay, err := admit(unconfirmedRelease(t, ctx, s, commit))
		checkRecoveryError(t, "fence admission", err, f, replay)
		var current string
		var requested int
		err = db.QueryRowContext(ctx, `SELECT COALESCE((SELECT operation_id FROM checkpoint_damage_fences WHERE checkpoint_id=$1),''),
 (SELECT count(*) FROM outbox_events JOIN checkpoint_damage_fences USING(operation_id) WHERE checkpoint_id=$1 AND event_type='operation.requested')`, checkpointID).Scan(&current, &requested)
		n, state := 0, before
		if commit {
			n, state = 1, "running/resuming/damage_fencing/false/true/1"
		}
		if err != nil || (current != "") != commit || (operation != "" && operation != current) || requested != n || auditCount(t, ctx, db) != initial+n || damageMachineState(t, ctx, db, c.MachineID) != state {
			t.Fatal("fence persistence", commit, requested, err)
		}
		operation = current
	}
	f, replay, err := admit(s)
	if err != nil || !replay || f.OperationID != operation || f.Command.Observation.SHA256() != input.SHA256() {
		t.Fatal("fence retry", err)
	}
	for _, commit := range []bool{false, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		next, err := fault.NextCheckpointDamageFence(ctx, cert)
		checkRecoveryError(t, "fence delivery", err, next)
		grant, err := fault.AuthorizeCheckpointDamageFence(ctx, cert, checkpointID, f.CommandSHA256)
		checkRecoveryError(t, "fence grant", err, grant)
	}
	checkViews := func(state string) {
		t.Helper()
		for _, commit := range []bool{false, true} {
			report, err := unconfirmedRelease(t, ctx, s, commit).CheckpointDamageDiagnoses(ctx, "admin", c.MachineID)
			checkRecoveryError(t, "operator report", err, report)
		}
		report, err := s.CheckpointDamageDiagnoses(ctx, "admin", c.MachineID)
		if err != nil || len(report.Diagnoses) != 1 || len(report.Fences) != 1 || report.Fences[0].State != state || report.Fences[0].OperationID != operation {
			t.Fatal("report retry", state, err)
		}
		list, err := s.List(ctx, "viewer", execProject)
		if err != nil || len(list) != 1 || list[0].CheckpointDamage == nil || list[0].CheckpointDamage.State != state {
			t.Fatal("tenant state", state, err)
		}
	}
	checkViews("fencing")
	completeDamageFence(t, s, ctx, cert, true)
	checkViews("fenced")
	if damageMachineState(t, ctx, db, c.MachineID) != "suspended/checkpoint_damaged/damage_fenced/true/true/1" {
		t.Fatal("unexpected compute or disk holds")
	}
}
