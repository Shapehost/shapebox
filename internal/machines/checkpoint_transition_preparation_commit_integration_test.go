//go:build integration

package machines

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestCheckpointTransitionPreparationCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, old, p, ev, artifact := transitionPreparationFixture(t)
	if err := s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "policy", p); err != nil {
		t.Fatal(err)
	}
	initial := auditCount(t, ctx, db)
	before := retirementHolds(ctx, t, db, old.MachineID, ev.CheckpointID)
	prepare := func(store *Store) (TransitionPreparation, bool, error) {
		return store.PrepareCheckpointTransition(ctx, "admin", execProject, old.MachineID, "prep", p.PolicyID, artifact, ev)
	}
	var id string
	for _, commit := range []bool{false, true, true} {
		got, replay, err := prepare(unconfirmedRelease(t, ctx, s, commit))
		if !errors.Is(err, errReleaseCommit) || replay || !reflect.ValueOf(got).IsZero() {
			t.Errorf("commit=%v preparation replay=%v err=%v", commit, replay, err)
		}
		var current string
		err = db.QueryRowContext(ctx, `SELECT COALESCE((SELECT id FROM checkpoint_transition_preparations WHERE machine_id=$1),'')`, old.MachineID).Scan(&current)
		want := initial
		if commit {
			want++
		}
		if err != nil || (current != "") != commit || (id != "" && current != id) || auditCount(t, ctx, db) != want {
			t.Fatal("preparation", current, err)
		}
		id = current
	}
	prep, replay, err := prepare(s)
	if err != nil || !replay || prep.ID != id || prep.AcceptedAt != nil {
		t.Fatal("preparation replay", err)
	}
	var at time.Time
	for _, commit := range []bool{false, true, true} {
		got, err := unconfirmedRelease(t, ctx, s, commit).AcceptCheckpointTransitionPreparation(ctx, cert, id, ev.SHA256())
		if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(got).IsZero() {
			t.Errorf("commit=%v acceptance: %v", commit, err)
		}
		var current *time.Time
		err = db.QueryRowContext(ctx, `SELECT (SELECT accepted_at FROM checkpoint_transition_preparation_acceptances WHERE preparation_id=$1)`, id).Scan(&current)
		if err != nil || (current != nil) != commit || (!at.IsZero() && !at.Equal(*current)) {
			t.Fatal("acceptance changed", err)
		}
		if current != nil {
			at = *current
		}
	}
	accepted, err := s.AcceptCheckpointTransitionPreparation(ctx, cert, id, ev.SHA256())
	if err != nil || accepted.ID != id || accepted.AcceptedAt == nil || !at.Equal(*accepted.AcceptedAt) || retirementHolds(ctx, t, db, old.MachineID, ev.CheckpointID) != before {
		t.Fatal("acceptance retry", err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE nodes SET capabilities=jsonb_build_object('runtime_profiles_generation_sha256',$1::text,'runtime_profiles',jsonb_build_array($2::text)) WHERE id=$3`, ev.TargetNodeGenerationSHA256, old.Template.EffectiveRuntimeProfile().SHA256(), old.NodeID); err != nil {
		t.Fatal(err)
	}
	var operation string
	admit := func(store *Store) (TransitionOperation, bool, error) {
		return store.AdmitCheckpointTransition(ctx, "operator", execProject, old.MachineID, "admit", id)
	}
	for _, commit := range []bool{false, true, true} {
		got, replay, err := admit(unconfirmedRelease(t, ctx, s, commit))
		if !errors.Is(err, errReleaseCommit) || replay || !reflect.ValueOf(got).IsZero() {
			t.Errorf("commit=%v admission replay=%v err=%v", commit, replay, err)
		}
		var current string
		var debt int64
		var requested int
		err = db.QueryRowContext(ctx, `SELECT COALESCE((SELECT operation_id FROM checkpoint_transition_attempts WHERE preparation_id=$1),''),
 COALESCE((SELECT additional_disk_mib FROM checkpoint_resume_attempts a JOIN checkpoint_transition_attempts t USING(operation_id) WHERE t.preparation_id=$1),0),
 (SELECT count(*) FROM outbox_events e JOIN checkpoint_transition_attempts t USING(operation_id) WHERE t.preparation_id=$1 AND e.event_type='operation.requested')`, id).Scan(&current, &debt, &requested)
		wantDebt, wantCount := int64(0), 0
		if commit {
			wantDebt, wantCount = old.Template.MemoryMiB+old.Template.DiskMiB+64, 1
		}
		if err != nil || (current != "") != commit || (operation != "" && current != operation) || debt != wantDebt || requested != wantCount || auditCount(t, ctx, db) != initial+1+wantCount {
			t.Fatal("admission", current, debt, requested, err)
		}
		if !commit && retirementHolds(ctx, t, db, old.MachineID, ev.CheckpointID) != before {
			t.Fatal("rolled back admission changed reservations")
		}
		operation = current
	}
	confirmed, replay, err := admit(s)
	if err != nil || !replay || confirmed.Command.OperationID != operation || !confirmed.Command.Valid() || auditCount(t, ctx, db) != initial+2 {
		t.Fatal("admission retry", err)
	}
}
