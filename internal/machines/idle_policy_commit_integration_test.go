//go:build integration

package machines

import (
	"errors"
	"reflect"
	"testing"
)

func TestIdlePolicyCommitConfirmation(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	lease, err := s.AcquireKeepalive(ctx, p, execProject, c.MachineID, "policy", 300)
	if err != nil {
		t.Fatal(err)
	}
	policy := IdlePolicy{1, 60, 120}
	var confirmed IdleState
	for _, commit := range []bool{false, true, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		if got, err := fault.SetIdlePolicy(ctx, p, execProject, c.MachineID, policy); !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(got).IsZero() {
			t.Errorf("commit=%v unconfirmed policy update: %v", commit, err)
		}
		if got, err := fault.GetIdlePolicy(ctx, p, execProject, c.MachineID); !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(got).IsZero() {
			t.Errorf("commit=%v unconfirmed policy read: %v", commit, err)
		}
		got, err := s.GetIdlePolicy(ctx, p, execProject, c.MachineID)
		if err != nil || len(got.Leases) != 1 || got.Leases[0].ID != lease.ID || !got.Leases[0].ExpiresAt.Equal(lease.ExpiresAt) {
			t.Fatal("lease changed", err)
		}
		if !commit {
			if got.Policy != (IdlePolicy{Version: 1}) || got.LastActivityAt != nil || got.IdleDeadline != nil || got.MaxRuntimeDeadline != nil {
				t.Fatal("rollback persisted policy")
			}
			continue
		}
		if got.Policy != policy || got.LastActivityAt == nil || got.IdleDeadline == nil || got.MaxRuntimeDeadline == nil {
			t.Fatal("committed policy missing deadlines")
		}
		if confirmed.LastActivityAt != nil && !reflect.DeepEqual(confirmed, got) {
			t.Fatal("retry changed activity or deadlines")
		}
		confirmed = got
	}
	got, err := s.SetIdlePolicy(ctx, p, execProject, c.MachineID, policy)
	if err != nil || !reflect.DeepEqual(got, confirmed) {
		t.Fatal("confirmed retry changed policy state", err)
	}
}

func TestIdleControllerCommitConfirmation(t *testing.T) {
	for _, reason := range []string{"idle", "max_runtime"} {
		t.Run(reason, func(t *testing.T) {
			s, db, ctx, _, c, _ := execStoreFixture(t)
			p := terminalTestPrincipal(t, db, ctx, "operator")
			policy := IdlePolicy{1, 60, 0}
			if reason == "max_runtime" {
				policy.MaxRuntimeSeconds = 60
			}
			if _, err := s.SetIdlePolicy(ctx, p, execProject, c.MachineID, policy); err != nil {
				t.Fatal(err)
			}
			if _, err := db.ExecContext(ctx, `WITH interval_update AS (UPDATE machine_running_intervals SET accepted_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1) UPDATE machine_idle_policies SET last_activity_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1`, c.MachineID); err != nil {
				t.Fatal(err)
			}
			initial := auditCount(t, ctx, db)
			check := func(want int, why string) {
				t.Helper()
				var checkpoints, suspends int
				var got string
				err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM machine_checkpoints WHERE machine_id=$1),
 (SELECT count(*) FROM operations WHERE project_id=$2 AND action='machine.suspend'),
 suspension_reason FROM machine_idle_policies WHERE machine_id=$1`, c.MachineID, execProject).Scan(&checkpoints, &suspends, &got)
				if err != nil || got != why || checkpoints != want || suspends != want || auditCount(t, ctx, db) != initial+want {
					t.Fatalf("checkpoints=%d suspends=%d reason=%q err=%v", checkpoints, suspends, got, err)
				}
			}
			for _, commit := range []bool{false, true} {
				if err := unconfirmedRelease(t, ctx, s, commit).reconcileIdleMachine(ctx, execProject, c.MachineID); !errors.Is(err, errReleaseCommit) {
					t.Fatal("commit error missing", err)
				}
				if commit {
					check(1, reason)
				} else {
					check(0, "")
				}
			}
			if err := s.reconcileIdleMachine(ctx, execProject, c.MachineID); err != nil {
				t.Fatal(err)
			}
			check(1, reason)
		})
	}
}

func TestIdleExplicitLifecycleCommitConfirmation(t *testing.T) {
	s, db, ctx, p, c, cp := idleSuspendedFixture(t)
	initial := auditCount(t, ctx, db)
	// Taking over an idle suspension by key must change the reason only
	// when committed. It must not issue another suspension.
	for _, commit := range []bool{false, true} {
		got, replay, err := unconfirmedRelease(t, ctx, s, commit).Suspend(ctx, "operator", execProject, c.MachineID, "idle-suspend:"+c.OperationID)
		if !errors.Is(err, errReleaseCommit) || replay || !reflect.ValueOf(got).IsZero() {
			t.Errorf("commit=%v suspend replay=%v err=%v", commit, replay, err)
		}
		want := "idle"
		if commit {
			want = "user"
		}
		state, err := s.GetIdlePolicy(ctx, p, execProject, c.MachineID)
		if err != nil || state.SuspensionReason != want || auditCount(t, ctx, db) != initial {
			t.Fatal("suspend takeover", state.SuspensionReason, err)
		}
	}
	got, replay, err := s.Suspend(ctx, "operator", execProject, c.MachineID, "idle-suspend:"+c.OperationID)
	if err != nil || !replay || got.ID != cp.ID {
		t.Fatal("suspend retry", replay, err)
	}
	if wake, err := s.Wake(ctx, p, execProject, c.MachineID); err != nil || wake.Status != "resume_required" {
		t.Fatal("explicit suspension should block automatic wake", wake.Status, err)
	}
	initial = auditCount(t, ctx, db)
	var id string
	for _, commit := range []bool{false, true, true} {
		got, replay, err := unconfirmedRelease(t, ctx, s, commit).Resume(ctx, "operator", execProject, c.MachineID, "explicit")
		if !errors.Is(err, errReleaseCommit) || replay || !reflect.ValueOf(got).IsZero() {
			t.Errorf("commit=%v resume replay=%v err=%v", commit, replay, err)
		}
		var current string
		var count int
		err = db.QueryRowContext(ctx, `SELECT COALESCE(resume_operation_id,''),
 (SELECT count(*) FROM operations WHERE project_id=$1 AND action='machine.resume')
 FROM machine_checkpoints WHERE id=$2`, execProject, cp.ID).Scan(&current, &count)
		if err != nil || count > 1 || (count == 1) != commit || (current != "") != commit || (id != "" && id != current) || auditCount(t, ctx, db) != initial+count {
			t.Fatal("resume state", current, count, err)
		}
		id = current
	}
	got, replay, err = s.Resume(ctx, "operator", execProject, c.MachineID, "explicit")
	if err != nil || !replay || got.ID != cp.ID || got.ResumeCommand == nil || got.ResumeCommand.OperationID != id || auditCount(t, ctx, db) != initial+1 {
		t.Fatal("resume retry", replay, err)
	}
}

func TestIdleManualSuspendCommitConfirmation(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	if _, err := s.SetIdlePolicy(ctx, p, execProject, c.MachineID, IdlePolicy{1, 60, 0}); err != nil {
		t.Fatal(err)
	}
	initial := auditCount(t, ctx, db)
	var id string
	for _, commit := range []bool{false, true, true} {
		got, replay, err := unconfirmedRelease(t, ctx, s, commit).Suspend(ctx, "operator", execProject, c.MachineID, "manual")
		if !errors.Is(err, errReleaseCommit) || replay || !reflect.ValueOf(got).IsZero() {
			t.Errorf("commit=%v suspend replay=%v err=%v", commit, replay, err)
		}
		var current, reason string
		err = db.QueryRowContext(ctx, `SELECT COALESCE((SELECT id FROM machine_checkpoints WHERE machine_id=$1),''), suspension_reason FROM machine_idle_policies WHERE machine_id=$1`, c.MachineID).Scan(&current, &reason)
		want, audits := "", initial
		if commit {
			want, audits = "user", initial+1
		}
		if err != nil || reason != want || (current != "") != commit || (id != "" && id != current) || auditCount(t, ctx, db) != audits {
			t.Fatal("manual suspension", current, reason, err)
		}
		id = current
	}
	got, replay, err := s.Suspend(ctx, "operator", execProject, c.MachineID, "manual")
	if err != nil || !replay || got.ID != id || auditCount(t, ctx, db) != initial+1 {
		t.Fatal("manual retry", replay, err)
	}
}
