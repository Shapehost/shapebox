//go:build integration

package machines

import (
	"errors"
	"strings"
	"testing"
)

// Canceling discovery leaves the source running. A replay must identify the
// checkpoint, since the same start operation can have several discoveries.
func TestIdleSuspendReplayRespectsCanceledDiscovery(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	if _, err := s.SetIdlePolicy(ctx, p, execProject, c.MachineID, IdlePolicy{1, 60, 0}); err != nil {
		t.Fatal(err)
	}
	first, _, err := s.Suspend(ctx, "operator", execProject, c.MachineID, "manual")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.CancelCheckpointDiscovery(ctx, "operator", execProject, first.ID, "cancel-manual"); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `WITH interval_update AS(UPDATE machine_running_intervals SET accepted_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1) UPDATE machine_idle_policies SET last_activity_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1`, c.MachineID); err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		state, err := s.GetIdlePolicy(ctx, p, execProject, c.MachineID)
		if err != nil || state.SuspensionReason != want {
			t.Errorf("suspension reason = %q, want %q, err = %v", state.SuspensionReason, want, err)
		}
	}
	if err = s.reconcileIdleMachine(ctx, execProject, c.MachineID); err != nil {
		t.Fatal(err)
	}
	check("idle")
	if old, replay, err := s.Suspend(ctx, "operator", execProject, c.MachineID, "manual"); err != nil || !replay || old.ID != first.ID {
		t.Fatal("historical replay", replay, err)
	}
	check("idle")
	current, replay, err := s.Suspend(ctx, "operator", execProject, c.MachineID, "idle-suspend:"+c.OperationID)
	if err != nil || !replay || current.ID == first.ID {
		t.Fatal("current replay", replay, err)
	}
	check("user")
	if _, _, err = s.CancelCheckpointDiscovery(ctx, "operator", execProject, current.ID, "cancel-idle"); err != nil {
		t.Fatal(err)
	}
	if err = s.reconcileIdleMachine(ctx, execProject, c.MachineID); err != nil {
		t.Fatal(err)
	}
	check("")
}

func TestIdleWarmResumeFencesPriorActivityAndKeepalive(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	machine := start.MachineID
	if _, err := s.SetIdlePolicy(ctx, p, execProject, machine, IdlePolicy{1, 60, 120}); err != nil {
		t.Fatal(err)
	}
	lease, err := s.AcquireKeepalive(ctx, p, execProject, machine, "before", 300)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RecordApplicationActivity(ctx, p, execProject, machine, "editor", start.Generation, 10); err != nil {
		t.Fatal(err)
	}
	terminal, _, err := s.CreateTerminal(ctx, p, execProject, machine, "before", terminalTestSpec())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.BindTerminalEpoch(ctx, p, execProject, machine, terminal.ID, strings.Repeat("a", 32)); err != nil {
		t.Fatal(err)
	}
	ticket, err := s.IssueTerminalTicket(ctx, p, execProject, machine, terminal.ID, "control")
	if err != nil {
		t.Fatal(err)
	}
	// An explicit suspension is allowed even with a live keepalive.
	current := warmCleanupCycle(t, s, ctx, cert, start, "manual")
	before, err := s.GetIdlePolicy(ctx, p, execProject, machine)
	if err != nil || len(before.Leases) != 0 || before.IdleDeadline == nil || before.MaxRuntimeDeadline == nil {
		t.Fatal("resumed policy", before, err)
	}
	if _, err = s.ConsumeTerminalTicket(ctx, p, ticket.Token); !errors.Is(err, ErrConflict) {
		t.Fatal("prior generation reconnect", err)
	}
	if _, err = s.RenewKeepalive(ctx, p, execProject, machine, lease.ID, 300); !errors.Is(err, ErrConflict) {
		t.Fatal("old lease", err)
	}
	if err = s.RecordActivity(ctx, p, execProject, machine, start.Generation); !errors.Is(err, ErrConflict) {
		t.Fatal("old activity", err)
	}
	if err = s.RecordTerminalInput(ctx, p, execProject, machine, terminal.ID, start.Generation, 1); !errors.Is(err, ErrConflict) {
		t.Fatal("old terminal", err)
	}
	if err = s.RecordApplicationActivity(ctx, p, execProject, machine, "editor", start.Generation, 11); !errors.Is(err, ErrConflict) {
		t.Fatal("old reporter", err)
	}
	after, err := s.GetIdlePolicy(ctx, p, execProject, machine)
	if err != nil || after.IdleDeadline == nil || !after.IdleDeadline.Equal(*before.IdleDeadline) || len(after.Leases) != 0 {
		t.Fatal("stale generation changed policy", after, err)
	}
	freshTerminal, _, err := s.CreateTerminal(ctx, p, execProject, machine, "after", terminalTestSpec())
	if err != nil || freshTerminal.MachineGeneration != current.Generation {
		t.Fatal("new terminal", err)
	}
	if err = s.RecordApplicationActivity(ctx, p, execProject, machine, "editor", current.Generation, 1); err != nil {
		t.Fatal(err)
	}
	fresh, err := s.AcquireKeepalive(ctx, p, execProject, machine, "after", 300)
	if err != nil || fresh.Generation != current.Generation {
		t.Fatal("new lease", fresh, err)
	}
	after, err = s.GetIdlePolicy(ctx, p, execProject, machine)
	if err != nil || after.IdleDeadline == nil || !after.IdleDeadline.After(*before.IdleDeadline) || after.MaxRuntimeDeadline == nil || !after.MaxRuntimeDeadline.Equal(*before.MaxRuntimeDeadline) || len(after.Leases) != 1 || after.Leases[0].ID != fresh.ID {
		t.Fatal("new activity", after, err)
	}
}
