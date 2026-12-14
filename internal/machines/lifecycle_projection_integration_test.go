//go:build integration

package machines

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestMachineListProjectsCurrentLifecycleOperation(t *testing.T) {
	s, _, ctx, cert, c := observationFixture(t)
	expect := func(operation string) {
		t.Helper()
		list, e := s.List(ctx, "viewer", "project")
		if e != nil || len(list) != 1 || list[0].LifecycleOperationID != operation || list[0].OperationID != c.OperationID {
			t.Fatal("lifecycle projection", list, e)
		}
	}
	expect(c.OperationID)
	running := runtimeReport(c, "running", true)
	if _, _, e := s.ObserveRuntime(ctx, cert, running); e != nil {
		t.Fatal(e)
	}
	stop, _, e := s.Stop(ctx, "operator", "project", c.MachineID, "projection-stop")
	if e != nil {
		t.Fatal(e)
	}
	expect(stop.OperationID)
	stopped := running
	stopped.ReportKey = strings.Repeat("a", 32)
	stopped.Status.State = "stopped"
	end := time.Now().UTC()
	stopped.Status.StoppedAt = &end
	stopped.Status.Evidence.CleanupVerified = true
	stopped.ObservedAt = end
	if _, _, e = s.ObserveRuntime(ctx, cert, stopped); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: stopped.Status}); e != nil {
		t.Fatal(e)
	}
	expect(stop.OperationID)
	restarted, _, e := s.Start(ctx, "operator", "project", c.MachineID, "projection-start")
	if e != nil {
		t.Fatal(e)
	}
	expect(restarted.CurrentOperationID)
	// A delayed observation still gets its own historical receipt, but only
	// after commit. It must not change the new incarnation.
	late := stopped
	late.ReportKey = strings.Repeat("b", 32)
	for _, commit := range []bool{false, true} {
		got, replayed, err := unconfirmedRelease(t, ctx, s, commit).ObserveRuntime(ctx, cert, late)
		if !errors.Is(err, errReleaseCommit) || replayed || got != (ObservationReceipt{}) {
			t.Errorf("unconfirmed historical observation commit=%t err=%v", commit, err)
		}
	}
	if got, replayed, err := s.ObserveRuntime(ctx, cert, late); err != nil || !replayed || got.Applied || got.ReportKey != late.ReportKey {
		t.Fatal("historical replay", err)
	}
	expect(restarted.CurrentOperationID)
	next, e := s.NextCommand(ctx, cert)
	if e != nil || next == nil {
		t.Fatal(next, e)
	}
	if _, e = s.AckCommand(ctx, cert, next.OperationID, next.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.ObserveRuntime(ctx, cert, runtimeReport(*next, "running", true)); e != nil {
		t.Fatal(e)
	}
	deletion, _, e := s.Delete(ctx, "operator", "project", c.MachineID, "projection-delete")
	if e != nil {
		t.Fatal(e)
	}
	expect(deletion.OperationID)
	if deletion.CreateOperationID != next.OperationID {
		t.Fatal("deletion targeted previous incarnation")
	}
	foreign, e := s.List(ctx, "foreign", "foreign-project")
	if e != nil || len(foreign) != 0 {
		t.Fatal("cross-project lifecycle leak", foreign, e)
	}
	if _, e = s.List(ctx, "foreign", "project"); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("outsider list", e)
	}
}
