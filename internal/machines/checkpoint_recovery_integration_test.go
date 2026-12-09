//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"testing"
	"time"
)

func recoveryReport(q hostruntime.CheckpointRecoveryProbe) hostruntime.CheckpointRecoveryProbeResult {
	return hostruntime.CheckpointRecoveryProbeResult{Version: 1, Probe: q, RequestSHA256: q.SHA256(), PreparedSHA256: strings.Repeat("a", 64), LaunchedSHA256: strings.Repeat("b", 64), ObservedAt: q.IssuedAt, Classification: hostruntime.CheckpointRecoveryClassification}
}
func TestCheckpointRecoveryAuthorityHoldsAndCleanup(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current := warmCleanupCycle(t, s, ctx, cert, start, "first")
	current = warmCleanupCycle(t, s, ctx, cert, current, "second")
	if _, _, e := s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "premature"); !errors.Is(e, ErrConflict) {
		t.Fatal("running cleanup", e)
	}
	q, _, e := s.CheckpointRecoveryProbe(ctx, cert, current.OperationID, current.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	again, _, e := s.CheckpointRecoveryProbe(ctx, cert, current.OperationID, current.SHA256())
	if e != nil || again.SHA256() != q.SHA256() {
		t.Fatal("challenge replay", e)
	}
	if _, _, e = s.CheckpointRecoveryProbe(ctx, cert, current.OperationID, strings.Repeat("f", 64)); !errors.Is(e, ErrConflict) {
		t.Fatal("wrong command", e)
	}
	report := recoveryReport(q)
	if _, replay, e := s.ObserveCheckpointRecovery(ctx, cert, report); e != nil || replay {
		t.Fatal("observe", e)
	}
	if _, replay, e := s.ObserveCheckpointRecovery(ctx, cert, report); e != nil || !replay {
		t.Fatal("observe replay", e)
	}
	bad := report
	bad.PreparedSHA256 = strings.Repeat("c", 64)
	if _, _, e = s.ObserveCheckpointRecovery(ctx, cert, bad); !errors.Is(e, ErrConflict) {
		t.Fatal("changed replay", e)
	}
	var desired, observed string
	var held bool
	var count int
	if e = db.QueryRowContext(ctx, `SELECT desired_state,observed_state FROM machines WHERE id=$1`, current.MachineID).Scan(&desired, &observed); e != nil || desired != "running" || observed != "recovery_required" {
		t.Fatal(desired, observed, e)
	}
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NULL AND compute_released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, current.MachineID).Scan(&held); e != nil || !held {
		t.Fatal("compute freed", e)
	}
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_checkpoint_reservations r JOIN machine_checkpoints c ON c.id=r.checkpoint_id WHERE c.machine_id=$1 AND r.released_at IS NULL`, current.MachineID).Scan(&count); e != nil || count != 2 {
		t.Fatal("checkpoint holds", count, e)
	}
	if _, _, e = s.Stop(ctx, "operator", execProject, current.MachineID, "stop"); !errors.Is(e, ErrConflict) {
		t.Fatal("stop", e)
	}
	if _, _, e = s.Suspend(ctx, "operator", execProject, current.MachineID, "suspend"); !errors.Is(e, ErrConflict) {
		t.Fatal("suspend", e)
	}
	if _, _, e = s.Resume(ctx, "operator", execProject, current.MachineID, "resume"); !errors.Is(e, ErrConflict) {
		t.Fatal("resume", e)
	}
	ordinary := runtimeReport(current, "running", true)
	ordinary.Status = q.Resume.Status
	ordinary.ObservedAt = q.IssuedAt
	if _, _, e = s.ObserveRuntime(ctx, cert, ordinary); e != nil {
		t.Fatal("ordinary report", e)
	}
	if e = db.QueryRowContext(ctx, `SELECT observed_state FROM machines WHERE id=$1`, current.MachineID).Scan(&observed); e != nil || observed != "recovery_required" {
		t.Fatal("revived", observed, e)
	}
	cleanup, _, e := s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "cleanup")
	if e != nil {
		t.Fatal(e)
	}
	listed, err := s.List(ctx, "operator", execProject)
	if err != nil || len(listed) != 1 || listed[0].LifecycleOperationID != cleanup.CleanupCommand.OperationID {
		t.Fatal("cleanup operation display", listed, err)
	}
	cc := *cleanup.CleanupCommand
	if len(cc.Checkpoints) != 2 {
		t.Fatal("missing graph")
	}
	now := q.IssuedAt
	receipt := hostruntime.CheckpointCleanupResult{Version: 1, Command: cc, Deleted: hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: cc.StartOperationID, CommandSHA256: cc.StartCommandSHA256, DeleteOperationID: cc.OperationID, ProfileSHA256: cc.ProfileSHA256, DeletedAt: now, RuntimeStopped: true, DisksRemoved: true}, CompletedAt: now, ArtifactsRemoved: true}
	if _, _, e = s.CompleteCheckpointCleanup(ctx, cert, receipt); e != nil {
		t.Fatal(e)
	}
	if _, replay, e := s.CompleteCheckpointCleanup(ctx, cert, receipt); e != nil || !replay {
		t.Fatal("cleanup replay", e)
	}
	checkpointDeletedMachine(t, ctx, db, current.MachineID, current.OperationID, cc.OperationID)
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NOT NULL FROM machine_reservations WHERE machine_id=$1`, current.MachineID).Scan(&held); e != nil || !held {
		t.Fatal("hold retained", e)
	}
}
func TestCheckpointRecoveryExpiredChallengeRefresh(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current := warmCleanupCycle(t, s, ctx, cert, start, "cycle")
	q, _, e := s.CheckpointRecoveryProbe(ctx, cert, current.OperationID, current.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	// A valid short-lived request expires naturally before the next round trip.
	q.ExpiresAt = q.IssuedAt.Add(time.Microsecond)
	raw, _ := json.Marshal(q)
	if _, e = db.ExecContext(ctx, `UPDATE machine_checkpoints SET recovery_probe=$2 WHERE id=$1`, q.Resume.Command.Manifest.CheckpointID, string(raw)); e != nil {
		t.Fatal(e)
	}
	fresh, _, e := s.CheckpointRecoveryProbe(ctx, cert, current.OperationID, current.SHA256())
	if e != nil || fresh.ChallengeID == q.ChallengeID {
		t.Fatal("refresh", e)
	}
	if _, _, e = s.ObserveCheckpointRecovery(ctx, cert, recoveryReport(q)); !errors.Is(e, ErrConflict) {
		t.Fatal("stale result", e)
	}
	if _, _, e = s.ObserveCheckpointRecovery(ctx, cert, recoveryReport(fresh)); e != nil {
		t.Fatal(e)
	}
}

func TestCheckpointRecoveryDoesNotReleaseFileHold(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	_, transfer, _ := warmCleanupTransfer(t, s, db, ctx, cert, start)
	current := warmCleanupCycle(t, s, ctx, cert, start, "cycle")
	q, _, e := s.CheckpointRecoveryProbe(ctx, cert, current.OperationID, current.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.ObserveCheckpointRecovery(ctx, cert, recoveryReport(q)); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "cleanup"); !errors.Is(e, ErrConflict) {
		t.Fatal("unresolved file cleanup", e)
	}
	var phase string
	if e = db.QueryRowContext(ctx, `SELECT body->>'phase' FROM file_transfers WHERE id=$1`, transfer.ID).Scan(&phase); e != nil || phase == "released" {
		t.Fatal("file hold changed", phase, e)
	}
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NULL AND compute_released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, current.MachineID).Scan(&held); e != nil || !held {
		t.Fatal("machine hold changed", e)
	}
}

func TestCheckpointRecoveryStopRace(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current := warmCleanupCycle(t, s, ctx, cert, start, "cycle")
	q, _, e := s.CheckpointRecoveryProbe(ctx, cert, current.OperationID, current.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	gate := make(chan struct{})
	results := make(chan error, 2)
	go func() {
		<-gate
		_, _, err := s.Stop(ctx, "operator", execProject, current.MachineID, "stop")
		results <- err
	}()
	go func() { <-gate; _, _, err := s.ObserveCheckpointRecovery(ctx, cert, recoveryReport(q)); results <- err }()
	close(gate)
	accepted := 0
	for i := 0; i < 2; i++ {
		err := <-results
		if err == nil {
			accepted++
		} else if !errors.Is(err, ErrConflict) {
			t.Fatal(err)
		}
	}
	if accepted != 1 {
		t.Fatal("contradictory transitions", accepted)
	}
	var desired, observed string
	if e = db.QueryRowContext(ctx, `SELECT desired_state,observed_state FROM machines WHERE id=$1`, current.MachineID).Scan(&desired, &observed); e != nil {
		t.Fatal(e)
	}
	if !((desired == "stopped" && observed == "running") || (desired == "running" && observed == "recovery_required")) {
		t.Fatal(desired, observed)
	}
}
