//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"testing"
	"time"
)

func collectionResumeAttempt(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, current Command, key string, previous *hostruntime.ResumeResult, suspendOnly ...bool) (Command, hostruntime.ResumeResult) {
	t.Helper()
	r, _, e := s.Suspend(ctx, "operator", execProject, current.MachineID, key)
	if e != nil {
		t.Fatal("suspend", e)
	}
	h := strings.Repeat("e", 64)
	compat := checkpoint.Compatibility{Architecture: "amd64", HostID: "lab", HostBootID: "01234567-89ab-cdef-0123-456789abcdee", HostKernel: "6.8", CPUFingerprintSHA256: h, MicrocodeFingerprintSHA256: h, FirecrackerVersion: "1.16.0", JailerVersion: "1.16.0", DeviceLayoutSHA256: h}
	d := hostruntime.CheckpointDiscoveryResult{Version: 1, Discovery: r.Discovery, RequestSHA256: r.Discovery.SHA256(), Compatibility: compat, ProfileSHA256: r.Discovery.Source.ProfileSHA256, GuestBootID: r.Discovery.Source.GuestBootID, ObservedAt: r.Discovery.IssuedAt}
	r, _, e = s.CompleteCheckpointDiscovery(ctx, cert, d)
	if e != nil {
		t.Fatal("discovery complete", key, e)
	}
	sc := *r.SuspendCommand
	manifest := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: r.ID, Source: sc.ManifestSource(), Compatibility: compat, Resources: sc.Resources, CreatedAt: sc.IssuedAt, Artifacts: checkpoint.Artifacts{Root: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Data: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Memory: checkpoint.Artifact{Bytes: sc.Resources.MemoryMiB << 20, SHA256: h}, State: checkpoint.Artifact{Bytes: 4096, SHA256: h}}}
	suspended := hostruntime.SuspendResult{Version: 1, Command: sc, Manifest: manifest, SourceExit: checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: current.OperationID, CommandSHA256: current.SHA256(), HostBootID: compat.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 1}, ReceiptSHA256: h, ExitedAt: sc.IssuedAt}, CompletedAt: sc.IssuedAt}
	if previous != nil {
		suspended.SourceExit.Runtime = previous.Runtime
	}
	if _, _, e = s.CompleteSuspend(ctx, cert, suspended); e != nil {
		t.Fatal("suspend complete", key, e)
	}
	if len(suspendOnly) > 0 && suspendOnly[0] {
		return current, hostruntime.ResumeResult{}
	}
	r, _, e = s.Resume(ctx, "operator", execProject, current.MachineID, key)
	if e != nil {
		t.Fatal("resume admission", key, e)
	}
	current = *r.ResumeCommand
	if _, e = s.AuthorizeResume(ctx, cert, r.ID, current.SHA256()); e != nil {
		t.Fatal("resume authorize", key, e)
	}
	rc := *current.CheckpointResume
	report := runtimeReport(current, "running", true)
	shape := rc.Manifest.Resources
	report.Status.StartedAt = rc.IssuedAt
	report.Status.ProfileSHA256 = rc.ProfileSHA256
	report.Status.RuntimeProfile = &shape
	report.Status.RuntimeProfileSHA256 = shape.SHA256()
	report.Status.GuestBootID = rc.Manifest.Source.GuestBootID
	report.Status.Evidence.GuestBootID = report.Status.GuestBootID
	resumed := hostruntime.ResumeResult{Version: 1, Command: rc, Status: report.Status, Runtime: checkpoint.RuntimeIdentity{OperationID: current.OperationID, CommandSHA256: current.SHA256(), HostBootID: compat.HostBootID, PID: 200, StartTicks: 2, CgroupDevice: 1, CgroupInode: 2}, CompletedAt: rc.IssuedAt}
	if !resumed.ValidFor(rc) {
		t.Fatal("resume fixture")
	}
	return current, resumed
}

func TestCheckpointCollectAuthorityLineageAndAccounting(t *testing.T) {
	testCheckpointCollectAuthorityLineageAndAccounting(t, false)
}

func TestCheckpointCollectAuthorityLineageAndAccountingCommitFailure(t *testing.T) {
	testCheckpointCollectAuthorityLineageAndAccounting(t, true)
}

func testCheckpointCollectAuthorityLineageAndAccounting(t *testing.T, injectCommitFailure bool) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	first, firstReceipt := collectionResumeAttempt(t, s, ctx, cert, start, "first", nil)
	if _, _, e := s.CompleteResume(ctx, cert, firstReceipt); e != nil {
		t.Fatal(e)
	}
	targetID := firstReceipt.Command.Manifest.CheckpointID
	if _, _, e := s.CollectCheckpoint(ctx, "operator", execProject, targetID, "too-early"); !errors.Is(e, ErrConflict) {
		t.Fatal("live consumer collected", e)
	}
	current, currentReceipt := collectionResumeAttempt(t, s, ctx, cert, first, "second", &firstReceipt)
	if _, _, e := s.CompleteResume(ctx, cert, currentReceipt); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.CollectCheckpoint(ctx, "viewer", execProject, targetID, "viewer"); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer", e)
	}
	if _, _, e := s.CollectCheckpoint(ctx, "operator", execProject, currentReceipt.Command.Manifest.CheckpointID, "current"); !errors.Is(e, ErrConflict) {
		t.Fatal("current checkpoint", e)
	}
	// Full physical exit identity is required, not just the operation's name.
	var saved []byte
	if e := db.QueryRowContext(ctx, `SELECT suspend_receipt FROM machine_checkpoints WHERE id=$1`, currentReceipt.Command.Manifest.CheckpointID).Scan(&saved); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE machine_checkpoints SET suspend_receipt=jsonb_set(suspend_receipt,'{source_exit,runtime,start_ticks}','999') WHERE id=$1`, currentReceipt.Command.Manifest.CheckpointID); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.CollectCheckpoint(ctx, "operator", execProject, targetID, "wrong-exit"); !errors.Is(e, ErrConflict) {
		t.Fatal("wrong identity", e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE machine_checkpoints SET suspend_receipt=$2 WHERE id=$1`, currentReceipt.Command.Manifest.CheckpointID, string(saved)); e != nil {
		t.Fatal(e)
	}
	collect, replay, e := s.CollectCheckpoint(ctx, "operator", execProject, targetID, "collect")
	if e != nil || replay {
		t.Fatal("collect admission", e)
	}
	again, replay, e := s.CollectCheckpoint(ctx, "operator", execProject, targetID, "collect")
	if e != nil || !replay || again.CollectCommand.SHA256() != collect.CollectCommand.SHA256() {
		t.Fatal("admission replay", e)
	}
	wantOperatorAdmissions(t, ctx, db, "machine.checkpoint.collect", "operator", false)
	if _, _, e = s.CollectCheckpoint(ctx, "operator", execProject, currentReceipt.Command.Manifest.CheckpointID, "collect"); !errors.Is(e, ErrConflict) {
		t.Fatal("changed idempotent body", e)
	}
	if _, _, e = s.Suspend(ctx, "operator", execProject, current.MachineID, "busy"); !errors.Is(e, ErrConflict) {
		t.Fatal("suspend during collection", e)
	}
	if _, _, e = s.Stop(ctx, "operator", execProject, current.MachineID, "busy"); !errors.Is(e, ErrConflict) {
		t.Fatal("stop during collection", e)
	}
	next, e := s.NextCheckpoint(ctx, cert)
	if e != nil || next == nil || next.ID != targetID || next.State != "collecting" {
		t.Fatal("delivery", e)
	}
	g, e := s.AuthorizeCheckpointCollect(ctx, cert, targetID, collect.CollectCommand.SHA256())
	if e != nil || g.Payload.CommandSHA256 != collect.CollectCommand.SHA256() {
		t.Fatal("grant", e)
	}
	if _, e = s.AuthorizeCheckpointCollect(ctx, cert, targetID, strings.Repeat("f", 64)); !errors.Is(e, ErrConflict) {
		t.Fatal("grant hash", e)
	}
	c := *collect.CollectCommand
	resumeID := c.Resume.Command.ResumeIdentity()
	now := time.Now().UTC()
	ownership := checkpoint.Ownership{Version: 1, CheckpointID: targetID, ManifestSHA256: c.Target.Manifest.SHA256(), Revision: 5, Phase: "retired", SourceExit: &c.Target.SourceExit, Resume: &resumeID, Runtime: &c.Resume.Runtime, ResumeExit: &c.Successor.SourceExit}
	result := hostruntime.CheckpointCollectResult{Version: 1, Command: c, Collection: checkpoint.CollectionReceipt{Version: 1, Manifest: c.Target.Manifest, Ownership: ownership, CollectedAt: now}, CompletedAt: now, ArtifactsRemoved: true, BackingRemoved: true}
	if !result.ValidFor(c) {
		t.Fatal("invalid collection test result")
	}
	bad := result
	bad.BackingRemoved = false
	if _, _, e = s.CompleteCheckpointCollect(ctx, cert, bad); !errors.Is(e, ErrInvalid) {
		t.Fatal("partial result", e)
	}
	assertAccounting := func(wantHeld int) {
		t.Helper()
		var held int
		var running bool
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM machine_checkpoint_reservations r JOIN machine_checkpoints c ON c.id=r.checkpoint_id WHERE c.machine_id=$1 AND r.released_at IS NULL`, current.MachineID).Scan(&held); e != nil || held != wantHeld {
			t.Fatal("checkpoint holds", held, e)
		}
		if e := db.QueryRowContext(ctx, `SELECT m.desired_state='running' AND m.observed_state='running' AND m.current_operation_id=$2 AND r.released_at IS NULL AND r.compute_released_at IS NULL AND r.disk_released_at IS NULL FROM machines m JOIN machine_reservations r ON r.machine_id=m.id WHERE m.id=$1`, current.MachineID, current.OperationID).Scan(&running); e != nil || !running {
			t.Fatal("current machine changed", e)
		}
	}
	assertAccounting(2)
	confirmed := checkpointReleaseCommit(t, ctx, s, injectCommitFailure, c.OperationID, func(store *Store) (CheckpointOperation, bool, error) {
		return store.CompleteCheckpointCollect(ctx, cert, result)
	})
	if !sameCheckpointJSON(confirmed.CollectReceipt, result) {
		t.Fatal("confirmed retry changed the receipt")
	}
	assertAccounting(1)
	if _, replay, e = s.CompleteCheckpointCollect(ctx, cert, result); e != nil || !replay {
		t.Fatal("completion replay", e)
	}
	changed := result
	changed.CompletedAt = now.Add(time.Microsecond)
	if _, _, e = s.CompleteCheckpointCollect(ctx, cert, changed); !errors.Is(e, ErrConflict) {
		t.Fatal("changed receipt replay", e)
	}
	// Stop and final delete collect the remaining generation while retaining the
	// already-recorded collection's release evidence.
	if _, _, e = s.Stop(ctx, "operator", execProject, current.MachineID, "stop"); e != nil {
		t.Fatal(e)
	}
	stopped := currentReceipt.Status
	stopped.State = "stopped"
	stopped.StoppedAt = &now
	stopped.Evidence.CleanupVerified = true
	if _, _, e = s.ObserveRuntime(ctx, cert, RuntimeObservation{ReportKey: strings.Repeat("8", 32), OperationID: current.OperationID, CommandSHA256: current.SHA256(), ObservedAt: now, Status: stopped}); e != nil {
		t.Fatal("stop observation", e)
	}
	cleanup, _, e := s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "final")
	if e != nil || len(cleanup.CleanupCommand.Checkpoints) != 2 {
		t.Fatal("final pins", e)
	}
	cc := *cleanup.CleanupCommand
	final := hostruntime.CheckpointCleanupResult{Version: 1, Command: cc, Deleted: hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: cc.StartOperationID, CommandSHA256: cc.StartCommandSHA256, DeleteOperationID: cc.OperationID, ProfileSHA256: cc.ProfileSHA256, DeletedAt: now, RuntimeStopped: true, DisksRemoved: true}, CompletedAt: now, ArtifactsRemoved: true}
	if _, _, e = s.CompleteCheckpointCleanup(ctx, cert, final); e != nil {
		t.Fatal("final completion", e)
	}
	checkpointDeletedMachine(t, ctx, db, current.MachineID, current.OperationID, cc.OperationID)
	var release []byte
	if e = db.QueryRowContext(ctx, `SELECT release_receipt FROM machine_checkpoint_reservations WHERE checkpoint_id=$1`, targetID).Scan(&release); e != nil {
		t.Fatal(e)
	}
	var retained hostruntime.CheckpointCollectResult
	if json.Unmarshal(release, &retained) != nil || !sameCheckpointJSON(retained, result) {
		t.Fatal("historical release overwritten")
	}
	var count int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_checkpoint_reservations WHERE released_at IS NULL`).Scan(&count); e != nil || count != 0 {
		t.Fatal("remaining holds", count, e)
	}
}

func TestCheckpointCollectWhileSuccessorSuspended(t *testing.T) {
	s, _, ctx, cert, start, _ := execStoreFixture(t)
	first, receipt := collectionResumeAttempt(t, s, ctx, cert, start, "first", nil)
	if _, _, e := s.CompleteResume(ctx, cert, receipt); e != nil {
		t.Fatal(e)
	}
	collectionResumeAttempt(t, s, ctx, cert, first, "second", &receipt, true)
	collected, _, e := s.CollectCheckpoint(ctx, "operator", execProject, receipt.Command.Manifest.CheckpointID, "collect")
	if e != nil || collected.CollectCommand == nil {
		t.Fatal("suspended successor collection", e)
	}
	if _, _, e = s.Resume(ctx, "operator", execProject, start.MachineID, "busy"); !errors.Is(e, ErrConflict) {
		t.Fatal("resume during collection", e)
	}
}
