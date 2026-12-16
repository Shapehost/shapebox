//go:build integration

package machines

import (
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestSnapshotPortabilityVisibilityAfterRoleChange(t *testing.T) {
	s, db, ctx, _, snap, p, backend := publicationRestoreFixture(t)
	tomb, _, err := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE project_memberships SET role='viewer' WHERE project_id='project' AND user_id='operator'`); err != nil {
		t.Fatal(err)
	}
	for _, actor := range []string{"operator", "viewer", "foreign", "admin"} {
		if v, err := s.GetSnapshot(ctx, actor, "project", snap.ID); !errors.Is(err, ErrUnauthorized) || v.ID != "" {
			t.Fatal(actor, "snapshot", err)
		}
		if v, err := s.ListSnapshots(ctx, actor, "project"); !errors.Is(err, ErrUnauthorized) || len(v) != 0 {
			t.Fatal(actor, "snapshot list", err)
		}
		if v, err := s.GetPublication(ctx, actor, "project", p.ID); !errors.Is(err, ErrUnauthorized) || v.ID != "" {
			t.Fatal(actor, "publication", err)
		}
		if v, err := s.ListPublications(ctx, actor, "project"); !errors.Is(err, ErrUnauthorized) || len(v) != 0 {
			t.Fatal(actor, "publication list", err)
		}
		if v, err := s.SnapshotRecovery(ctx, actor, "project", backend); !errors.Is(err, ErrUnauthorized) || len(v.Snapshots)+len(v.Publications)+len(v.Restores) != 0 {
			t.Fatal(actor, "recovery", err)
		}
		// The retention endpoint accepts current project viewers.
		status, err := s.GetPublicationTombstone(ctx, actor, "project", p.ID)
		if actor == "operator" || actor == "viewer" {
			if err != nil || status == nil || status.OperationID != tomb.OperationID {
				t.Fatal(actor, "retention", err)
			}
		} else if !errors.Is(err, ErrUnauthorized) || status != nil {
			t.Fatal(actor, "foreign retention", err)
		}
		if _, _, err := s.RevokePublicationTombstone(ctx, actor, "project", p.ID, "undo"); !errors.Is(err, ErrUnauthorized) {
			t.Fatal(actor, "revoke", err)
		}
	}
}

// Simulated source loss and target receipts exercise the transaction boundaries.
// No object storage, filesystem, guest or independent host is involved.
func TestSnapshotPortabilityFailedRestoreFencesReassignedCollection(t *testing.T) {
	s, db, ctx, source, snap, p, backend := publicationRestoreFixture(t)
	op, _, err := s.DeleteSnapshot(ctx, "operator", "project", snap.ID, "delete-local")
	if err != nil {
		t.Fatal(err)
	}
	deleted := hostruntime.SnapshotResult{Version: 1, OperationID: op.OperationID, CommandSHA256: op.CommandSHA256, SnapshotID: snap.ID, State: "deleted", Manifest: snap.Manifest, ManifestSHA256: snap.ManifestSHA256}
	if _, _, err := s.CompleteSnapshot(ctx, source, deleted); err != nil {
		t.Fatal(err)
	}
	revokeNode(t, db, ctx, "node-a")
	// State-only eligibility survives local deletion. No compatible target exists yet.
	view, err := s.SnapshotRecovery(ctx, "operator", "project", backend)
	if err != nil || len(view.Snapshots) != 1 || len(view.Publications) != 1 || view.Snapshots[0].LocalAvailable || view.Snapshots[0].LocalReservedMiB != 0 || !view.Publications[0].Actions["restore"].Eligible || view.Publications[0].OffHostDurable {
		t.Fatal("state-only projection", err)
	}
	if _, _, err := s.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend); !errors.Is(err, ErrNoCapacity) {
		t.Fatal("unavailable target", err)
	}
	target := reassignmentFixture(t, db, ctx)
	if err := s.ConfigureCapacity(ctx, "admin", "node-b", Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); err != nil {
		t.Fatal(err)
	}
	m, replay, err := s.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend)
	if err != nil || replay || m.NodeID != "node-b" || m.ID == snap.SourceMachineID {
		t.Fatal("target admission", err)
	}
	c, err := s.NextCommand(ctx, target)
	if err != nil || c == nil || c.OperationID != m.OperationID {
		t.Fatal("target command", err)
	}
	if _, err := s.AckCommand(ctx, target, c.OperationID, c.SHA256()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete-remote", time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "move", "node-b", CollectionSourceRevoked, backend); err != nil {
		t.Fatal(err)
	}
	expireGrace(t, db, ctx, p.ID)
	for i := 1; i <= PublicationRestoreTerminalAttempts; i++ {
		reportRestoreFailure(t, s, target, c, i, "store_missing")
	}
	if work, err := s.NextPublicationCollectionFor(ctx, target, backend, &backend); err != nil || work != nil || deferredReason(t, db, ctx, p.ID) != "restore_reference" {
		t.Fatal("collector bypassed failed import", err)
	}
	check := func(state, retention string, refs, staging, remote int64) {
		t.Helper()
		v, err := s.SnapshotRecovery(ctx, "operator", "project", backend)
		if err != nil || len(v.Restores) != 1 || len(v.Publications) != 1 {
			t.Fatal("recovery", err)
		}
		r, pub := v.Restores[0], v.Publications[0]
		if r.MachineID != m.ID || r.State != state || r.StagingReservedMiB != staging || r.ReferenceHeld != (refs != 0) || (r.ReleasedAt == nil) != (refs != 0) || r.Failure == nil || !r.Failure.Terminal {
			t.Fatal("restore holds", r)
		}
		if pub.Retention != retention || pub.Actions["restore"].Eligible || pub.RestoreReferences != refs || pub.RemoteReservedMiB != remote || (pub.RemoteReleasedAt == nil) != (remote != 0) || pub.Publication.RemoteMiB != p.RemoteMiB {
			t.Fatal("publication holds", pub)
		}
	}
	check("failed_releasing", "tombstoned", 1, 40, p.RemoteMiB)
	releaseRestoreAbort(t, s, target, c)
	check("failed", "tombstoned", 0, 0, p.RemoteMiB)
	var released bool
	if err := db.QueryRowContext(ctx, `SELECT released_at IS NOT NULL AND compute_released_at IS NOT NULL FROM machine_reservations WHERE machine_id=$1`, m.ID).Scan(&released); err != nil || !released {
		t.Fatal("target reservation", err)
	}
	recheckNow(t, db, ctx, p.ID)
	work, err := s.NextPublicationCollectionFor(ctx, target, backend, &backend)
	if err != nil || work == nil || work.PublicationID != p.ID {
		t.Fatal("collection", err)
	}
	check("failed", "collecting", 0, 0, p.RemoteMiB)
	receipt := completedReport(*work)
	receipt.Report.ManifestAbsenceChecked = false
	if _, _, err := s.CompletePublicationCollection(ctx, target, receipt); !errors.Is(err, ErrConflict) {
		t.Fatal("missing absence proof", err)
	}
	check("failed", "collecting", 0, 0, p.RemoteMiB)
	receipt.Report.ManifestAbsenceChecked = true
	for _, retry := range []bool{false, true} {
		if _, replay, err := s.CompletePublicationCollection(ctx, target, receipt); err != nil || replay != retry {
			t.Fatal("collection receipt", replay, err)
		}
		check("failed", "collected", 0, 0, 0)
	}
}

// An earlier clean stop is evidence only for that incarnation. An exact
// replay returns its snapshot, but a new key cannot capture the running owner.
func TestSnapshotPortabilityNoLiveCaptureAfterRestart(t *testing.T) {
	s, db, ctx, cert, source := snapshotFixture(t, true, true)
	prior := snapshotReady(t, s, ctx, cert, source, "before-restart")
	m, _, err := s.Start(ctx, "operator", "project", source.MachineID, "restart")
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.NextCommand(ctx, cert)
	if err != nil || c == nil || c.OperationID != m.CurrentOperationID || c.OperationID == source.OperationID {
		t.Fatal("restart command", err)
	}
	if _, err := s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); err != nil {
		t.Fatal(err)
	}
	running := runtimeReport(*c, "running", true)
	if _, _, err := s.ObserveRuntime(ctx, cert, running); err != nil {
		t.Fatal(err)
	}
	if got, replay, err := s.CreateSnapshot(ctx, "operator", "project", source.MachineID, "before-restart"); err != nil || !replay || got.ID != prior.ID || got.ManifestSHA256 != prior.ManifestSHA256 {
		t.Fatal("prior stopped capture replay", err)
	}
	if got, replay, err := s.CreateSnapshot(ctx, "operator", "project", source.MachineID, "while-running"); !errors.Is(err, ErrConflict) || replay || got.ID != "" {
		t.Fatal("live capture accepted", err)
	}
	var single bool
	if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM disk_snapshots)=1 AND (SELECT count(*) FROM snapshot_operations)=1 AND (SELECT count(*) FROM snapshot_reservations WHERE released_at IS NULL)=1`).Scan(&single); err != nil || !single {
		t.Fatal("unexpected capture or hold", err)
	}

	// Replaying the original stop cannot stop the new incarnation. A fresh
	// request must bind the second stop and its shutdown evidence to this start.
	stop := func(key string, wantReplay bool) StopRequest {
		t.Helper()
		got, replay, err := s.Stop(ctx, "operator", "project", c.MachineID, key)
		if err != nil || replay != wantReplay {
			t.Fatalf("stop %q replay=%t: %v", key, replay, err)
		}
		return got
	}
	if old := stop("stop-"+source.MachineID, true); old.OperationID != prior.Command.StopOperationID || old.CreateOperationID != source.OperationID {
		t.Fatal("historical stop changed identity")
	}
	second := stop("after-restart", false)
	if second.CreateOperationID != c.OperationID || second.OperationID == prior.Command.StopOperationID {
		t.Fatal("second stop reused prior incarnation")
	}
	result := completeSnapshotStop(t, s, ctx, cert, c, running, second, true)
	if stop("after-restart", true) != second {
		t.Fatal("completed stop retry changed identity")
	}
	if receipt, replay, err := s.CompleteStop(ctx, cert, result); err != nil || !replay || receipt.OperationID != second.OperationID {
		t.Fatal("second stop completion retry", replay, err)
	}
	pending, replay, err := s.CreateSnapshot(ctx, "operator", "project", c.MachineID, "after-restart")
	if err != nil || replay || c.Action != "machine.start" || pending.Command.DiskOwnerOperationID != source.OperationID {
		t.Fatal("capture after cold restart", err)
	}
	verifySnapshotCaptureDelivery(t, s, ctx, cert, *c, pending)
	fresh := completeAdmittedSnapshot(t, s, ctx, cert, pending)
	if fresh.ID == prior.ID || fresh.Command.StopOperationID != second.OperationID ||
		fresh.Command.SourceStartOperationID != c.OperationID || fresh.Command.SourceGeneration != m.Generation ||
		fresh.Command.ShutdownEvidenceSHA256 != hostruntime.ShutdownEvidenceSHA256(*result.Status.Shutdown) {
		t.Fatal("snapshot did not use the restarted machine's clean stop")
	}
}
