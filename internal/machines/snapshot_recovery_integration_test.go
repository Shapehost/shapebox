//go:build integration

package machines

import (
	"errors"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestSnapshotRecoveryProjectAuthorizationAndCurrentCharges(t *testing.T) {
	s, db, ctx, _, snap, backend := publicationFixture(t)
	p, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, "projection-publish", backend)
	if e != nil {
		t.Fatal(e)
	}
	// SEC-07: publication create had no actor.
	if ev := wantAudit(t, ctx, db, "publication.create", "operator", "project", p.ID, p.OperationID); detail(ev, "snapshot_id") != snap.ID {
		t.Fatal("publication event", ev)
	}
	for _, identity := range [][2]string{{"viewer", "project"}, {"foreign", "project"}, {"operator", "foreign-project"}} {
		if _, e = s.SnapshotRecovery(ctx, identity[0], identity[1], backend); !errors.Is(e, ErrUnauthorized) {
			t.Fatal("unauthorized projection", identity, e)
		}
	}
	v, e := s.SnapshotRecovery(ctx, "operator", "project", backend)
	if e != nil {
		t.Fatal(e)
	}
	if len(v.Snapshots) != 1 || len(v.Publications) != 1 || v.ObservedAt.IsZero() {
		t.Fatal("missing catalog", v)
	}
	a, b := v.Snapshots[0], v.Publications[0]
	if a.LocalReservedMiB != 256 || a.TransferReferences != 1 || a.Actions["delete"].Eligible || b.RemoteReservedMiB != p.RemoteMiB || b.StagingReservedMiB != 40 || !b.SourceReferenceHeld || b.OffHostDurable || !b.Actions["cancel"].Eligible {
		t.Fatal("pending holds", a, b)
	}
	if _, _, e = s.CancelPublication(ctx, "operator", "project", p.ID, "projection-cancel"); e != nil {
		t.Fatal(e)
	}
	v, e = s.SnapshotRecovery(ctx, "operator", "project", backend)
	if e != nil {
		t.Fatal(e)
	}
	a, b = v.Snapshots[0], v.Publications[0]
	if a.LocalReservedMiB != 256 || a.TransferReferences != 0 || !a.Actions["delete"].Eligible || b.RemoteReleasedAt == nil || b.StagingReleasedAt == nil || b.RemoteReservedMiB != 0 || b.StagingReservedMiB != 0 || b.SourceReferenceHeld || b.Publication.RemoteMiB != 256 || b.Actions["restore"].Eligible {
		t.Fatal("historical amount confused with held charge", a, b)
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id='operator'`); e != nil {
		t.Fatal(e)
	}
	if _, e = s.SnapshotRecovery(ctx, "operator", "project", backend); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("disabled member read", e)
	}
}
func TestSnapshotRecoveryReleasedPublicationRemainsChargedAfterLocalDelete(t *testing.T) {
	s, db, ctx, cert, snap, p, backend := publicationRestoreFixture(t)
	v, e := s.SnapshotRecovery(ctx, "operator", "project", backend)
	if e != nil {
		t.Fatal(e)
	}
	b := v.Publications[0]
	if b.RemoteReleasedAt != nil || b.StagingReleasedAt == nil || b.Publication.State != "released" || b.RemoteReservedMiB != p.RemoteMiB || b.StagingReservedMiB != 0 || b.SourceReferenceHeld || !b.Actions["restore"].Eligible || b.OffHostDurable {
		t.Fatal("release is not deletion", b)
	}
	op, _, e := s.DeleteSnapshot(ctx, "operator", "project", snap.ID, "projection-delete")
	if e != nil {
		t.Fatal(e)
	}
	wantAudit(t, ctx, db, "snapshot.delete", "operator", "project", snap.ID, op.OperationID)
	result := hostruntime.SnapshotResult{Version: 1, OperationID: op.OperationID, CommandSHA256: op.CommandSHA256, SnapshotID: snap.ID, State: "deleted", Manifest: snap.Manifest, ManifestSHA256: snap.ManifestSHA256}
	if _, _, e = s.CompleteSnapshot(ctx, cert, result); e != nil {
		t.Fatal(e)
	}
	var node string
	if e = db.QueryRowContext(ctx, `SELECT node_id FROM snapshot_operations WHERE operation_id=$1`, op.OperationID).Scan(&node); e != nil {
		t.Fatal(e)
	}
	wantCompletion(t, ctx, db, "snapshot.delete", snap.ID, op.OperationID, node)
	v, e = s.SnapshotRecovery(ctx, "operator", "project", backend)
	if e != nil {
		t.Fatal(e)
	}
	if v.Snapshots[0].LocalReleasedAt == nil || v.Snapshots[0].LocalAvailable || v.Snapshots[0].LocalReservedMiB != 0 || !v.Publications[0].Actions["restore"].Eligible || v.Publications[0].RemoteReservedMiB != p.RemoteMiB {
		t.Fatal("local deletion hid remote recovery", v)
	}
	backend.Enabled = false
	v, e = s.SnapshotRecovery(ctx, "operator", "project", backend)
	if e != nil || v.Publications[0].Actions["restore"].Eligible {
		t.Fatal("disabled backend eligible", e)
	}
}
func TestSnapshotRecoveryPendingImportVisibility(t *testing.T) {
	s, _, ctx, _, _, p, backend := publicationRestoreFixture(t)
	m, _, e := s.RestorePublication(ctx, "operator", "project", p.ID, "projection-restore", backend)
	if e != nil {
		t.Fatal(e)
	}
	v, e := s.SnapshotRecovery(ctx, "operator", "project", backend)
	if e != nil {
		t.Fatal(e)
	}
	if len(v.Restores) != 1 || v.Restores[0].MachineID != m.ID || !v.Restores[0].ReferenceHeld || v.Restores[0].StagingReservedMiB != 40 || !v.Restores[0].Actions["abort"].Eligible || v.Publications[0].RestoreReferences != 1 {
		t.Fatal("missing import hold", v)
	}
	if _, _, e = s.AbortPublicationRestore(ctx, "operator", "project", m.ID, "projection-abort"); e != nil {
		t.Fatal(e)
	}
	v, e = s.SnapshotRecovery(ctx, "operator", "project", backend)
	if e != nil {
		t.Fatal(e)
	}
	if v.Restores[0].State != "abort_requested" || v.Restores[0].Actions["abort"].Eligible || v.Restores[0].StagingReservedMiB != 40 || !v.Restores[0].ReferenceHeld {
		t.Fatal("abort request released holds", v.Restores)
	}
}
