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

func TestSnapshotRecoveryPublicationCancellationRefusal(t *testing.T) {
	s, _, ctx, cert, snap, other, backend := twoPublicationSources(t)
	// Keep an unrelated publication on the same node visible to its own project.
	foreign, _, err := s.CreatePublication(ctx, "foreign", "foreign-project", other.ID, "other", backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CancelPublication(ctx, "foreign", "foreign-project", foreign.ID, "other-cancel"); err != nil {
		t.Fatal(err)
	}
	p, command, cancel := journalCancelDispatched(t, s, ctx, cert, snap, "refusal", backend)
	load := func(state string, held bool) *PublicationCancellationRefusal {
		t.Helper()
		view, err := s.SnapshotRecovery(ctx, "operator", "project", backend)
		if err != nil || len(view.Publications) != 1 || len(view.Snapshots) != 1 {
			t.Fatal("recovery catalog", err)
		}
		item := view.Publications[0]
		if item.Publication.ID != p.ID || item.Publication.State != state ||
			item.RemoteReservedMiB != p.RemoteMiB || item.RemoteReleasedAt != nil ||
			item.SourceReferenceHeld != held || (item.StagingReleasedAt == nil) != held ||
			item.Actions["restore"].Eligible || item.Actions["delete"].Eligible == held {
			t.Fatal("unexpected cancellation state or holds", item)
		}
		var staging, refs int64
		if held {
			staging, refs = p.StagingMiB, 1
		}
		if item.StagingReservedMiB != staging || view.Snapshots[0].TransferReferences != refs {
			t.Fatal("incorrect staging charge or transfer reference", item.StagingReservedMiB, view.Snapshots[0].TransferReferences)
		}
		return item.Publication.CancellationRefusal
	}
	if load("canceling", true) != nil {
		t.Fatal("unexpected refusal before node report")
	}
	for i := int64(1); i <= 2; i++ {
		want, err := s.RefusePublicationCancellation(ctx, cert, PublicationCancellationRefusalRequest{
			Cancellation: cancel, Reason: "node_journal_full", JournalRecords: 1024,
		})
		if err != nil || want.Refusals != i {
			t.Fatal("node refusal", i, err)
		}
		if got := load("canceling", true); got == nil || *got != want {
			t.Fatal("recovery refusal differs from node report", got, want)
		}
	}
	view, err := s.SnapshotRecovery(ctx, "foreign", "foreign-project", backend)
	if err != nil || len(view.Publications) != 1 || view.Publications[0].Publication.ID != foreign.ID ||
		view.Publications[0].Publication.CancellationRefusal != nil {
		t.Fatal("unrelated project saw another publication or refusal", err)
	}
	drained, _, err := s.CompletePublicationDrain(ctx, cert, cancel)
	if err != nil || load("canceling", true) != nil {
		t.Fatal("refusal must clear at drain", err)
	}
	receipt := hostruntime.ExportStatus{Version: 1, Command: command, CommandSHA256: command.SHA256(), State: "released", Decision: &drained.Decision}
	if _, _, err := s.CompletePublicationCancellationRelease(ctx, cert, cancel, receipt); err != nil {
		t.Fatal(err)
	}
	if load("canceled_dispatched", false) != nil {
		t.Fatal("refusal reappeared after release")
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

// SNP-21: age alone must not trigger local deletion or remote collection.
func TestSnapshotRecoveryAgeAloneDoesNotExpireSnapshotOrPublication(t *testing.T) {
	s, db, ctx, cert, snap, pub, backend := publicationRestoreFixture(t)
	// Backdate both inventories without creating a delete operation or tombstone.
	// The capture receipt's completed_at must still match ready_at.
	if _, err := db.ExecContext(ctx, `WITH aged AS (
		UPDATE snapshot_operations SET requested_at=requested_at-interval '10 years',
			completed_at=completed_at-interval '10 years'
		WHERE snapshot_id=$1 AND action='create' RETURNING snapshot_id,completed_at
	)
	UPDATE disk_snapshots
		SET created_at=created_at-interval '10 years', ready_at=aged.completed_at
		FROM aged WHERE id=aged.snapshot_id`, snap.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE snapshot_publications
		SET created_at=created_at-interval '10 years', dispatch_started_at=dispatch_started_at-interval '10 years'
		WHERE id=$1`, pub.ID); err != nil {
		t.Fatal(err)
	}
	if op, err := s.NextSnapshot(ctx, cert); err != nil || op != nil {
		t.Fatal("unexpected snapshot work", op, err)
	}
	if op, err := s.NextPublicationCollection(ctx, cert, backend); err != nil || op != nil {
		t.Fatal("unexpected collection work", op, err)
	}
	view, err := s.SnapshotRecovery(ctx, "operator", "project", backend)
	if err != nil || view.RetentionPolicy != "manual_no_automatic_expiry" || len(view.Snapshots) != 1 || len(view.Publications) != 1 {
		t.Fatal("expected both inventories under manual retention", view, err)
	}
	local, remote := view.Snapshots[0], view.Publications[0]
	if local.Snapshot.ID != snap.ID || !local.Snapshot.CreatedAt.Before(snap.CreatedAt.AddDate(-9, 0, 0)) ||
		!local.LocalAvailable || local.LocalReservedMiB <= 0 || !local.Actions["restore"].Eligible {
		t.Fatal("old snapshot must remain charged and restorable", local)
	}
	if remote.Publication.ID != pub.ID || !remote.Publication.CreatedAt.Before(pub.CreatedAt.AddDate(-9, 0, 0)) ||
		remote.Retention != "" || remote.RemoteReservedMiB != pub.RemoteMiB || !remote.Actions["restore"].Eligible {
		t.Fatal("old publication must remain charged and restorable", remote)
	}
}

const insertUnexpectedPublicationCancellation = `INSERT INTO snapshot_publication_cancellations
 (publication_id,cancel_operation_id,cancellation,cancellation_sha256,requested_at)
 VALUES ($1,$2,'{}',decode(repeat('ab',32),'hex'),clock_timestamp())`

func TestSnapshotRecoveryPendingPublicationUnexpectedCancellation(t *testing.T) {
	s, db, ctx, cert, snap, backend := publicationFixture(t)
	p, _, err := s.CreatePublication(ctx, "operator", "project", snap.ID, "pending-publish", backend)
	if err != nil {
		t.Fatal(err)
	}
	// A cancellation row references an existing dispatch.
	command, err := s.NextPublication(ctx, cert, backend)
	if err != nil || command == nil || command.PublicationID != p.ID {
		t.Fatal("dispatch", command, err)
	}
	check := func(want RecoveryAction) {
		t.Helper()
		view, err := s.SnapshotRecovery(ctx, "operator", "project", backend)
		if err != nil || len(view.Publications) != 1 || len(view.Snapshots) != 1 {
			t.Fatal("recovery catalog", err)
		}
		item := view.Publications[0]
		if item.Publication.ID != p.ID || item.Publication.State != "pending" || item.Publication.CancelOperationID != "" ||
			item.RemoteReservedMiB != p.RemoteMiB || item.StagingReservedMiB != p.StagingMiB ||
			item.RemoteReleasedAt != nil || item.StagingReleasedAt != nil || !item.SourceReferenceHeld ||
			view.Snapshots[0].TransferReferences != 1 || item.Actions["cancel"] != want {
			t.Fatal("unexpected pending publication or holds", item, view.Snapshots[0].TransferReferences)
		}
	}
	check(recoveryAction(true, ""))
	if _, err := db.ExecContext(ctx, insertUnexpectedPublicationCancellation, p.ID, p.OperationID); err != nil {
		t.Fatal(err)
	}
	blocked := RecoveryAction{Reason: unexpectedPublicationCancellation}
	check(blocked)
	if _, replay, err := s.CancelPublication(ctx, "operator", "project", p.ID, "blocked-cancel"); replay || !errors.Is(err, ErrConflict) {
		t.Fatal("unexpected cancellation admission", replay, err)
	}
	check(blocked)
	var unchanged bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM snapshot_publication_cancellations c JOIN operations o ON o.id=c.cancel_operation_id
 WHERE c.publication_id=$1 AND o.id=$2 AND o.status='running' AND o.revision=1)
 AND NOT EXISTS(SELECT 1 FROM operations WHERE project_id='project' AND action='snapshot.publish.cancel' AND idempotency_key='blocked-cancel')`,
		p.ID, p.OperationID).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("refusal changed operation history", err)
	}
}

func TestSnapshotRecoveryUnexpectedPublicationCancellation(t *testing.T) {
	s, db, ctx, _, _, p, backend := publicationRestoreFixture(t)
	// A released publication has a verified receipt and no cancellation.
	// An inconsistent cancellation row must block the same actions as admission.
	if _, err := db.ExecContext(ctx, insertUnexpectedPublicationCancellation, p.ID, p.OperationID); err != nil {
		t.Fatal(err)
	}
	view, err := s.SnapshotRecovery(ctx, "operator", "project", backend)
	if err != nil || len(view.Publications) != 1 {
		t.Fatal("recovery catalog", err)
	}
	item := view.Publications[0]
	if item.Publication.ID != p.ID || item.RemoteReservedMiB != p.RemoteMiB ||
		item.Actions["restore"].Eligible || item.Actions["delete"].Eligible ||
		item.Actions["restore"].Reason != "The publication has an unexpected cancellation record. Ask an operator to check the publication." {
		t.Fatal("unexpected cancellation did not block recovery", item)
	}
	if _, _, err := s.RestorePublication(ctx, "operator", "project", p.ID, "blocked-restore", backend); !errors.Is(err, ErrConflict) {
		t.Fatal("unexpected cancellation allowed restore", err)
	}
}
