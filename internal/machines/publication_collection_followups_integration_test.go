//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// expireLease is fixture-only time travel past the collection lease.
func expireLease(t *testing.T, db *sql.DB, ctx context.Context, publication string) {
	t.Helper()
	if _, e := db.ExecContext(ctx, `UPDATE snapshot_publication_tombstones SET collection_lease_until=clock_timestamp()-interval '1 second' WHERE publication_id=$1 AND revoked_at IS NULL AND collection_started_at IS NOT NULL`, publication); e != nil {
		t.Fatal(e)
	}
}

// reassignmentFixture adds node-b in the same pool with a delivery
// certificate, and makes the platform admin a project owner.
func reassignmentFixture(t *testing.T, db *sql.DB, ctx context.Context) *x509.Certificate {
	t.Helper()
	var artifacts []byte
	if e := db.QueryRowContext(ctx, `SELECT manifest FROM node_artifact_policies LIMIT 1`).Scan(&artifacts); e != nil {
		t.Fatal(e)
	}
	addQualifiedNode(t, db, ctx, "node-b", strings.Repeat("b", 32), "bb", string(artifacts))
	if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES('project','admin','owner')`); e != nil {
		t.Fatal(e)
	}
	return deliveryCert(t, db, ctx, "node-b")
}

func revokeNode(t *testing.T, db *sql.DB, ctx context.Context, node string) {
	t.Helper()
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET state='Revoked',revoked_at=clock_timestamp() WHERE id=$1`, node); e != nil {
		t.Fatal(e)
	}
}

func TestPublicationCollectionReassignmentAfterSourceLoss(t *testing.T) {
	s, db, ctx, certA, _, p, backend := publicationRestoreFixture(t)
	certB := reassignmentFixture(t, db, ctx)
	if _, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); e != nil {
		t.Fatal(e)
	}
	expireGrace(t, db, ctx, p.ID)
	// Nothing to move before the request validates and authorizes.
	if _, _, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "move", "node-b", "source_lost", backend); !errors.Is(e, ErrInvalid) {
		t.Fatal("unknown disposition", e)
	}
	if _, _, e := s.ReassignPublicationCollection(ctx, "operator", "project", p.ID, "move", "node-b", CollectionSourceDeclaredLost, backend); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("project operator reassigned collection", e)
	}
	// The source node starts collection and holds the lease.
	c, e := s.NextPublicationCollectionFor(ctx, certA, backend, &backend)
	if e != nil || c == nil || c.NodeID != "node-a" {
		t.Fatal("source collection", c, e)
	}
	var lease time.Time
	if e = db.QueryRowContext(ctx, `SELECT collection_lease_until FROM snapshot_publication_tombstones WHERE publication_id=$1`, p.ID).Scan(&lease); e != nil || time.Until(lease) < 50*time.Minute {
		t.Fatal("hand-out did not take the lease", lease, e)
	}
	for name, try := range map[string]func() error{
		"source not revoked": func() error {
			_, _, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "revoked-claim", "node-b", CollectionSourceRevoked, backend)
			return e
		},
		"lease live": func() error {
			_, _, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "early", "node-b", CollectionSourceDeclaredLost, backend)
			return e
		},
		"same node": func() error {
			_, _, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "self", "node-a", CollectionSourceDeclaredLost, backend)
			return e
		},
		"unknown node": func() error {
			_, _, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "ghost", "node-x", CollectionSourceDeclaredLost, backend)
			return e
		},
	} {
		if e := try(); !errors.Is(e, ErrConflict) {
			t.Fatal(name, e)
		}
	}
	expireLease(t, db, ctx, p.ID)
	if _, _, e = s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "revoked-claim-2", "node-b", CollectionSourceRevoked, backend); !errors.Is(e, ErrConflict) {
		t.Fatal("source_revoked accepted for a node that is not revoked", e)
	}
	other := backend
	other.ConfigSHA256 = strings.Repeat("c", 64)
	if _, _, e = s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "wrong-cp-backend", "node-b", CollectionSourceDeclaredLost, other); !errors.Is(e, ErrConflict) {
		t.Fatal("reassigned through a control plane without the destination identity", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET pool='other' WHERE id='node-b'`); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "other-pool", "node-b", CollectionSourceDeclaredLost, backend); !errors.Is(e, ErrConflict) {
		t.Fatal("reassigned to another pool", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET pool='lab' WHERE id='node-b'`); e != nil {
		t.Fatal(e)
	}
	a, replay, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "move", "node-b", CollectionSourceDeclaredLost, backend)
	if e != nil || replay || a.FromNodeID != "node-a" || a.ToNodeID != "node-b" || !a.CollectionStarted || a.Disposition != CollectionSourceDeclaredLost {
		t.Fatal("reassign", a, e)
	}
	if again, replay, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "move", "node-b", CollectionSourceDeclaredLost, backend); e != nil || !replay || again.OperationID != a.OperationID {
		t.Fatal("reassign replay", again, e)
	}
	if _, _, e = s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "move", "node-a", CollectionSourceDeclaredLost, backend); !errors.Is(e, ErrConflict) {
		t.Fatal("changed replay", e)
	}
	// The previous collector is fenced out at once: no work, no completion.
	if again, e := s.NextPublicationCollectionFor(ctx, certA, backend, &backend); e != nil || again != nil {
		t.Fatal("old collector still handed work", again, e)
	}
	if _, _, e = s.CompletePublicationCollection(ctx, certA, completedReport(*c)); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("old collector completed", e)
	}
	if !remoteHeld(t, db, ctx, p.ID) {
		t.Fatal("charge released by refused completion")
	}
	// The new collector must show it reaches the same destination identity.
	if got, e := s.NextPublicationCollectionFor(ctx, certB, backend, nil); e != nil || got != nil {
		t.Fatal("collector without reported identity got work", got, e)
	}
	if got, e := s.NextPublicationCollectionFor(ctx, certB, backend, &other); e != nil || got != nil {
		t.Fatal("collector with another identity got work", got, e)
	}
	moved, e := s.NextPublicationCollectionFor(ctx, certB, backend, &backend)
	if e != nil || moved == nil || moved.NodeID != "node-b" || moved.PlanSHA256 != c.PlanSHA256 {
		t.Fatal("new collector", moved, e)
	}
	// Exactly one collector: moving it again waits for node-b's lease.
	if _, _, e = s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "move-back", "node-a", CollectionSourceDeclaredLost, backend); !errors.Is(e, ErrConflict) {
		t.Fatal("reassigned during a live lease", e)
	}
	result := completedReport(*moved)
	for _, wantReplay := range []bool{false, true} {
		done, replay, err := s.CompletePublicationCollection(ctx, certB, result)
		if err != nil || replay != wantReplay || remoteHeld(t, db, ctx, p.ID) {
			t.Fatal("completion", wantReplay, err)
		}
		// The first acknowledgement is built in memory. A replay reads
		// the JSON stored at commit. Both must identify the assigned collector.
		raw, err := json.Marshal(done)
		var ack PublicationTombstone
		if err != nil || json.Unmarshal(raw, &ack) != nil || ack.NodeID != "node-a" || ack.CollectorNodeID != moved.NodeID ||
			ack.OperationID != moved.TombstoneOperationID || ack.PublicationID != p.ID || ack.ProjectID != moved.ProjectID ||
			ack.CollectedAt == nil || ack.CollectedAt.IsZero() || ack.RevokedAt != nil || ack.RevokeOperationID != "" ||
			ack.Collection == nil || *ack.Collection != result {
			t.Fatal("wrong collection acknowledgement", wantReplay)
		}
	}
	var releases int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_publication_reservations WHERE publication_id=$1 AND remote_released_at IS NOT NULL`, p.ID).Scan(&releases); e != nil || releases != 1 {
		t.Fatal("remote charge release", releases, e)
	}
	expireLease(t, db, ctx, p.ID)
	if _, _, e = s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "after-collection", "node-a", CollectionSourceDeclaredLost, backend); !errors.Is(e, ErrConflict) {
		t.Fatal("reassigned a collected tombstone", e)
	}
	var status string
	var assignments int
	if e = db.QueryRowContext(ctx, `SELECT o.status,(SELECT count(*) FROM snapshot_publication_collection_assignments WHERE publication_id=$2) FROM operations o WHERE o.id=$1`, a.OperationID, p.ID).Scan(&status, &assignments); e != nil || status != "succeeded" || assignments != 1 {
		t.Fatal("assignment record", status, assignments, e)
	}
	if v, e := s.GetPublicationTombstone(ctx, "viewer", "project", p.ID); e != nil || v == nil || v.NodeID != "node-a" || v.CollectorNodeID != "node-b" {
		t.Fatal("retention view", v, e)
	}
}

// A source node lost before it released its export reference blocks
// collection on that reference. Revoking the node waives it for a reassigned
// collector; a declaration of loss alone does not.
func TestPublicationCollectionRevokedSourceWaivesUnreleasedTransferReference(t *testing.T) {
	s, db, ctx, certA, _, _, backend := publicationRestoreFixture(t)
	certB := reassignmentFixture(t, db, ctx)
	source := sourceMachine(t, s, ctx)
	snap := snapshotReady(t, s, ctx, certA, source, "unreleased")
	q, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, "unreleased", backend)
	if e != nil {
		t.Fatal(e)
	}
	export, e := s.NextPublication(ctx, certA, backend)
	if e != nil || export == nil || export.PublicationID != q.ID {
		t.Fatal("dispatch", export, e)
	}
	if _, _, e = s.CompletePublication(ctx, certA, PublicationResult{Command: *export, ManifestSHA256: strings.Repeat("f", 64)}); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.TombstonePublication(ctx, "operator", "project", q.ID, "delete", time.Hour); e != nil {
		t.Fatal(e)
	}
	expireGrace(t, db, ctx, q.ID)
	if c, e := s.NextPublicationCollectionFor(ctx, certA, backend, &backend); e != nil || c != nil || deferredReason(t, db, ctx, q.ID) != "transfer_reference" {
		t.Fatal("unreleased export reference did not defer", c, e)
	}
	if _, _, e = s.ReassignPublicationCollection(ctx, "admin", "project", q.ID, "lost", "node-b", CollectionSourceDeclaredLost, backend); e != nil {
		t.Fatal(e)
	}
	recheckNow(t, db, ctx, q.ID)
	if c, e := s.NextPublicationCollectionFor(ctx, certB, backend, &backend); e != nil || c != nil || deferredReason(t, db, ctx, q.ID) != "transfer_reference" {
		t.Fatal("declared loss alone waived the export reference", c, e)
	}
	revokeNode(t, db, ctx, "node-a")
	recheckNow(t, db, ctx, q.ID)
	c, e := s.NextPublicationCollectionFor(ctx, certB, backend, &backend)
	if e != nil || c == nil || c.NodeID != "node-b" || c.Plan.Sweep || c.Plan.Target.ManifestSHA256 != strings.Repeat("f", 64) {
		t.Fatal("revoked source waiver", c, e)
	}
	// A revoked source with a pending tombstone can also be reassigned with
	// the checked disposition.
	if _, _, e = s.CompletePublicationCollection(ctx, certB, completedReport(*c)); e != nil {
		t.Fatal(e)
	}
}

func TestPublicationCollectionReassignRevokedSourceBeforeStart(t *testing.T) {
	s, db, ctx, _, _, p, backend := publicationRestoreFixture(t)
	certB := reassignmentFixture(t, db, ctx)
	if _, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); e != nil {
		t.Fatal(e)
	}
	revokeNode(t, db, ctx, "node-a")
	// During grace the move is recorded; nothing is handed out before grace.
	a, _, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "move", "node-b", CollectionSourceRevoked, backend)
	if e != nil || a.CollectionStarted {
		t.Fatal("reassign before start", a, e)
	}
	if c, e := s.NextPublicationCollectionFor(ctx, certB, backend, &backend); e != nil || c != nil {
		t.Fatal("collection during grace", c, e)
	}
	// A revoked target is never eligible.
	if _, _, e = s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "back", "node-a", CollectionSourceDeclaredLost, backend); !errors.Is(e, ErrConflict) {
		t.Fatal("reassigned to a revoked node", e)
	}
	// The tombstone is still revocable before collection starts.
	if r, _, e := s.RevokePublicationTombstone(ctx, "operator", "project", p.ID, "undo"); e != nil || r.RevokedAt == nil || r.CollectorNodeID != "node-b" {
		t.Fatal("revoke after reassignment", r, e)
	}
}

// A hand-out and a reassignment racing for the same tombstone serialize on
// the project lock: either the source starts (and its lease blocks the move)
// or the move wins (and the source gets no work). Never both.
func TestPublicationCollectionHandoutAndReassignmentNeverBothWin(t *testing.T) {
	for i := 0; i < 4; i++ {
		t.Run("race", func(t *testing.T) {
			s, db, ctx, certA, _, p, backend := publicationRestoreFixture(t)
			reassignmentFixture(t, db, ctx)
			if _, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); e != nil {
				t.Fatal(e)
			}
			expireGrace(t, db, ctx, p.ID)
			var c *PublicationCollection
			var handErr, moveErr error
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); c, handErr = s.NextPublicationCollectionFor(ctx, certA, backend, &backend) }()
			go func() {
				defer wg.Done()
				_, _, moveErr = s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "move", "node-b", CollectionSourceDeclaredLost, backend)
			}()
			wg.Wait()
			if handErr != nil || (moveErr != nil && !errors.Is(moveErr, ErrConflict)) {
				t.Fatal(handErr, moveErr)
			}
			if (c != nil) == (moveErr == nil) {
				t.Fatal("hand-out and reassignment both won or both lost", c != nil, moveErr)
			}
			var collector string
			if e := db.QueryRowContext(ctx, `SELECT collector_node_id FROM snapshot_publication_tombstones WHERE publication_id=$1`, p.ID).Scan(&collector); e != nil || (c != nil) != (collector == "node-a") {
				t.Fatal("collector", collector, e)
			}
		})
	}
}

// cancelDispatched drives a new publication through dispatch, cancellation,
// drain and helper release, leaving canceled_dispatched remote debt.
func cancelDispatched(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, backend PublicationBackend, name string) SnapshotPublication {
	t.Helper()
	snap := snapshotReady(t, s, ctx, cert, sourceMachine(t, s, ctx), name)
	p, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, name, backend)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextPublication(ctx, cert, backend)
	if e != nil || c == nil || c.PublicationID != p.ID {
		t.Fatal("dispatch", c, e)
	}
	if _, _, e = s.CancelPublication(ctx, "operator", "project", p.ID, name+"-cancel"); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.TombstonePublication(ctx, "operator", "project", p.ID, name+"-early-delete", time.Hour); !errors.Is(e, ErrConflict) {
		t.Fatal("tombstoned a cancellation that may still be writing", e)
	}
	cancellation, found, e := s.NextPublicationCancellation(ctx, cert)
	if e != nil || !found {
		t.Fatal("cancellation", e)
	}
	if _, _, e = s.CompletePublicationDrain(ctx, cert, cancellation); e != nil {
		t.Fatal(e)
	}
	decision := hostruntime.ExportDecision{Version: 1, PublicationID: p.ID, OperationID: p.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
	receipt := hostruntime.ExportStatus{Version: 1, Command: *c, CommandSHA256: c.SHA256(), State: "released", Decision: &decision}
	if _, _, e = s.CompletePublicationCancellationRelease(ctx, cert, cancellation, receipt); e != nil {
		t.Fatal(e)
	}
	got, e := s.GetPublication(ctx, "operator", "project", p.ID)
	if e != nil || got.State != "canceled_dispatched" {
		t.Fatal(got, e)
	}
	return got
}

func TestCanceledDispatchedRemoteDebtCollectsThroughFencedSweep(t *testing.T) {
	s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
	q := cancelDispatched(t, s, ctx, cert, backend, "canceled")
	view, e := s.SnapshotRecovery(ctx, "operator", "project", backend)
	if e != nil || len(view.Publications) != 2 {
		t.Fatal(view, e)
	}
	for _, item := range view.Publications {
		if !item.Actions["delete"].Eligible || item.Actions["delete-revoke"].Eligible {
			t.Fatal("delete eligibility", item.Publication.ID, item.Actions)
		}
	}
	if !remoteHeld(t, db, ctx, q.ID) {
		t.Fatal("cancellation debt not held")
	}
	tomb, _, e := s.TombstonePublication(ctx, "operator", "project", q.ID, "delete-debt", time.Hour)
	if e != nil || tomb.CollectorNodeID != "node-a" {
		t.Fatal("tombstone debt", tomb, e)
	}
	if view, e = s.SnapshotRecovery(ctx, "operator", "project", backend); e != nil {
		t.Fatal(e)
	}
	for _, item := range view.Publications {
		if item.Publication.ID == q.ID && (item.Retention != "tombstoned" || item.Actions["delete"].Eligible || !item.Actions["delete-revoke"].Eligible) {
			t.Fatal("tombstoned debt actions", item.Actions)
		}
	}
	expireGrace(t, db, ctx, q.ID)
	c, e := s.NextPublicationCollectionFor(ctx, cert, backend, &backend)
	if e != nil || c == nil || c.PublicationID != q.ID || !c.Plan.Sweep || c.Plan.Target.ManifestSHA256 != "" || len(c.Plan.Protectors) != 1 || c.Plan.Protectors[0].ID != p.ID || c.Plan.Protectors[0].ManifestSHA256 != strings.Repeat("e", 64) {
		t.Fatal("sweep plan", c, e)
	}
	// A sweep fences new uploads in the project like any collection.
	pendingSnap := snapshotReady(t, s, ctx, cert, sourceMachine(t, s, ctx), "pending-during-sweep")
	if _, _, e = s.CreatePublication(ctx, "operator", "project", pendingSnap.ID, "pending-during-sweep", backend); e != nil {
		t.Fatal(e)
	}
	if export, e := s.NextPublication(ctx, cert, backend); e != nil || export != nil {
		t.Fatal("upload dispatched during sweep", export, e)
	}
	report := snapshotpublication.CollectionReport{PublicationID: q.ID, Sweep: true, ManifestAbsentBefore: true, ManifestAbsenceChecked: true, TargetChunks: 5, DeletedChunks: 2, RetainedSharedChunks: 3, ProtectorsRead: 1}
	result := PublicationCollectionResult{PublicationID: q.ID, TombstoneOperationID: c.TombstoneOperationID, PlanSHA256: c.PlanSHA256, Report: report}
	for name, mutate := range map[string]func(*PublicationCollectionResult){
		"omitted protector":           func(r *PublicationCollectionResult) { r.Report.ProtectorsRead = 0 },
		"pinned protector absent":     func(r *PublicationCollectionResult) { r.Report.ProtectorsRead, r.Report.ProtectorsAbsent = 0, 1 },
		"not a sweep report":          func(r *PublicationCollectionResult) { r.Report.Sweep = false },
		"absent manifest with digest": func(r *PublicationCollectionResult) { r.Report.ManifestSHA256 = strings.Repeat("a", 64) },
		"unbalanced counts":           func(r *PublicationCollectionResult) { r.Report.DeletedChunks = 3 },
		"absence unchecked":           func(r *PublicationCollectionResult) { r.Report.ManifestAbsenceChecked = false },
	} {
		bad := result
		mutate(&bad)
		if _, _, e = s.CompletePublicationCollection(ctx, cert, bad); !errors.Is(e, ErrConflict) {
			t.Fatal(name, e)
		}
	}
	if !remoteHeld(t, db, ctx, q.ID) || !remoteHeld(t, db, ctx, p.ID) {
		t.Fatal("invalid sweep released debt or protector charge")
	}
	done, _, e := s.CompletePublicationCollection(ctx, cert, result)
	if e != nil || done.CollectedAt == nil || remoteHeld(t, db, ctx, q.ID) || !remoteHeld(t, db, ctx, p.ID) {
		t.Fatal("sweep completion", done, e)
	}
	// The collected debt no longer protects; the verified publication is still
	// a normal, pinned target.
	if _, _, e = s.TombstonePublication(ctx, "operator", "project", p.ID, "delete-p", time.Hour); e != nil {
		t.Fatal(e)
	}
	expireGrace(t, db, ctx, p.ID)
	// The pending upload admitted during the sweep now dispatches first and
	// fences collection until it finishes.
	if export, e := s.NextPublication(ctx, cert, backend); e != nil || export == nil {
		t.Fatal("dispatch after sweep", export, e)
	}
	if next, e := s.NextPublicationCollectionFor(ctx, cert, backend, &backend); e != nil || next != nil || deferredReason(t, db, ctx, p.ID) != "upload_in_flight" {
		t.Fatal("collection during upload", next, e)
	}
}

// SEC-57: collection-reassign refuses an unknown publication id, or another
// project's, exactly like a non-member (403 unauthorized), even when the
// caller's project has machine and publication quota rows. A publication of
// the caller's project without a live tombstone stays a state conflict (409).
func TestPublicationCollectionReassignUnknownOrForeignIDAnswersLikeUnknown(t *testing.T) {
	s, db, ctx, _, _, p, backend := publicationRestoreFixture(t)
	reassignmentFixture(t, db, ctx)
	// The platform admin also owns the foreign project, which has machine and
	// publication quota, so its quota locks succeed and only the ownership
	// check can refuse.
	if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES('foreign-project','admin','owner')`); e != nil {
		t.Fatal(e)
	}
	if e := s.ConfigureQuota(ctx, "admin", "foreign-project", Quota{Pool: "lab", Machines: 1, VCPUs: 1, MemoryMiB: 512, DiskMiB: 512}); e != nil {
		t.Fatal(e)
	}
	if e := s.ConfigurePublicationQuota(ctx, "admin", "foreign-project", PublicationQuota{RemoteMiB: 1024, PendingLimit: 1}); e != nil {
		t.Fatal(e)
	}
	ghost := strings.Repeat("d", 32)
	reassigns := func() int {
		t.Helper()
		var ops, rows int
		if e := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM operations WHERE action='snapshot.publication.collection.reassign'),(SELECT count(*) FROM snapshot_publication_collection_assignments)`).Scan(&ops, &rows); e != nil {
			t.Fatal(e)
		}
		if ops != rows {
			t.Fatal("reassign operations and assignment rows differ", ops, rows)
		}
		return ops
	}
	collector := func() string {
		t.Helper()
		var node string
		if e := db.QueryRowContext(ctx, `SELECT collector_node_id FROM snapshot_publication_tombstones WHERE publication_id=$1 AND revoked_at IS NULL`, p.ID).Scan(&node); e != nil {
			t.Fatal(e)
		}
		return node
	}
	refused := func(when string) {
		t.Helper()
		for _, c := range []struct{ name, actor, project, publication string }{
			{"platform admin/own-ghost", "admin", "project", ghost},
			{"platform admin/cross-real", "admin", "foreign-project", p.ID},
			{"platform admin/cross-ghost", "admin", "foreign-project", ghost},
			{"foreign owner/cross-real", "foreign", "foreign-project", p.ID},
			{"non-admin operator/own-real", "operator", "project", p.ID},
			{"viewer/own-real", "viewer", "project", p.ID},
			{"non-member/real", "foreign", "project", p.ID},
		} {
			for _, to := range []string{"node-b", "node-a"} {
				if _, _, e := s.ReassignPublicationCollection(ctx, c.actor, c.project, c.publication, "probe-"+when, to, CollectionSourceDeclaredLost, backend); !errors.Is(e, ErrUnauthorized) {
					t.Errorf("%s: %s collection-reassign to %s: %v, want ErrUnauthorized", when, c.name, to, e)
				}
			}
		}
	}
	// Own real publication, never tombstoned: a state conflict.
	if _, _, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "own-not-live", "node-b", CollectionSourceDeclaredLost, backend); !errors.Is(e, ErrConflict) {
		t.Fatal("own publication without a tombstone", e)
	}
	refused("no tombstone")
	if _, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); e != nil {
		t.Fatal(e)
	}
	// A live tombstone on the real id changes nothing for a foreign or
	// unknown id, and the refused calls leave the collector in place.
	refused("live tombstone")
	// A platform administrator with only read membership is refused 403 for
	// a reassignable own publication.
	role := func(r string) {
		t.Helper()
		if _, e := db.ExecContext(ctx, `UPDATE project_memberships SET role=$1 WHERE project_id='project' AND user_id='admin'`, r); e != nil {
			t.Fatal(e)
		}
	}
	role("viewer")
	if _, _, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "probe-viewer", "node-b", CollectionSourceDeclaredLost, backend); !errors.Is(e, ErrUnauthorized) {
		t.Errorf("platform admin with read membership: %v, want ErrUnauthorized", e)
	}
	role("owner")
	if node := collector(); node != "node-a" {
		t.Fatal("refused reassign moved the collector", node)
	}
	if n := reassigns(); n != 0 {
		t.Fatal("refused reassigns recorded operations", n)
	}
	a, replay, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "move", "node-b", CollectionSourceDeclaredLost, backend)
	if e != nil || replay || a.FromNodeID != "node-a" || a.ToNodeID != "node-b" {
		t.Fatal("own reassign", a, e)
	}
	if again, replay, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "move", "node-b", CollectionSourceDeclaredLost, backend); e != nil || !replay || again.OperationID != a.OperationID {
		t.Fatal("own reassign replay", again, e)
	}
	// Ownership is checked before the idempotency record: reusing the key for
	// an unknown id answers like an unknown id, not as a changed replay; a
	// changed request on the own publication is still a 409.
	if _, _, e = s.ReassignPublicationCollection(ctx, "admin", "project", ghost, "move", "node-b", CollectionSourceDeclaredLost, backend); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("key reused for an unknown id", e)
	}
	if _, _, e = s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "move", "node-a", CollectionSourceDeclaredLost, backend); !errors.Is(e, ErrConflict) {
		t.Fatal("key reused for a changed own request", e)
	}
	refused("reassigned")
	if node := collector(); node != "node-b" {
		t.Fatal("collector after reassign", node)
	}
	if n := reassigns(); n != 1 {
		t.Fatal("reassign operations", n)
	}
	// Own real publication whose tombstone is revoked (none live): conflict.
	if _, _, e = s.RevokePublicationTombstone(ctx, "operator", "project", p.ID, "undo"); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "after-revoke", "node-a", CollectionSourceDeclaredLost, backend); !errors.Is(e, ErrConflict) {
		t.Fatal("own publication without a live tombstone", e)
	}
	if again, replay, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "move", "node-b", CollectionSourceDeclaredLost, backend); e != nil || !replay || again.OperationID != a.OperationID {
		t.Fatal("own reassign replay after revoke", again, e)
	}
}
