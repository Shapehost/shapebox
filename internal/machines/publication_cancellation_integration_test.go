//go:build integration

package machines

import (
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPublicationCancellationDrainReleaseRetainsDebt(t *testing.T) {
	s, db, ctx, cert, snap, backend := publicationFixture(t)
	p, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, "publish", backend)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextPublication(ctx, cert, backend)
	if e != nil || c == nil {
		t.Fatal(e)
	}
	unrequested := PublicationCancellation{Command: *c, CancelOperationID: strings.Repeat("f", 32), RequestedAt: time.Now().UTC()}
	if _, _, e = s.CompletePublicationDrain(ctx, cert, unrequested); !errors.Is(e, ErrConflict) {
		t.Fatal("unrequested drain", e)
	}
	unrequestedDecision := hostruntime.ExportDecision{Version: 1, PublicationID: p.ID, OperationID: p.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
	unrequestedRelease := hostruntime.ExportStatus{Version: 1, Command: *c, CommandSHA256: c.SHA256(), State: "released", Decision: &unrequestedDecision}
	if _, _, e = s.CompletePublicationCancellationRelease(ctx, cert, unrequested, unrequestedRelease); !errors.Is(e, ErrConflict) {
		t.Fatal("unrequested release", e)
	}
	canceled, replay, e := s.CancelPublication(ctx, "operator", "project", p.ID, "cancel")
	if e != nil || replay || canceled.State != "canceling" || !canceled.RemoteCleanupRequired || canceled.CanceledAt != nil {
		t.Fatal(canceled, e)
	}
	if _, replay, e = s.CancelPublication(ctx, "operator", "project", p.ID, "cancel"); e != nil || !replay {
		t.Fatal("request replay", e)
	}
	if _, _, e = s.CancelPublication(ctx, "operator", "project", p.ID, "different-cancel"); !errors.Is(e, ErrConflict) {
		t.Fatal("second cancellation", e)
	}
	if ev := wantAudit(t, ctx, db, "publication.cancel", "operator", "project", p.ID, canceled.CancelOperationID); ev.Outcome != "accepted" || detail(ev, "publication_operation_id") != p.OperationID {
		t.Fatal("dispatched cancel event", ev)
	}
	if _, _, e = s.CreatePublication(ctx, "operator", "project", snap.ID, "blocked-node-slot", backend); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("canceling released node publication slot", e)
	}
	if e = s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 2048, PendingLimit: 0}); !errors.Is(e, ErrConflict) {
		t.Fatal("canceling released tenant pending slot", e)
	}
	for _, scope := range []string{executiongrant.SnapshotExportBeginScope, executiongrant.SnapshotExportReadScope, executiongrant.SnapshotExportReleaseScope} {
		if _, e = s.AuthorizePublication(ctx, cert, p.ID, c.SHA256(), scope, backend); !errors.Is(e, ErrConflict) {
			t.Fatal("authority before drain", scope, e)
		}
	}
	if next, e := s.NextPublication(ctx, cert, backend); e != nil || next != nil {
		t.Fatal("canceled dispatch", e)
	}
	if _, _, e = s.CompletePublication(ctx, cert, PublicationResult{Command: *c, ManifestSHA256: strings.Repeat("e", 64)}); !errors.Is(e, ErrConflict) {
		t.Fatal("verification overrode cancel", e)
	}
	cancellation, found, e := s.NextPublicationCancellation(ctx, cert)
	if e != nil || !found || !cancellation.ValidFor(*c) {
		t.Fatal("discover", e)
	}
	if got, found, e := s.GetPublicationCancellation(ctx, cert, p.ID, c.SHA256()); e != nil || !found || !samePublicationCancellation(got, cancellation) {
		t.Fatal("get", e)
	}
	wrong := cancellation
	wrong.RequestedAt = wrong.RequestedAt.Add(time.Second)
	if _, _, e = s.CompletePublicationDrain(ctx, cert, wrong); !errors.Is(e, ErrConflict) {
		t.Fatal("changed request", e)
	}
	decision := hostruntime.ExportDecision{Version: 1, PublicationID: p.ID, OperationID: p.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
	receipt := hostruntime.ExportStatus{Version: 1, Command: *c, CommandSHA256: c.SHA256(), State: "released", Decision: &decision}
	if _, _, e = s.CompletePublicationCancellationRelease(ctx, cert, cancellation, receipt); !errors.Is(e, ErrConflict) {
		t.Fatal("release before drain", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=repeat('9',64); UPDATE project_memberships SET role='viewer' WHERE user_id='operator'`); e != nil {
		t.Fatal(e)
	}
	backend.Enabled = false
	drained, replay, e := s.CompletePublicationDrain(ctx, cert, cancellation)
	if e != nil || replay || !drained.ValidFor(*c) || drained.State != "drained" {
		t.Fatal("historical drain", drained, e)
	}
	if _, replay, e = s.CompletePublicationDrain(ctx, cert, cancellation); e != nil || !replay {
		t.Fatal("drain replay", e)
	}
	if e = s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 2048, PendingLimit: 0}); !errors.Is(e, ErrConflict) {
		t.Fatal("drained cancellation released pending slot", e)
	}
	grant, e := s.AuthorizePublication(ctx, cert, p.ID, c.SHA256(), executiongrant.SnapshotExportReleaseScope, backend)
	if e != nil {
		t.Fatal(e)
	}
	if e = executiongrant.VerifySnapshotExportFor(s.signer.PublicKey(), grant.Grant, executiongrant.SnapshotExportReleaseScope, drained.Decision.SHA256(), c.NodeID, c.NodeGenerationSHA256, c.OperationID, time.Now()); e != nil {
		t.Fatal(e)
	}
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT r.remote_released_at IS NULL AND r.staging_released_at IS NULL AND f.released_at IS NULL AND x.remote_cleanup_required FROM snapshot_publication_reservations r JOIN snapshot_transfer_references f USING(publication_id) JOIN snapshot_publication_cancellations x USING(publication_id) WHERE r.publication_id=$1`, p.ID).Scan(&held); e != nil || !held {
		t.Fatal("drain released holds", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE project_memberships SET role='operator' WHERE user_id='operator'`); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.DeleteSnapshot(ctx, "operator", "project", snap.ID, "blocked-delete"); !errors.Is(e, ErrConflict) {
		t.Fatal("drain lost source fence", e)
	}
	checkUnconfirmed := func(commit bool) {
		t.Helper()
		v, replay, err := unconfirmedRelease(t, ctx, s, commit).CompletePublicationCancellationRelease(ctx, cert, cancellation, receipt)
		if !errors.Is(err, errReleaseCommit) || replay || v.State != "" || v.ReleasedAt != nil {
			t.Errorf("unconfirmed release: commit=%v state=%q err=%v", commit, v.State, err)
		}
	}
	checkUnconfirmed(false)
	final, replay, e := s.CompletePublicationCancellationRelease(ctx, cert, cancellation, receipt)
	if e != nil || replay || !final.ValidFor(*c) || final.State != "released" {
		t.Fatal("final", final, e)
	}
	checkUnconfirmed(true) // The replay commit acknowledgement was lost.
	if _, replay, e = s.CompletePublicationCancellationRelease(ctx, cert, cancellation, receipt); e != nil || !replay {
		t.Fatal("release replay", e)
	}
	if _, replay, e = s.CompletePublicationDrain(ctx, cert, cancellation); e != nil || !replay {
		t.Fatal("late drain replay", e)
	}
	if e = db.QueryRowContext(ctx, `SELECT r.remote_released_at IS NULL AND r.staging_released_at IS NOT NULL AND f.released_at IS NOT NULL AND x.remote_cleanup_required FROM snapshot_publication_reservations r JOIN snapshot_transfer_references f USING(publication_id) JOIN snapshot_publication_cancellations x USING(publication_id) WHERE r.publication_id=$1`, p.ID).Scan(&held); e != nil || !held {
		t.Fatal("remote debt lost", e)
	}
	if e = s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 2048, PendingLimit: 0}); e != nil {
		t.Fatal("released cancellation retained pending slot", e)
	}
	if e = s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 0, PendingLimit: 0}); !errors.Is(e, ErrConflict) {
		t.Fatal("remote cancellation debt not charged", e)
	}
	got, e := s.GetPublication(ctx, "operator", "project", p.ID)
	if e != nil || got.State != "canceled_dispatched" || got.CanceledAt == nil || !got.RemoteCleanupRequired {
		t.Fatal(got, e)
	}
	if _, found, e = s.NextPublicationCancellation(ctx, cert); e != nil || found {
		t.Fatal("terminal next", e)
	}
	if _, found, e = s.GetPublicationCancellation(ctx, cert, p.ID, c.SHA256()); e != nil || !found {
		t.Fatal("terminal history", e)
	}
	for _, op := range []string{p.OperationID, cancellation.CancelOperationID} {
		var revisions string
		if e = db.QueryRowContext(ctx, `SELECT string_agg(operation_revision::text,',' ORDER BY operation_revision) FROM outbox_events WHERE operation_id=$1`, op).Scan(&revisions); e != nil || revisions != "0,1,2" {
			t.Fatal("event gap", op, revisions, e)
		}
	}
	if _, e = db.ExecContext(ctx, `UPDATE node_certificates SET status='retired',overlap_until=NULL`); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CompletePublicationDrain(ctx, cert, cancellation); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("retired certificate drain", e)
	}
	if _, _, e = s.CompletePublicationCancellationRelease(ctx, cert, cancellation, receipt); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("retired certificate release", e)
	}
	if _, _, e = s.GetPublicationCancellation(ctx, cert, p.ID, c.SHA256()); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("retired certificate history", e)
	}
	if _, _, e = s.DeleteSnapshot(ctx, "operator", "project", snap.ID, "released-delete"); e != nil {
		t.Fatal("source fence retained", e)
	}
}
func TestPublicationCancellationVerificationRaceHasOneWinner(t *testing.T) {
	s, db, ctx, cert, snap, backend := publicationFixture(t)
	p, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, "race", backend)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextPublication(ctx, cert, backend)
	if e != nil || c == nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	results := make(chan error, 2)
	start := make(chan struct{})
	go func() {
		defer wg.Done()
		<-start
		_, _, e := s.CancelPublication(ctx, "operator", "project", p.ID, "cancel")
		results <- e
	}()
	go func() {
		defer wg.Done()
		<-start
		_, _, e := s.CompletePublication(ctx, cert, PublicationResult{Command: *c, ManifestSHA256: strings.Repeat("e", 64)})
		results <- e
	}()
	close(start)
	wg.Wait()
	close(results)
	won, denied := 0, 0
	for e := range results {
		if e == nil {
			won++
		} else if errors.Is(e, ErrConflict) {
			denied++
		} else {
			t.Fatal(e)
		}
	}
	if won != 1 || denied != 1 {
		t.Fatal("multiple winners", won, denied)
	}
	var state string
	var receipt, cancel bool
	if e = db.QueryRowContext(ctx, `SELECT p.state,d.result IS NOT NULL,EXISTS(SELECT 1 FROM snapshot_publication_cancellations x WHERE x.publication_id=p.id) FROM snapshot_publications p JOIN snapshot_publication_dispatch d ON d.publication_id=p.id WHERE p.id=$1`, p.ID).Scan(&state, &receipt, &cancel); e != nil {
		t.Fatal(e)
	}
	if (state == "verified" && (!receipt || cancel)) || (state == "canceling" && (receipt || !cancel)) || (state != "verified" && state != "canceling") {
		t.Fatal(state, receipt, cancel)
	}
}
func TestPublicationCancellationOutboxFailuresRollbackEveryBoundary(t *testing.T) {
	s, db, ctx, cert, snap, backend := publicationFixture(t)
	p, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, "publish", backend)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextPublication(ctx, cert, backend)
	if e != nil || c == nil {
		t.Fatal(e)
	}
	reject := func() {
		t.Helper()
		if _, e := db.ExecContext(ctx, `ALTER TABLE outbox_events ADD CONSTRAINT cancel_reject CHECK(false) NOT VALID`); e != nil {
			t.Fatal(e)
		}
	}
	allow := func() {
		t.Helper()
		if _, e := db.ExecContext(ctx, `ALTER TABLE outbox_events DROP CONSTRAINT cancel_reject`); e != nil {
			t.Fatal(e)
		}
	}
	reject()
	if _, _, e = s.CancelPublication(ctx, "operator", "project", p.ID, "cancel"); e == nil {
		t.Fatal("request accepted")
	}
	allow()
	if n := len(auditEvents(t, ctx, db, "publication.cancel", p.ID)); n != 0 {
		t.Fatal("rolled-back cancel recorded an event", n)
	}
	var state string
	var n int
	if e = db.QueryRowContext(ctx, `SELECT state FROM snapshot_publications WHERE id=$1`, p.ID).Scan(&state); e != nil || state != "pending" {
		t.Fatal(state, e)
	}
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_publication_cancellations`).Scan(&n); e != nil || n != 0 {
		t.Fatal(n, e)
	}
	if _, _, e = s.CancelPublication(ctx, "operator", "project", p.ID, "cancel"); e != nil {
		t.Fatal(e)
	}
	cancel, found, e := s.NextPublicationCancellation(ctx, cert)
	if e != nil || !found {
		t.Fatal(e)
	}
	reject()
	if _, _, e = s.CompletePublicationDrain(ctx, cert, cancel); e == nil {
		t.Fatal("drain accepted")
	}
	allow()
	var absent bool
	if e = db.QueryRowContext(ctx, `SELECT drained_completion IS NULL FROM snapshot_publication_cancellations WHERE publication_id=$1`, p.ID).Scan(&absent); e != nil || !absent {
		t.Fatal("partial drain", e)
	}
	drained, _, e := s.CompletePublicationDrain(ctx, cert, cancel)
	if e != nil {
		t.Fatal(e)
	}
	receipt := hostruntime.ExportStatus{Version: 1, Command: *c, CommandSHA256: c.SHA256(), State: "released", Decision: &drained.Decision}
	reject()
	if _, _, e = s.CompletePublicationCancellationRelease(ctx, cert, cancel, receipt); e == nil {
		t.Fatal("release accepted")
	}
	allow()
	if e = db.QueryRowContext(ctx, `SELECT r.staging_released_at IS NULL AND f.released_at IS NULL AND x.release_receipt IS NULL FROM snapshot_publication_reservations r JOIN snapshot_transfer_references f USING(publication_id) JOIN snapshot_publication_cancellations x USING(publication_id) WHERE r.publication_id=$1`, p.ID).Scan(&absent); e != nil || !absent {
		t.Fatal("partial release", e)
	}
	if _, _, e = s.CompletePublicationCancellationRelease(ctx, cert, cancel, receipt); e != nil {
		t.Fatal(e)
	}
}
