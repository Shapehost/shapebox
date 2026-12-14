//go:build integration

package machines

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestPublicationDispatchVerifiedReleaseRetainsRemoteCharge(t *testing.T) {
	s, db, ctx, cert, snap, backend := publicationFixture(t)
	p, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, "upload", backend)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextPublication(ctx, cert, backend)
	if e != nil || c == nil || c.PublicationID != p.ID {
		t.Fatal("dispatch", c, e)
	}
	again, e := s.NextPublication(ctx, cert, backend)
	if e != nil || again == nil || again.SHA256() != c.SHA256() {
		t.Fatal("dispatch replay", e)
	}
	var marker bool
	var revision int
	if e = db.QueryRowContext(ctx, `SELECT p.dispatch_started_at IS NOT NULL,o.revision FROM snapshot_publications p JOIN operations o ON o.id=p.operation_id WHERE p.id=$1`, p.ID).Scan(&marker, &revision); e != nil || !marker || revision != 1 {
		t.Fatal("dispatch not durable", marker, revision, e)
	}
	for _, scope := range []string{executiongrant.SnapshotExportBeginScope, executiongrant.SnapshotExportReadScope} {
		a, e := s.AuthorizePublication(ctx, cert, p.ID, c.SHA256(), scope, backend)
		if e != nil {
			t.Fatal(e)
		}
		if e = executiongrant.VerifySnapshotExportFor(s.signer.PublicKey(), a.Grant, scope, c.SHA256(), c.NodeID, c.NodeGenerationSHA256, c.OperationID, time.Now()); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = s.AuthorizePublication(ctx, cert, p.ID, c.SHA256(), executiongrant.SnapshotExportReleaseScope, backend); !errors.Is(e, ErrConflict) {
		t.Fatal("premature release", e)
	}
	// Qualification and requester changes prohibit fresh reads, not exact already
	// completed result reconciliation or source-release acknowledgement.
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=repeat('9',64); UPDATE project_memberships SET role='viewer' WHERE user_id='operator'`); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizePublication(ctx, cert, p.ID, c.SHA256(), executiongrant.SnapshotExportReadScope, backend); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("revoked issuer fresh read", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE project_memberships SET role='operator' WHERE user_id='operator'`); e != nil {
		t.Fatal(e)
	}
	backend.Enabled = false
	result := PublicationResult{Command: *c, ManifestSHA256: strings.Repeat("e", 64)}
	v, replayed, e := s.CompletePublication(ctx, cert, result)
	if e != nil || replayed || v.State != "verified" || !v.ValidFor(*c) {
		t.Fatal("verified", v, e)
	}
	if _, _, e = s.CancelPublication(ctx, "operator", "project", p.ID, "late-cancel"); !errors.Is(e, ErrConflict) {
		t.Fatal("verified result overridden by cancellation", e)
	}
	if _, replayed, e = s.CompletePublication(ctx, cert, result); e != nil || !replayed {
		t.Fatal("result replay", e)
	}
	bad := result
	bad.ManifestSHA256 = strings.Repeat("f", 64)
	if _, _, e = s.CompletePublication(ctx, cert, bad); !errors.Is(e, ErrConflict) {
		t.Fatal("result changed", e)
	}
	if _, _, e = s.DeleteSnapshot(ctx, "operator", "project", snap.ID, "blocked-until-helper-release"); !errors.Is(e, ErrConflict) {
		t.Fatal("verified publication lost deletion fence", e)
	}
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT r.remote_released_at IS NULL AND r.staging_released_at IS NULL AND f.released_at IS NULL FROM snapshot_publication_reservations r JOIN snapshot_transfer_references f USING(publication_id) WHERE r.publication_id=$1`, p.ID).Scan(&held); e != nil || !held {
		t.Fatal("verified prematurely released", held, e)
	}
	next, e := s.NextPublication(ctx, cert, backend)
	if e != nil || next == nil || next.SHA256() != c.SHA256() {
		t.Fatal("lost node journal cannot recover verified", e)
	}
	a, e := s.AuthorizePublication(ctx, cert, p.ID, c.SHA256(), executiongrant.SnapshotExportReleaseScope, backend)
	if e != nil {
		t.Fatal("historical release authority", e)
	}
	if e = executiongrant.VerifySnapshotExportFor(s.signer.PublicKey(), a.Grant, executiongrant.SnapshotExportReleaseScope, v.Decision.SHA256(), c.NodeID, c.NodeGenerationSHA256, c.OperationID, time.Now()); e != nil {
		t.Fatal(e)
	}
	released := hostruntime.ExportStatus{Version: 1, Command: *c, CommandSHA256: c.SHA256(), State: "released", Decision: &v.Decision}
	checkUnconfirmed := func(commit bool) {
		t.Helper()
		v, replay, err := unconfirmedRelease(t, ctx, s, commit).CompletePublicationRelease(ctx, cert, released)
		if !errors.Is(err, errReleaseCommit) || replay || v.State != "" || v.ReleasedAt != nil {
			t.Errorf("unconfirmed release: commit=%v state=%q err=%v", commit, v.State, err)
		}
	}
	checkUnconfirmed(false)
	final, replayed, e := s.CompletePublicationRelease(ctx, cert, released)
	if e != nil || replayed || !final.ValidFor(*c) || final.State != "released" {
		t.Fatal("released", final, e)
	}
	checkUnconfirmed(true) // The replay commit acknowledgement was lost.
	if _, replayed, e = s.CompletePublicationRelease(ctx, cert, released); e != nil || !replayed {
		t.Fatal("release replay", e)
	}
	if e = db.QueryRowContext(ctx, `SELECT r.remote_released_at IS NULL AND r.staging_released_at IS NOT NULL AND f.released_at IS NOT NULL FROM snapshot_publication_reservations r JOIN snapshot_transfer_references f USING(publication_id) WHERE r.publication_id=$1`, p.ID).Scan(&held); e != nil || !held {
		t.Fatal("remote charge lost or source retained", held, e)
	}
	if next, e = s.NextPublication(ctx, cert, backend); e != nil || next != nil {
		t.Fatal("released work redispatched", e)
	}
	var events string
	if e = db.QueryRowContext(ctx, `SELECT string_agg(operation_revision::text,',' ORDER BY operation_revision) FROM outbox_events WHERE operation_id=$1`, p.OperationID).Scan(&events); e != nil || events != "0,1,2" {
		t.Fatal("history", events, e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE project_memberships SET role='operator' WHERE user_id='operator'`); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.DeleteSnapshot(ctx, "operator", "project", snap.ID, "delete-after-release"); e != nil {
		t.Fatal("source still fenced", e)
	}
}
func TestPublicationFreshAuthorityRequiresExactBackendIssuerAndIdentity(t *testing.T) {
	for _, kind := range []string{"disabled", "backend revision", "issuer missing", "issuer revoked", "generation", "certificate"} {
		t.Run(kind, func(t *testing.T) {
			s, db, ctx, cert, snap, backend := publicationFixture(t)
			p, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, "upload", backend)
			if e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "disabled":
				backend.Enabled = false
			case "backend revision":
				backend.ConfigSHA256 = strings.Repeat("b", 64)
			case "issuer missing":
				_, e = db.ExecContext(ctx, `UPDATE snapshot_publications SET issuer_user_id=NULL WHERE id=$1`, p.ID)
			case "issuer revoked":
				_, e = db.ExecContext(ctx, `UPDATE project_memberships SET role='viewer' WHERE user_id='operator'`)
			case "generation":
				_, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=repeat('9',64)`)
			case "certificate":
				_, e = db.ExecContext(ctx, `UPDATE node_certificates SET status='retired',overlap_until=NULL`)
			}
			if e != nil {
				t.Fatal(e)
			}
			c, e := s.NextPublication(ctx, cert, backend)
			if c != nil || (e != nil && !errors.Is(e, ErrUnauthorized)) {
				t.Fatal("denied dispatch result", c, e)
			}
			var n int
			if e = db.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_publication_dispatch`).Scan(&n); e != nil || n != 0 {
				t.Fatal("denied dispatch persisted authority", n, e)
			}
		})
	}
}
func TestPublicationDispatchAndCompletionOutboxFailureRollback(t *testing.T) {
	s, db, ctx, cert, snap, backend := publicationFixture(t)
	p, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, "upload", backend)
	if e != nil {
		t.Fatal(e)
	}
	reject := func() {
		t.Helper()
		if _, e := db.ExecContext(ctx, `ALTER TABLE outbox_events ADD CONSTRAINT publication_dispatch_reject CHECK(false) NOT VALID`); e != nil {
			t.Fatal(e)
		}
	}
	allow := func() {
		t.Helper()
		if _, e := db.ExecContext(ctx, `ALTER TABLE outbox_events DROP CONSTRAINT publication_dispatch_reject`); e != nil {
			t.Fatal(e)
		}
	}
	reject()
	if _, e = s.NextPublication(ctx, cert, backend); e == nil {
		t.Fatal("dispatch outbox failure ignored")
	}
	var n int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_publication_dispatch`).Scan(&n); e != nil || n != 0 {
		t.Fatal("dispatch partially committed", n, e)
	}
	allow()
	c, e := s.NextPublication(ctx, cert, backend)
	if e != nil || c == nil {
		t.Fatal(e)
	}
	reject()
	result := PublicationResult{Command: *c, ManifestSHA256: strings.Repeat("f", 64)}
	if _, _, e = s.CompletePublication(ctx, cert, result); e == nil {
		t.Fatal("completion outbox failure ignored")
	}
	var intact bool
	if e = db.QueryRowContext(ctx, `SELECT p.state='pending' AND d.result IS NULL AND o.status='running' AND o.revision=1 FROM snapshot_publications p JOIN snapshot_publication_dispatch d ON d.publication_id=p.id JOIN operations o ON o.id=p.operation_id WHERE p.id=$1`, p.ID).Scan(&intact); e != nil || !intact {
		t.Fatal("completion partial", intact, e)
	}
	allow()
	v, _, e := s.CompletePublication(ctx, cert, result)
	if e != nil {
		t.Fatal(e)
	}
	bad := hostruntime.ExportStatus{Version: 1, Command: *c, CommandSHA256: c.SHA256(), State: "released", Decision: &v.Decision}
	wrong := *bad.Decision
	wrong.ManifestSHA256 = strings.Repeat("e", 64)
	bad.Decision = &wrong
	if _, _, e = s.CompletePublicationRelease(ctx, cert, bad); !errors.Is(e, ErrConflict) {
		t.Fatal("wrong terminal decision", e)
	}
}

func TestPublicationFreshReadRejectsOperationStateDrift(t *testing.T) {
	s, db, ctx, cert, snap, backend := publicationFixture(t)
	p, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, "upload", backend)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextPublication(ctx, cert, backend)
	if e != nil || c == nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE operations SET status='canceled',revision=2 WHERE id=$1`, p.OperationID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizePublication(ctx, cert, p.ID, c.SHA256(), executiongrant.SnapshotExportReadScope, backend); !errors.Is(e, ErrConflict) {
		t.Fatal("operation drift issued read grant", e)
	}
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NULL FROM snapshot_transfer_references WHERE publication_id=$1`, p.ID).Scan(&held); e != nil || !held {
		t.Fatal("drift released source", held, e)
	}
}
