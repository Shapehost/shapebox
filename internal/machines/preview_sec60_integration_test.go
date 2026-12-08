//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpreview"
)

func sec60Session(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, start Command, p auth.Principal, key, host string) PreviewSession {
	t.Helper()
	r, _, e := s.CreatePreview(ctx, p, execProject, start.MachineID, key, 8080, host)
	if e != nil {
		t.Fatal(e)
	}
	d, _, e := s.PreviewDiscovery(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.CompletePreviewDiscovery(ctx, cert, previewResult(d)); e != nil {
		t.Fatal(e)
	}
	ticket, e := s.IssuePreviewTicket(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	session, e := s.ConsumePreviewTicket(ctx, ticket.Token, host)
	if e != nil {
		t.Fatal(e)
	}
	return session
}

func sec60Rows(t *testing.T, db *sql.DB, ctx context.Context, route string) (retained, live int) {
	t.Helper()
	if e := db.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER(WHERE revoked_at IS NULL AND expires_at>clock_timestamp()) FROM preview_attachments WHERE preview_id=$1`, route).Scan(&retained, &live); e != nil {
		t.Fatal(e)
	}
	return retained, live
}

// SEC-60: the reboot fence is an authorization refusal of the open grant. It
// is decided inside the attach transaction, after authentication and before
// admit and the insert, so refused retries past the route's retained bound
// leave no attachment and the route is usable once the fence ends. Before the
// fix the attach committed a row and the separate authorization refused it.
func TestPreviewAttachRebootFenceRefusedBeforeRow(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	host := "fence.preview.test"
	session := sec60Session(t, s, ctx, cert, start, p, "fence", host)
	release := fencePublicationSource(t, db, ctx, start.NodeID, execProject, start.MachineID)
	for i := 0; i < 1100; i++ {
		if _, e := s.AttachPreview(ctx, session.Token, host); !errors.Is(e, ErrConflict) {
			t.Fatal("fenced attach", i, e)
		}
	}
	if retained, _ := sec60Rows(t, db, ctx, session.RouteID); retained != 0 {
		t.Fatal("fenced attaches kept rows", retained)
	}
	release()
	a, e := s.AttachPreview(ctx, session.Token, host)
	if e != nil {
		t.Fatal("route unusable after the fence", e)
	}
	if retained, live := sec60Rows(t, db, ctx, session.RouteID); retained != 1 || live != 1 || a.Identity.AttachmentID == "" {
		t.Fatal("attach after fence", retained, live)
	}
}

// The admit callback is not reached for a fenced machine (nothing charged),
// receives the route's node, and the open grant is signed inside the attach
// transaction for exactly the stored attachment and lease.
func TestPreviewAttachSignsOpenGrantAndAdmitsNode(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	host := "grant.preview.test"
	session := sec60Session(t, s, ctx, cert, start, p, "grant", host)
	release := fencePublicationSource(t, db, ctx, start.NodeID, execProject, start.MachineID)
	called := false
	admit := func(user, project, node string) (func(), error) {
		called = true
		if user != p.User.ID || project != execProject || node != start.NodeID {
			t.Error("admit owner", user, project, node)
		}
		return func() {}, nil
	}
	if _, e := s.AttachPreviewAdmitted(ctx, session.Token, host, admit); !errors.Is(e, ErrConflict) || called {
		t.Fatal("fenced attach reached admit", e, called)
	}
	release()
	a, e := s.AttachPreviewAdmitted(ctx, session.Token, host, admit)
	if e != nil || !called {
		t.Fatal(e, called)
	}
	var expiry time.Time
	if e = db.QueryRowContext(ctx, `SELECT expires_at FROM preview_attachments WHERE id=$1`, a.Identity.AttachmentID).Scan(&expiry); e != nil || !expiry.Equal(a.ExpiresAt) {
		t.Fatal("stored lease", expiry, a.ExpiresAt, e)
	}
	open := guestpreview.Open{Version: 1, Identity: a.Identity, ExpiresAt: a.ExpiresAt}
	if e = executiongrant.VerifyPreviewOpen(s.signer.PublicKey(), a.OpenGrant, open, time.Now().UTC()); e != nil {
		t.Fatal("open grant", e)
	}
	other := guestpreview.Open{Version: 1, Identity: a.Identity, ExpiresAt: a.ExpiresAt.Add(-time.Second)}
	if executiongrant.VerifyPreviewOpen(s.signer.PublicKey(), a.OpenGrant, other, time.Now().UTC()) == nil {
		t.Fatal("grant not bound to the stored lease")
	}
	// No signer: refused before any row or admit.
	unsigned := &Store{db: db}
	called = false
	if _, e = unsigned.AttachPreviewAdmitted(ctx, session.Token, host, admit); !errors.Is(e, ErrNoCapacity) || called {
		t.Fatal("unsigned attach", e, called)
	}
	if retained, _ := sec60Rows(t, db, ctx, session.RouteID); retained != 1 {
		t.Fatal("rows", retained)
	}
}

// SEC-60: an attachment whose open never reached a node is deleted, not
// retained: it frees its live slot and does not count toward the route's
// retained bound. Only the session's own attachment can be discarded.
func TestPreviewDiscardUnsentAttachment(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	host := "discard.preview.test"
	session := sec60Session(t, s, ctx, cert, start, p, "discard", host)
	other := sec60Session(t, s, ctx, cert, start, p, "discard-other", "discard-other.preview.test")
	// A second browser session of the same route and host.
	ticket, e := s.IssuePreviewTicket(ctx, p, execProject, start.MachineID, session.RouteID)
	if e != nil {
		t.Fatal(e)
	}
	same, e := s.ConsumePreviewTicket(ctx, ticket.Token, host)
	if e != nil {
		t.Fatal(e)
	}
	var ids []string
	for i := 0; i < 4; i++ {
		a, e := s.AttachPreview(ctx, session.Token, host)
		if e != nil {
			t.Fatal(e)
		}
		ids = append(ids, a.Identity.AttachmentID)
	}
	if _, e := s.AttachPreview(ctx, session.Token, host); !errors.Is(e, ErrQuotaExceeded) {
		t.Fatal("live bound", e)
	}
	for _, c := range []struct{ token, host, id string }{{same.Token, host, ids[0]}, {other.Token, other.ExpectedHost, ids[0]}, {other.Token, host, ids[0]}, {session.Token, other.ExpectedHost, ids[0]}, {"forged", host, ids[0]}, {session.Token, host, "bad"}} {
		if e := s.DiscardPreviewAttachment(ctx, c.token, c.host, c.id); e == nil {
			t.Fatal("foreign discard", c)
		}
	}
	if retained, live := sec60Rows(t, db, ctx, session.RouteID); retained != 4 || live != 4 {
		t.Fatal("foreign discard changed rows", retained, live)
	}
	if e := s.DiscardPreviewAttachment(ctx, session.Token, host, ids[0]); e != nil {
		t.Fatal(e)
	}
	if e := s.DiscardPreviewAttachment(ctx, session.Token, host, ids[0]); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("second discard", e)
	}
	if retained, live := sec60Rows(t, db, ctx, session.RouteID); retained != 3 || live != 3 {
		t.Fatal("discard", retained, live)
	}
	// The live slot is free again; a released (revoked) row stays retained.
	a, e := s.AttachPreview(ctx, session.Token, host)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.ReleasePreviewAttachment(ctx, session.Token, host, a.Identity.AttachmentID); e != nil {
		t.Fatal(e)
	}
	if retained, live := sec60Rows(t, db, ctx, session.RouteID); retained != 4 || live != 3 {
		t.Fatal("release", retained, live)
	}
}
