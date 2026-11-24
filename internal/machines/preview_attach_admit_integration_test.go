//go:build integration

package machines

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
)

// SEC-10: the gateway's capacity and rate refusals are decided inside the
// attach transaction after authentication and before the attachment row is
// inserted, so refused retries never consume the route's 1024 retained
// attachments.
func TestPreviewAttachAdmitRefusalRetainsNoAttachment(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	ready := func(key, host string) PreviewSession {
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
	host := "quota.preview.test"
	session := ready("quota", host)
	other := ready("other", "other.preview.test")
	retained := func() int {
		t.Helper()
		var n int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM preview_attachments WHERE preview_id=$1`, session.RouteID).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	var admitted atomic.Int32
	refused := errors.New("capacity refused")
	refuse := func(user, project string) (func(), error) {
		admitted.Add(1)
		if user != p.User.ID || project != execProject {
			t.Error("admit owner", user, project)
		}
		return nil, refused
	}
	// Non-owners never reach admit and get the same refusal: a forged token,
	// another route's session on this host, and this session on another host.
	for _, c := range []struct{ token, host string }{{"forged", host}, {other.Token, host}, {session.Token, other.ExpectedHost}} {
		if _, e := s.AttachPreviewAdmitted(ctx, c.token, c.host, refuse); !errors.Is(e, ErrUnauthorized) && !errors.Is(e, ErrInvalid) {
			t.Fatal("non-owner", e)
		}
	}
	if admitted.Load() != 0 {
		t.Fatal("non-owner reached admit", admitted.Load())
	}
	// More refusals than the retained bound: each is the admit error unchanged
	// and none leaves a row.
	for i := 0; i < 1100; i++ {
		if _, e := s.AttachPreviewAdmitted(ctx, session.Token, host, refuse); !errors.Is(e, refused) {
			t.Fatal("refusal", i, e)
		}
	}
	if admitted.Load() != 1100 || retained() != 0 {
		t.Fatal("refusals retained attachments", admitted.Load(), retained())
	}
	// A transaction that does not commit after admit returns admit's release.
	var released atomic.Int32
	cancelled, cancel := context.WithCancel(ctx)
	_, e := s.AttachPreviewAdmitted(cancelled, session.Token, host, func(string, string) (func(), error) {
		cancel()
		return func() { released.Add(1) }, nil
	})
	if e == nil || released.Load() != 1 || retained() != 0 {
		t.Fatal("uncommitted admit", e, released.Load(), retained())
	}
	// The route is still usable: admitted attachments commit, keep their
	// release with the caller, and the live bound refuses the fifth before
	// admit is asked.
	admitted.Store(0)
	keep := func(user, project string) (func(), error) {
		admitted.Add(1)
		if user != p.User.ID || project != execProject {
			t.Error("admit owner", user, project)
		}
		return func() { released.Add(1) }, nil
	}
	for i := 0; i < 4; i++ {
		a, e := s.AttachPreviewAdmitted(ctx, session.Token, host, keep)
		if e != nil || a.UserID != p.User.ID || a.Identity.Runtime.ProjectID != execProject || a.Identity.RouteID != session.RouteID {
			t.Fatal("admitted attach", i, e, a.UserID)
		}
	}
	if _, e = s.AttachPreviewAdmitted(ctx, session.Token, host, keep); !errors.Is(e, ErrQuotaExceeded) {
		t.Fatal("live bound", e)
	}
	if admitted.Load() != 4 || released.Load() != 1 || retained() != 4 {
		t.Fatal("admitted attachments", admitted.Load(), released.Load(), retained())
	}
}

// The retained bound itself still holds and is checked before admit, so a
// route at its bound charges no capacity.
func TestPreviewAttachRetainedBoundCheckedBeforeAdmit(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	host := "bound.preview.test"
	r, _, e := s.CreatePreview(ctx, p, execProject, start.MachineID, "bound", 8080, host)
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
	a, e := s.AttachPreview(ctx, session.Token, host)
	if e != nil {
		t.Fatal(e)
	}
	// Fill the retained bound with revoked history rows.
	if _, e = db.ExecContext(ctx, `INSERT INTO preview_attachments(id,preview_id,session_id,identity,created_at,leased_at,expires_at,revoked_at) SELECT md5(random()::text||g::text),preview_id,session_id,identity,created_at,leased_at,expires_at,clock_timestamp() FROM preview_attachments, generate_series(1,1023) g WHERE id=$1`, a.Identity.AttachmentID); e != nil {
		t.Fatal(e)
	}
	if e = s.ReleasePreviewAttachment(ctx, session.Token, host, a.Identity.AttachmentID); e != nil {
		t.Fatal(e)
	}
	called := false
	if _, e = s.AttachPreviewAdmitted(ctx, session.Token, host, func(string, string) (func(), error) { called = true; return func() {}, nil }); !errors.Is(e, ErrQuotaExceeded) || called {
		t.Fatal("retained bound", e, called)
	}
}
