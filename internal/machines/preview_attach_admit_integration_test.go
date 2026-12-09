//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/shapehost/shapebox/internal/auth"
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
	refuse := func(user, project, _ string) (func(), error) {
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
	_, e := s.AttachPreviewAdmitted(cancelled, session.Token, host, func(string, string, string) (func(), error) {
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
	keep := func(user, project, _ string) (func(), error) {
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
	if _, e = s.AttachPreviewAdmitted(ctx, session.Token, host, func(string, string, string) (func(), error) { called = true; return func() {}, nil }); !errors.Is(e, ErrQuotaExceeded) || called {
		t.Fatal("retained bound", e, called)
	}
}

// previewAdmitSessions creates one ready route per key on the fixture machine
// and n browser sessions on each.
func previewAdmitSessions(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, p auth.Principal, machine string, keys []string, n int) []PreviewSession {
	t.Helper()
	var out []PreviewSession
	for _, key := range keys {
		host := key + ".preview.test"
		r, _, e := s.CreatePreview(ctx, p, execProject, machine, key, 8080, host)
		if e != nil {
			t.Fatal(e)
		}
		d, _, e := s.PreviewDiscovery(ctx, p, execProject, machine, r.ID)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = s.CompletePreviewDiscovery(ctx, cert, previewResult(d)); e != nil {
			t.Fatal(e)
		}
		for i := 0; i < n; i++ {
			ticket, e := s.IssuePreviewTicket(ctx, p, execProject, machine, r.ID)
			if e != nil {
				t.Fatal(e)
			}
			session, e := s.ConsumePreviewTicket(ctx, ticket.Token, host)
			if e != nil {
				t.Fatal(e)
			}
			out = append(out, session)
		}
	}
	return out
}

// Concurrent attaches from many sessions on two routes of one machine never
// exceed the machine's live bound of 4, and admit runs only for the four that
// pass it: the bound and admit are serialized by the attach transaction's
// machine lock, so no refused attach is charged or holds capacity.
func TestPreviewAttachAdmittedConcurrentLiveBound(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	sessions := previewAdmitSessions(t, s, ctx, cert, p, start.MachineID, []string{"race-a", "race-b"}, 6)
	var admitted, released atomic.Int32
	admit := func(user, project, _ string) (func(), error) {
		admitted.Add(1)
		return func() { released.Add(1) }, nil
	}
	gate := make(chan struct{})
	errs := make(chan error, len(sessions))
	var wg sync.WaitGroup
	for _, session := range sessions {
		wg.Add(1)
		go func(session PreviewSession) {
			defer wg.Done()
			<-gate
			_, e := s.AttachPreviewAdmitted(ctx, session.Token, session.ExpectedHost, admit)
			errs <- e
		}(session)
	}
	close(gate)
	wg.Wait()
	close(errs)
	ok := 0
	for e := range errs {
		switch {
		case e == nil:
			ok++
		case !errors.Is(e, ErrQuotaExceeded):
			t.Fatal("concurrent attach", e)
		}
	}
	var live int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM preview_attachments a JOIN preview_routes r ON r.id=a.preview_id WHERE r.machine_id=$1 AND a.revoked_at IS NULL AND a.expires_at>clock_timestamp()`, start.MachineID).Scan(&live); e != nil {
		t.Fatal(e)
	}
	if ok != 4 || live != 4 || admitted.Load() != 4 || released.Load() != 0 {
		t.Fatal("live bound under concurrency", ok, live, admitted.Load(), released.Load())
	}
}

// A commit that fails after admit (a deferred constraint raising at COMMIT)
// returns admit's release exactly once and keeps no row; once the commit can
// succeed, the release stays with the caller.
func TestPreviewAttachAdmittedCommitFailureReleasesOnce(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	session := previewAdmitSessions(t, s, ctx, cert, p, start.MachineID, []string{"commit"}, 1)[0]
	if !commandID.MatchString(session.ID) {
		t.Fatal("session id", session.ID)
	}
	for _, q := range []string{
		`CREATE FUNCTION preview_attach_fail_commit() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'injected commit failure'; END$$`,
		`CREATE CONSTRAINT TRIGGER preview_attach_fail_commit AFTER INSERT ON preview_attachments DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.session_id = '` + session.ID + `') EXECUTE FUNCTION preview_attach_fail_commit()`,
	} {
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatal(e)
		}
	}
	var admitted, released atomic.Int32
	admit := func(string, string, string) (func(), error) {
		admitted.Add(1)
		return func() { released.Add(1) }, nil
	}
	retained := func() int {
		t.Helper()
		var n int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM preview_attachments WHERE preview_id=$1`, session.RouteID).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	for i := 0; i < 3; i++ {
		if _, e := s.AttachPreviewAdmitted(ctx, session.Token, session.ExpectedHost, admit); e == nil {
			t.Fatal("commit failure not returned")
		}
	}
	if admitted.Load() != 3 || released.Load() != 3 || retained() != 0 {
		t.Fatal("commit failure", admitted.Load(), released.Load(), retained())
	}
	if _, e := db.ExecContext(ctx, `DROP TRIGGER preview_attach_fail_commit ON preview_attachments`); e != nil {
		t.Fatal(e)
	}
	// An admit that breaks its contract (no release) is refused, not inserted.
	if _, e := s.AttachPreviewAdmitted(ctx, session.Token, session.ExpectedHost, func(string, string, string) (func(), error) { return nil, nil }); e == nil || retained() != 0 {
		t.Fatal("nil release admitted", e, retained())
	}
	if _, e := s.AttachPreviewAdmitted(ctx, session.Token, session.ExpectedHost, admit); e != nil {
		t.Fatal(e)
	}
	if admitted.Load() != 4 || released.Load() != 3 || retained() != 1 {
		t.Fatal("committed attach", admitted.Load(), released.Load(), retained())
	}
}
