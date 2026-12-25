//go:build integration

package machines

import (
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"strings"
	"sync"
	"testing"
)

func previewResult(d guestpreview.Discovery) guestpreview.DiscoveryResult {
	h, _ := d.SHA256()
	return guestpreview.DiscoveryResult{Version: 1, Discovery: d, RequestSHA256: h, Epochs: guestpreview.Epochs{GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("a", 32)}}
}
func TestPreviewAuthorityBootstrapAttachmentsAndRevocation(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	host := "route.preview.test"
	r, replay, e := s.CreatePreview(ctx, p, execProject, start.MachineID, "preview", 8080, host)
	if e != nil || replay {
		t.Fatal(e)
	}
	same, replay, e := s.CreatePreview(ctx, p, execProject, start.MachineID, "preview", 8080, host)
	if e != nil || !replay || same.Discovery != r.Discovery {
		t.Fatal("replay", e)
	}
	if _, _, e = s.CreatePreview(ctx, p, execProject, start.MachineID, "preview", 8081, host); !errors.Is(e, ErrConflict) {
		t.Fatal("port rebind", e)
	}
	if _, _, e = s.CreatePreview(ctx, p, execProject, start.MachineID, "preview", 8080, "other.preview.test"); !errors.Is(e, ErrConflict) {
		t.Fatal("host rebind", e)
	}
	if _, e = s.IssuePreviewTicket(ctx, p, execProject, start.MachineID, r.ID); !errors.Is(e, ErrConflict) {
		t.Fatal("ticket beforediscovery", e)
	}
	result := previewResult(r.Discovery)
	if _, e = s.CompletePreviewDiscovery(ctx, cert, result); !errors.Is(e, ErrConflict) {
		t.Fatal("unissued result", e)
	}
	d, g, e := s.PreviewDiscovery(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil || executiongrant.VerifyPreviewDiscovery(s.signer.PublicKey(), g, d, g.Payload.IssuedAt) != nil {
		t.Fatal(e)
	}
	if _, e = s.CompletePreviewDiscovery(ctx, cert, result); e != nil {
		t.Fatal(e)
	}
	changed := result
	changed.AgentEpoch = strings.Repeat("b", 32)
	if _, e = s.CompletePreviewDiscovery(ctx, cert, changed); !errors.Is(e, ErrConflict) {
		t.Fatal("epochrebind", e)
	}
	ticket, e := s.IssuePreviewTicket(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.ConsumePreviewTicket(ctx, ticket.Token, "wrong.preview.test"); e == nil {
		t.Fatal("wronghost")
	}
	var wg sync.WaitGroup
	wg.Add(2)
	sessions := make(chan PreviewSession, 2)
	for n := 0; n < 2; n++ {
		go func() {
			defer wg.Done()
			v, e := s.ConsumePreviewTicket(ctx, ticket.Token, host)
			if e == nil {
				sessions <- v
			}
		}()
	}
	wg.Wait()
	close(sessions)
	if len(sessions) != 1 {
		t.Fatal("bootstrap notoneuse", len(sessions))
	}
	session := <-sessions
	// The gateway classifies the new session for request limits by its user.
	if session.UserID != p.User.ID || session.UserID == "" {
		t.Fatal("bootstrap session user", session.UserID)
	}
	if _, e = s.AttachPreview(ctx, session.Token, "wrong.preview.test"); e == nil {
		t.Fatal("sessionhost")
	}
	var attachments []PreviewAttachment
	for n := 0; n < 4; n++ {
		a, e := s.AttachPreview(ctx, session.Token, host)
		if e != nil {
			t.Fatal(e)
		}
		attachments = append(attachments, a)
	}
	if _, e = s.AttachPreview(ctx, session.Token, host); !errors.Is(e, ErrQuotaExceeded) {
		t.Fatal("slotlimit", e)
	}
	a := attachments[0]
	q := guestpreview.Request{Version: 1, Action: "open", Identity: a.Identity, ExpiresAt: a.ExpiresAt}
	g, e = s.AuthorizePreviewRequest(ctx, session.Token, host, q)
	if e != nil || executiongrant.VerifyPreviewOpen(s.signer.PublicKey(), g, guestpreview.Open{Version: 1, Identity: q.Identity, ExpiresAt: q.ExpiresAt}, g.Payload.IssuedAt) != nil {
		t.Fatal("grant", e)
	}
	q.Identity.Port++
	if _, e = s.AuthorizePreviewRequest(ctx, session.Token, host, q); !errors.Is(e, ErrConflict) {
		t.Fatal("changedportgrant", e)
	}
	if e = s.ReleasePreviewAttachment(ctx, session.Token, host, a.Identity.AttachmentID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AttachPreview(ctx, session.Token, host); e != nil {
		t.Fatal("releasedslot", e)
	}
	if _, e = s.RevokePreview(ctx, p, execProject, start.MachineID, r.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.CheckPreviewAttachment(ctx, session.Token, host, attachments[1].Identity.AttachmentID); e == nil {
		t.Fatal("revokedcheck")
	}
	if _, e = s.AttachPreview(ctx, session.Token, host); e == nil {
		t.Fatal("revokedattach")
	}
	if e = s.ReleasePreviewAttachment(ctx, session.Token, host, attachments[1].Identity.AttachmentID); e != nil {
		t.Fatal("historicalclose", e)
	}
}
func TestPreviewFreshAuthorityDriftAndExpiry(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	viewer := terminalTestPrincipal(t, db, ctx, "viewer")
	if _, _, e := s.CreatePreview(ctx, viewer, execProject, start.MachineID, "viewer", 8080, "viewer.preview.test"); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer", e)
	}
	p := terminalTestPrincipal(t, db, ctx, "operator")
	r, _, e := s.CreatePreview(ctx, p, execProject, start.MachineID, "p", 8080, "p.preview.test")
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
	session, e := s.ConsumePreviewTicket(ctx, ticket.Token, r.ExpectedHost)
	if e != nil {
		t.Fatal(e)
	}
	a, e := s.AttachPreview(ctx, session.Token, r.ExpectedHost)
	if e != nil {
		t.Fatal(e)
	}
	// Advance the stored lease backwards coherently; renewal must never revive it.
	_, e = db.ExecContext(ctx, `UPDATE preview_attachments SET created_at=statement_timestamp()-interval '40 seconds',leased_at=statement_timestamp()-interval '40 seconds',expires_at=statement_timestamp()-interval '10 seconds' WHERE id=$1`, a.Identity.AttachmentID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.RenewPreviewAttachment(ctx, session.Token, r.ExpectedHost, a.Identity.AttachmentID); !errors.Is(e, ErrConflict) {
		t.Fatal("expiredrenew", e)
	}
	// Disabled directly in SQL with its sessions left unrevoked: the stored
	// principal recheck refuses attach and ticket redemption.
	second, e := s.IssuePreviewTicket(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id=$1`, p.User.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AttachPreview(ctx, session.Token, r.ExpectedHost); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("disabledauth", e)
	}
	if _, e = s.ConsumePreviewTicket(ctx, second.Token, r.ExpectedHost); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("disabled consumed ticket", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_users SET disabled_at=NULL WHERE id=$1`, p.User.ID); e != nil {
		t.Fatal(e)
	}
	_, e = db.ExecContext(ctx, `UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1`, p.SessionID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AttachPreview(ctx, session.Token, r.ExpectedHost); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("revokedauth", e)
	}
	if e = s.ReleasePreviewAttachment(ctx, session.Token, r.ExpectedHost, a.Identity.AttachmentID); e != nil {
		t.Fatal("closeafterrevocation", e)
	}
}

func TestPreviewBrowserCapabilityCannotBypassCurrentAuthority(t *testing.T) {
	for _, change := range []string{"membership", "generation", "future_heartbeat", "session_expiry"} {
		t.Run(change, func(t *testing.T) {
			s, db, ctx, cert, start, _ := execStoreFixture(t)
			p := terminalTestPrincipal(t, db, ctx, "operator")
			r, _, e := s.CreatePreview(ctx, p, execProject, start.MachineID, "route", 8080, "bound.preview.test")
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
			session, e := s.ConsumePreviewTicket(ctx, ticket.Token, r.ExpectedHost)
			if e != nil {
				t.Fatal(e)
			}
			a, e := s.AttachPreview(ctx, session.Token, r.ExpectedHost)
			if e != nil {
				t.Fatal(e)
			}
			switch change {
			case "membership":
				_, e = db.ExecContext(ctx, `UPDATE project_memberships SET role='viewer' WHERE project_id=$1 AND user_id=$2`, execProject, p.User.ID)
			case "generation":
				_, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=repeat('f',64) WHERE id=$1`, d.NodeID)
			case "future_heartbeat":
				_, e = db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp()+interval '1 hour' WHERE id=$1`, d.NodeID)
			case "session_expiry":
				_, e = db.ExecContext(ctx, `UPDATE preview_browser_sessions SET created_at=statement_timestamp()-interval '11 minutes',expires_at=statement_timestamp()-interval '1 minute' WHERE id=$1`, session.ID)
			}
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.CheckPreviewAttachment(ctx, session.Token, r.ExpectedHost, a.Identity.AttachmentID); e == nil {
				t.Fatal("stale capability checked")
			}
			if _, e = s.RenewPreviewAttachment(ctx, session.Token, r.ExpectedHost, a.Identity.AttachmentID); e == nil {
				t.Fatal("stale capability renewed")
			}
			q := guestpreview.Request{Version: 1, Action: "open", Identity: a.Identity, ExpiresAt: a.ExpiresAt}
			if _, e = s.AuthorizePreviewRequest(ctx, session.Token, r.ExpectedHost, q); e == nil {
				t.Fatal("stale capability signed")
			}
			if e = s.ReleasePreviewAttachment(ctx, session.Token, r.ExpectedHost, a.Identity.AttachmentID); e != nil {
				t.Fatal("cleanup after drift", e)
			}
		})
	}
}

func TestPreviewConcurrentAttachmentsAcrossRoutesShareFourSlots(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	sessions := make([]PreviewSession, 2)
	for n, host := range []string{"first.preview.test", "second.preview.test"} {
		r, _, e := s.CreatePreview(ctx, p, execProject, start.MachineID, host, 8080, host)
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
		sessions[n], e = s.ConsumePreviewTicket(ctx, ticket.Token, host)
		if e != nil {
			t.Fatal(e)
		}
	}
	type result struct {
		attachment PreviewAttachment
		err        error
	}
	results := make(chan result, 8)
	begin := make(chan struct{})
	var wg sync.WaitGroup
	for n := 0; n < 8; n++ {
		session := sessions[n%2]
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-begin
			a, e := s.AttachPreview(ctx, session.Token, session.ExpectedHost)
			results <- result{a, e}
		}()
	}
	close(begin)
	wg.Wait()
	close(results)
	accepted, rejected := 0, 0
	ids := map[string]bool{}
	for r := range results {
		if r.err == nil {
			accepted++
			if ids[r.attachment.Identity.AttachmentID] {
				t.Fatal("duplicate attachment")
			}
			ids[r.attachment.Identity.AttachmentID] = true
		} else if errors.Is(r.err, ErrQuotaExceeded) {
			rejected++
		} else {
			t.Fatal("unexpected concurrent admission error", r.err)
		}
	}
	if accepted != 4 || rejected != 4 {
		t.Fatalf("accepted=%d rejected=%d", accepted, rejected)
	}
	var durable int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM preview_attachments a JOIN preview_routes r ON r.id=a.preview_id WHERE r.machine_id=$1 AND a.revoked_at IS NULL AND a.expires_at>clock_timestamp()`, start.MachineID).Scan(&durable); e != nil || durable != 4 {
		t.Fatal("durable concurrent slot count", durable, e)
	}
}
