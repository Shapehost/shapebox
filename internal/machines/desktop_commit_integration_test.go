//go:build integration

package machines

import (
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestdesktop"
)

func TestDesktopSessionCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "viewer")
	machine := start.MachineID
	admit := func(store *Store) (DesktopSession, bool, error) {
		return store.CreateDesktop(ctx, p, execProject, machine, "view", "view")
	}
	var id string
	for _, commit := range []bool{false, true, true} {
		r, replay, err := admit(unconfirmedRelease(t, ctx, s, commit))
		checkRecoveryError(t, "create desktop", err, r, replay)
		var current string
		err = db.QueryRowContext(ctx, `SELECT COALESCE((SELECT id FROM desktop_sessions WHERE machine_id=$1),'')`, machine).Scan(&current)
		if err != nil || (current != "") != commit || (id != "" && current != id) {
			t.Fatal("session count or identity changed", err)
		}
		id = current
	}
	r, replay, err := admit(s)
	if err != nil || !replay || r.ID != id || r.Phase != "pending_discovery" {
		t.Fatal("create retry", err)
	}
	// A browser may retry in more than one tab after the response is lost.
	// All requests using the original key must recover the same challenge.
	const tabs = 6
	startRetry := make(chan struct{})
	matches := make(chan bool, tabs)
	for range tabs {
		go func() {
			<-startRetry
			current, replayed, err := admit(s)
			matches <- err == nil && replayed && current.ID == id && current.Discovery == r.Discovery
		}()
	}
	close(startRetry)
	for range tabs {
		if !<-matches {
			t.Error("desktop retry changed session or challenge")
		}
	}
	var at *time.Time
	for _, commit := range []bool{false, true, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		got, err := fault.GetDesktop(ctx, p, execProject, machine, id)
		checkRecoveryError(t, "read", err, got)
		discovery, g, err := fault.DesktopDiscovery(ctx, p, execProject, machine, id)
		checkRecoveryError(t, "authorize discovery", err, discovery, g)
		var next *time.Time
		err = db.QueryRowContext(ctx, `SELECT discovery_authorized_at FROM desktop_sessions WHERE id=$1`, id).Scan(&next)
		if err != nil || (next != nil) != commit || (at != nil && !at.Equal(*next)) {
			t.Fatal("discovery authorization changed", err)
		}
		at = next
	}
	d, _, err := s.DesktopDiscovery(ctx, p, execProject, machine, id)
	if err != nil || d != r.Discovery {
		t.Fatal("discovery retry", err)
	}
	result := desktopResult(d)
	for _, commit := range []bool{false, true, true} {
		got, err := unconfirmedRelease(t, ctx, s, commit).CompleteDesktopDiscovery(ctx, cert, result)
		checkRecoveryError(t, "complete discovery", err, got)
		session, err := s.GetDesktop(ctx, p, execProject, machine, id)
		if err != nil || (session.Phase == "ready") != commit || (session.Result != nil) != commit {
			t.Fatal("discovery persistence", err)
		}
	}
	ready, err := s.CompleteDesktopDiscovery(ctx, cert, result)
	if err != nil || ready.Result == nil || *ready.Result != result {
		t.Fatal("discovery completion retry", err)
	}
	for _, commit := range []bool{false, true} {
		ticket, err := unconfirmedRelease(t, ctx, s, commit).IssueDesktopTicket(ctx, p, execProject, machine, id)
		checkRecoveryError(t, "ticket issue", err, ticket)
		var count int
		want := 0
		if commit {
			want = 1
		}
		if err = db.QueryRowContext(ctx, `SELECT count(*) FROM desktop_tickets WHERE desktop_id=$1`, id).Scan(&count); err != nil || count != want {
			t.Fatal("ticket persistence", count, err)
		}
	}
	// A fresh issue consumes the second slot after a lost reply. The earlier
	// ticket is never returned, and no stream is attached by issue alone.
	ticket, err := s.IssueDesktopTicket(ctx, p, execProject, machine, id)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.ConsumeDesktopTicketFor(ctx, p, execProject, machine, id, ticket.Token)
	if err != nil {
		t.Fatal(err)
	}
	lease := a.Identity.AttachmentID
	for _, commit := range []bool{false, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		got, err := fault.CheckDesktopAttachment(ctx, p, execProject, machine, id, lease)
		checkRecoveryError(t, "attachment read", err, got)
		request := guestdesktop.Request{Version: 1, Action: "open", Identity: a.Identity, ExpiresAt: a.ExpiresAt}
		grant, err := fault.AuthorizeDesktopRequest(ctx, p, execProject, machine, id, request)
		checkRecoveryError(t, "open", err, grant)
		renewed, err := fault.RenewDesktopAttachment(ctx, p, execProject, machine, id, lease)
		checkRecoveryError(t, "renew", err, renewed)
		current, err := s.CheckDesktopAttachment(ctx, p, execProject, machine, id, lease)
		if err != nil || current.Identity != a.Identity || current.ExpiresAt.After(a.ExpiresAt) != commit {
			t.Fatal("renewal persistence", err)
		}
		a = current
	}
	request := guestdesktop.Request{Version: 1, Action: "renew", Identity: a.Identity, ExpiresAt: a.ExpiresAt}
	if _, err = s.AuthorizeDesktopRequest(ctx, p, execProject, machine, id, request); err != nil {
		t.Fatal("confirmed renewal", err)
	}
	for _, commit := range []bool{false, true, true} {
		got, err := unconfirmedRelease(t, ctx, s, commit).RevokeDesktop(ctx, p, execProject, machine, id)
		checkRecoveryError(t, "revoke", err, got)
		var sessions, attachments, live int
		err = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM desktop_sessions WHERE machine_id=$1),count(*),count(*) FILTER(WHERE revoked_at IS NULL) FROM desktop_attachments WHERE desktop_id=$2`, machine, id).Scan(&sessions, &attachments, &live)
		if err != nil || sessions != 1 || attachments != 1 || (live == 0) != commit {
			t.Fatal("revocation persistence", sessions, attachments, live, err)
		}
	}
	revoked, err := s.RevokeDesktop(ctx, p, execProject, machine, id)
	if err != nil || revoked.ID != id || revoked.RevokedAt == nil {
		t.Fatal("confirmed revocation", err)
	}
}

func TestDesktopAttachmentCommitConfirmation(t *testing.T) {
	for _, commit := range []bool{false, true} {
		s, db, ctx, cert, start, _ := execStoreFixture(t)
		p := terminalTestPrincipal(t, db, ctx, "viewer")
		machine := start.MachineID
		r, _, err := s.CreateDesktop(ctx, p, execProject, machine, "attach", "view")
		if err != nil {
			t.Fatal(err)
		}
		d, _, err := s.DesktopDiscovery(ctx, p, execProject, machine, r.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.CompleteDesktopDiscovery(ctx, cert, desktopResult(d)); err != nil {
			t.Fatal(err)
		}
		ticket, err := s.IssueDesktopTicket(ctx, p, execProject, machine, r.ID)
		if err != nil {
			t.Fatal(err)
		}
		a, err := unconfirmedRelease(t, ctx, s, commit).ConsumeDesktopTicketFor(ctx, p, execProject, machine, r.ID, ticket.Token)
		checkRecoveryError(t, "attach", err, a)
		var consumed, retained, attached int
		err = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM desktop_tickets WHERE desktop_id=$1 AND consumed_at IS NOT NULL),
 (SELECT count(*) FROM desktop_attachments WHERE desktop_id=$1),
 (SELECT count(*) FROM desktop_attachments WHERE desktop_id=$1 AND revoked_at IS NULL)`, r.ID).Scan(&consumed, &retained, &attached)
		n := 0
		if commit {
			n = 1
		}
		if err != nil || consumed != n || retained != n || attached != 0 {
			t.Errorf("commit=%v consumed=%d retained=%d live=%d err=%v", commit, consumed, retained, attached, err)
		}
		fresh, err := s.IssueDesktopTicket(ctx, p, execProject, machine, r.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.ConsumeDesktopTicketFor(ctx, p, execProject, machine, r.ID, fresh.Token); err != nil {
			t.Fatal("fresh attachment after unconfirmed open", err)
		}
		if err = db.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER(WHERE revoked_at IS NULL) FROM desktop_attachments WHERE desktop_id=$1`, r.ID).Scan(&retained, &attached); err != nil || retained != n+1 || attached != 1 {
			t.Fatal("fresh desktop accounting", retained, attached, err)
		}
		if _, err = s.RevokeDesktop(ctx, p, execProject, machine, r.ID); err != nil {
			t.Fatal("close after ambiguous attach", err)
		}
		if err = db.QueryRowContext(ctx, `SELECT count(*) FROM desktop_attachments WHERE desktop_id=$1 AND revoked_at IS NULL`, r.ID).Scan(&attached); err != nil || attached != 0 {
			t.Fatal("active attachment after close", err)
		}
	}
}
