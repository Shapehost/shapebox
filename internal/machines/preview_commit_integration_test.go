//go:build integration

package machines

import (
	"testing"

	"github.com/shapehost/shapebox/internal/guestpreview"
)

func TestPreviewRouteCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	host, machine := "route.preview.test", start.MachineID
	admit := func(store *Store) (PreviewRoute, bool, error) {
		return store.CreatePreview(ctx, p, execProject, machine, "route", 8080, host)
	}
	var id string
	for _, commit := range []bool{false, true, true} {
		route, replay, err := admit(unconfirmedRelease(t, ctx, s, commit))
		checkRecoveryError(t, "route admission", err, route, replay)
		var current string
		err = db.QueryRowContext(ctx, `SELECT COALESCE((SELECT id FROM preview_routes WHERE machine_id=$1),'')`, machine).Scan(&current)
		if err != nil || (current != "") != commit || (id != "" && current != id) {
			t.Fatal("route persistence", commit, err)
		}
		id = current
	}
	r, replay, err := admit(s)
	if err != nil || !replay || r.ID != id || r.ExpectedHost != host {
		t.Fatal("route replay", err)
	}
	for _, commit := range []bool{false, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		got, err := fault.GetPreview(ctx, p, execProject, machine, id)
		checkRecoveryError(t, "preview read", err, got)
		d, g, err := fault.PreviewDiscovery(ctx, p, execProject, machine, id)
		checkRecoveryError(t, "preview discovery", err, d, g)
	}
	d, _, err := s.PreviewDiscovery(ctx, p, execProject, machine, id)
	if err != nil || d != r.Discovery {
		t.Fatal("discovery retry", err)
	}
	result := previewResult(d)
	for _, commit := range []bool{false, true, true} {
		got, err := unconfirmedRelease(t, ctx, s, commit).CompletePreviewDiscovery(ctx, cert, result)
		checkRecoveryError(t, "discovery completion", err, got)
		view, err := s.GetPreview(ctx, p, execProject, machine, id)
		if err != nil || (view.Phase == "ready") != commit || (view.Result != nil) != commit {
			t.Fatal("ready state", err)
		}
	}
	ready, err := s.CompletePreviewDiscovery(ctx, cert, result)
	if err != nil || ready.Result == nil || *ready.Result != result {
		t.Fatal("confirmed discovery", err)
	}
	for n, commit := range []bool{false, true} {
		ticket, err := unconfirmedRelease(t, ctx, s, commit).IssuePreviewTicket(ctx, p, execProject, machine, id)
		checkRecoveryError(t, "ticket issue", err, ticket)
		var count int
		if err = db.QueryRowContext(ctx, `SELECT count(*) FROM preview_tickets WHERE preview_id=$1`, id).Scan(&count); err != nil || count != n {
			t.Fatal("ticket persistence", count, err)
		}
	}
	ticket, err := s.IssuePreviewTicket(ctx, p, execProject, machine, id)
	if err != nil {
		t.Fatal(err)
	}
	session, err := unconfirmedRelease(t, ctx, s, true).ConsumePreviewTicket(ctx, ticket.Token, host)
	checkRecoveryError(t, "session creation", err, session)
	var sessions, consumed int
	err = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM preview_browser_sessions WHERE preview_id=$1),
 (SELECT count(*) FROM preview_tickets WHERE preview_id=$1 AND consumed_at IS NOT NULL)`, id).Scan(&sessions, &consumed)
	if err != nil || sessions != 1 || consumed != 1 {
		t.Fatal("session persistence", sessions, consumed, err)
	}
	if _, err = s.RevokePreview(ctx, p, execProject, machine, id); err != nil {
		t.Fatal("close route", err)
	}
}

func TestPreviewAttachmentCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	session := sec60Session(t, s, ctx, cert, start, p, "attach", "attach.preview.test")
	id, host := session.RouteID, session.ExpectedHost
	// Keep a confirmed sibling active. Cleanup of an unsent attachment
	// must leave this independent lease and its audit event alone.
	sibling, err := s.AttachPreview(ctx, session.Token, host)
	if err != nil {
		t.Fatal(err)
	}
	initial := auditCount(t, ctx, db)
	admitted, released := 0, 0
	admit := func(string, string, string) (func(), error) {
		admitted++
		return func() { released++ }, nil
	}
	for n, commit := range []bool{false, true} {
		got, err := unconfirmedRelease(t, ctx, s, commit).AttachPreviewAdmitted(ctx, session.Token, host, admit)
		checkRecoveryError(t, "attach", err, got)
		retained, live := sec60Rows(t, db, ctx, id)
		if admitted != n+1 || released != admitted || retained != 1 || live != 1 || auditCount(t, ctx, db) != initial+n {
			t.Errorf("commit=%v admitted=%d released=%d retained=%d live=%d", commit, admitted, released, retained, live)
		}
	}
	if _, err = s.CheckPreviewAttachment(ctx, session.Token, host, sibling.Identity.AttachmentID); err != nil {
		t.Fatal("sibling lost", err)
	}
	a, err := s.AttachPreviewAdmitted(ctx, session.Token, host, admit)
	if err != nil || admitted != 3 || released != 2 {
		t.Fatal("confirmed attachment", err)
	}
	lease := a.Identity.AttachmentID
	for _, commit := range []bool{false, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		got, err := fault.CheckPreviewAttachment(ctx, session.Token, host, lease)
		checkRecoveryError(t, "attachment read", err, got)
		q := guestpreview.Request{Version: 1, Action: "open", Identity: a.Identity, ExpiresAt: a.ExpiresAt}
		grant, err := fault.AuthorizePreviewRequest(ctx, session.Token, host, q)
		checkRecoveryError(t, "preview grant", err, grant)
		renewed, err := fault.RenewPreviewAttachment(ctx, session.Token, host, lease)
		checkRecoveryError(t, "attachment renewal", err, renewed)
		current, err := s.CheckPreviewAttachment(ctx, session.Token, host, lease)
		if err != nil || current.Identity != a.Identity || current.ExpiresAt.After(a.ExpiresAt) != commit {
			t.Fatal("lease readback", err)
		}
		a = current
	}
	for _, commit := range []bool{false, true, true} {
		got, err := unconfirmedRelease(t, ctx, s, commit).RevokePreview(ctx, p, execProject, start.MachineID, id)
		checkRecoveryError(t, "revoke", err, got)
		_, live := sec60Rows(t, db, ctx, id)
		if (live == 0) != commit {
			t.Fatal("revocation", live)
		}
	}
	closed, err := s.RevokePreview(ctx, p, execProject, start.MachineID, id)
	if err != nil || closed.RevokedAt == nil {
		t.Fatal("confirmed revocation", err)
	}
}
