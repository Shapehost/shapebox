//go:build integration

package machines

import (
	"github.com/shapehost/shapebox/internal/executiongrant"
	"strings"
	"testing"
	"time"
)

func TestTerminalGrantsBoundIdentityAndAuthorityExpiry(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	r, _, e := s.CreateTerminal(ctx, p, execProject, start.MachineID, "grant", terminalTestSpec())
	if e != nil {
		t.Fatal(e)
	}
	d, g, e := s.TerminalDiscovery(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	h, _ := d.SHA256()
	if e = executiongrant.VerifyPTYDiscoveryFor(s.signer.PublicKey(), g, h, d.NodeID, d.NodeGenerationSHA256, d.StartOperationID, time.Now()); e != nil {
		t.Fatal(e)
	}
	if node, e := s.ValidateTerminalNode(ctx, cert); e != nil || node != start.NodeID {
		t.Fatal(node, e)
	}
	r, e = s.BindTerminalEpoch(ctx, p, execProject, start.MachineID, r.ID, strings.Repeat("e", 32))
	if e != nil {
		t.Fatal(e)
	}
	ticket, e := s.IssueTerminalTicket(ctx, p, execProject, start.MachineID, r.ID, "control")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.ConsumeTerminalTicketFor(ctx, p, execProject, strings.Repeat("0", 32), r.ID, ticket.Token); e == nil {
		t.Fatal("wrong URL consumed ticket")
	}
	attachment, e := s.ConsumeTerminalTicketFor(ctx, p, execProject, start.MachineID, r.ID, ticket.Token)
	if e != nil {
		t.Fatal("wrong URL mutated ticket", e)
	}
	for _, commit := range []bool{false, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		node, err := fault.ValidateTerminalNode(ctx, cert)
		checkRecoveryError(t, "terminal node", err, node)
		request, err := r.OpenRequest()
		if err != nil {
			t.Fatal(err)
		}
		grant, err := fault.AuthorizeTerminalRequest(ctx, p, execProject, start.MachineID, r.ID, attachment.ID, request)
		checkRecoveryError(t, "terminal authorization", err, grant)
	}
	if _, e = db.ExecContext(ctx, `UPDATE terminal_sessions SET attachment_expires_at=clock_timestamp()+interval '3 seconds' WHERE id=$1`, r.ID); e != nil {
		t.Fatal(e)
	}
	q, e := r.OpenRequest()
	if e != nil {
		t.Fatal(e)
	}
	g, e = s.AuthorizeTerminalRequest(ctx, p, execProject, start.MachineID, r.ID, attachment.ID, q)
	if e != nil {
		t.Fatal(e)
	}
	var cap time.Time
	if e = db.QueryRowContext(ctx, `SELECT attachment_expires_at FROM terminal_sessions WHERE id=$1`, r.ID).Scan(&cap); e != nil {
		t.Fatal(e)
	}
	if g.Payload.ExpiresAt.After(cap) {
		t.Fatal("grant outlived attachment")
	}
	changed := q
	copy := *q.Open
	copy.Cols++
	changed.Open = &copy
	if _, e = s.AuthorizeTerminalRequest(ctx, p, execProject, start.MachineID, r.ID, attachment.ID, changed); e == nil {
		t.Fatal("changed open spec signed")
	}
	changed = q
	changed.Identity.AssignmentEpoch++
	if _, e = s.AuthorizeTerminalRequest(ctx, p, execProject, start.MachineID, r.ID, attachment.ID, changed); e == nil {
		t.Fatal("foreign incarnation signed")
	}
	// An account disabled directly in SQL with its sessions left unrevoked
	// no longer authorizes terminal requests or tickets (principal recheck).
	if _, e = db.ExecContext(ctx, `UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id=$1`, p.User.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeTerminalRequest(ctx, p, execProject, start.MachineID, r.ID, attachment.ID, q); e == nil {
		t.Fatal("disabled account signed")
	}
	if _, e = s.IssueTerminalTicket(ctx, p, execProject, start.MachineID, r.ID, "control"); e == nil {
		t.Fatal("disabled account ticketed")
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_users SET disabled_at=NULL WHERE id=$1`, p.User.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeTerminalRequest(ctx, p, execProject, start.MachineID, r.ID, attachment.ID, q); e != nil {
		t.Fatal("re-enabled account refused", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1`, p.SessionID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeTerminalRequest(ctx, p, execProject, start.MachineID, r.ID, attachment.ID, q); e == nil {
		t.Fatal("revoked browser session signed")
	}
}
