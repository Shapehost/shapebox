//go:build integration

package machines

import (
	"strings"
	"testing"
)

func TestTerminalAttachmentCommitConfirmation(t *testing.T) {
	for _, commit := range []bool{false, true} {
		s, db, ctx, _, start, _ := execStoreFixture(t)
		p := terminalTestPrincipal(t, db, ctx, "operator")
		machine := start.MachineID
		r, _, err := s.CreateTerminal(ctx, p, execProject, machine, "attach", terminalTestSpec())
		if err != nil {
			t.Fatal(err)
		}
		r, err = s.BindTerminalEpoch(ctx, p, execProject, machine, r.ID, strings.Repeat("a", 32))
		if err != nil {
			t.Fatal(err)
		}
		issue := func() TerminalTicket {
			t.Helper()
			ticket, err := s.IssueTerminalTicket(ctx, p, execProject, machine, r.ID, "control")
			if err != nil {
				t.Fatal(err)
			}
			return ticket
		}
		ticket := issue()
		initial := auditCount(t, ctx, db)
		a, err := unconfirmedRelease(t, ctx, s, commit).ConsumeTerminalTicketFor(ctx, p, execProject, machine, r.ID, ticket.Token)
		checkRecoveryError(t, "terminal attach", err, a)
		check := func(consumed int, active string) {
			t.Helper()
			var n int
			var id string
			var expires bool
			err := db.QueryRowContext(ctx, `SELECT COALESCE(attachment_id,''),attachment_expires_at IS NOT NULL,
 (SELECT count(*) FROM terminal_tickets WHERE terminal_id=$1 AND consumed_at IS NOT NULL)
 FROM terminal_sessions WHERE id=$1`, r.ID).Scan(&id, &expires, &n)
			if err != nil || n != consumed || id != active || expires != (active != "") || auditCount(t, ctx, db) != initial+consumed {
				t.Errorf("commit=%v consumed=%d live=%v expiry=%v err=%v", commit, n, id != "", expires, err)
			}
		}
		n := 0
		if commit {
			n = 1
		}
		check(n, "")
		fresh := issue()
		current, err := s.ConsumeTerminalTicketFor(ctx, p, execProject, machine, r.ID, fresh.Token)
		if err != nil || current.ID == "" {
			t.Fatal("fresh terminal attachment after lost reply", err)
		}
		check(n+1, current.ID)
		if err = s.ReleaseTerminalAttachment(ctx, p, execProject, machine, r.ID, current.ID); err != nil {
			t.Fatal(err)
		}
		check(n+1, "")
	}
}
