//go:build integration

package machines

import (
	"errors"
	"testing"
)

func TestTerminalTicketPurgeCommit(t *testing.T) {
	for _, tc := range []struct {
		name   string
		commit bool
	}{
		{"rollback", false},
		{"lost acknowledgement", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, db, ctx, _, start, _ := execStoreFixture(t)
			p := terminalTestPrincipal(t, db, ctx, "operator")
			r, _, err := s.CreateTerminal(ctx, p, execProject, start.MachineID, "purge-commit", terminalTestSpec())
			if err != nil {
				t.Fatal(err)
			}
			// One more expired row than fits in a single purge makes the
			// retry count distinguish a rollback from a committed batch.
			const total = TerminalTicketPurgeLimit + 1
			_, err = db.ExecContext(ctx, `INSERT INTO terminal_tickets
				(token_hash,terminal_id,user_id,auth_session_id,project_id,machine_id,machine_generation,mode,issued_at,expires_at)
				SELECT decode(lpad(to_hex(g),64,'0'),'hex'),$1,$2,$3,$4,$5,$6,'control',
				       transaction_timestamp()-interval '2 minutes',transaction_timestamp()-interval '1 minute'
				FROM generate_series(1,$7::int) g`, r.ID, p.User.ID, p.SessionID, execProject, start.MachineID, r.MachineGeneration, total)
			if err != nil {
				t.Fatal(err)
			}
			checkRows := func(want int) {
				t.Helper()
				var n int
				if err := db.QueryRowContext(ctx, "SELECT count(*) FROM terminal_tickets WHERE terminal_id=$1", r.ID).Scan(&n); err != nil || n != want {
					t.Fatalf("remaining rows %d, want %d: %v", n, want, err)
				}
			}
			checkRows(total)
			n, err := unconfirmedRelease(t, ctx, s, tc.commit).PurgeTerminalTickets(ctx, p, execProject)
			if !errors.Is(err, errReleaseCommit) || n != 0 {
				t.Errorf("unconfirmed purge reported %d: %v", n, err)
			}
			remaining := total
			if tc.commit {
				remaining -= TerminalTicketPurgeLimit
			}
			checkRows(remaining)
			for {
				want := min(remaining, TerminalTicketPurgeLimit)
				n, err = s.PurgeTerminalTickets(ctx, p, execProject)
				if err != nil || n != int64(want) {
					t.Fatalf("retry reported %d, want %d: %v", n, want, err)
				}
				remaining -= want
				checkRows(remaining)
				if want == 0 {
					break
				}
			}
		})
	}
}
