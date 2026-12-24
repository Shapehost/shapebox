//go:build integration

package machines

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestIdleExpiryDuringRowWait(t *testing.T) {
	for _, action := range []string{"policy", "activity", "application", "terminal", "terminal deadline behind policy", "terminal deadline behind terminal"} {
		t.Run(action, func(t *testing.T) {
			s, db, ctx, _, c, _ := execStoreFixture(t)
			p := terminalTestPrincipal(t, db, ctx, "operator")
			before, err := s.SetIdlePolicy(ctx, p, execProject, c.MachineID, IdlePolicy{1, 60, 0})
			if err != nil {
				t.Fatal(err)
			}
			terminal, _, err := s.CreateTerminal(ctx, p, execProject, c.MachineID, "activity", terminalTestSpec())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.ExecContext(ctx, `UPDATE terminal_sessions SET phase='open',agent_epoch=$2 WHERE id=$1`, terminal.ID, strings.Repeat("a", 32)); err != nil {
				t.Fatal(err)
			}
			gate, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer gate.Rollback()
			// Commit the shorter deadline first. Releasing the blocker must
			// not create a new tuple that causes PostgreSQL to retry the UPDATE.
			deadlineSQL, id := `UPDATE auth_sessions SET expires_at=clock_timestamp()+interval '1 second' WHERE id=$1 RETURNING expires_at`, p.SessionID
			want := ErrUnauthorized
			if strings.HasPrefix(action, "terminal deadline") {
				deadlineSQL, id = `UPDATE terminal_sessions SET expires_at=clock_timestamp()+interval '1 second' WHERE id=$1 RETURNING expires_at`, terminal.ID
				want = nil // Expired terminal input is ignored.
			}
			var deadline time.Time
			if err := db.QueryRowContext(ctx, deadlineSQL, id).Scan(&deadline); err != nil {
				t.Fatal(err)
			}
			lockSQL, row := `SELECT pg_backend_pid() FROM machine_idle_policies WHERE machine_id=$1 FOR UPDATE`, c.MachineID
			if action == "terminal deadline behind terminal" {
				lockSQL, row = `SELECT pg_backend_pid() FROM terminal_sessions WHERE id=$1 FOR UPDATE`, terminal.ID
			}
			var pid int
			if err := gate.QueryRowContext(ctx, lockSQL, row).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				switch action {
				case "policy":
					_, err := s.SetIdlePolicy(ctx, p, execProject, c.MachineID, IdlePolicy{1, 120, 0})
					done <- err
				case "activity":
					done <- s.RecordActivity(ctx, p, execProject, c.MachineID, c.Generation)
				case "application":
					done <- s.RecordApplicationActivity(ctx, p, execProject, c.MachineID, "editor", c.Generation, 1)
				default:
					done <- s.RecordTerminalInput(ctx, p, execProject, c.MachineID, terminal.ID, c.Generation, 1)
				}
			}()
			for {
				var waiting, live bool
				if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid))),clock_timestamp()<$2::timestamptz`, pid, deadline).Scan(&waiting, &live); err != nil || !live {
					t.Fatal("request did not queue before deadline", err)
				}
				if waiting {
					break
				}
				select {
				case err := <-done:
					t.Fatal("request missed contention", err)
				case <-time.After(5 * time.Millisecond):
				}
			}
			if _, err := db.ExecContext(ctx, `SELECT pg_sleep(GREATEST(0,EXTRACT(EPOCH FROM $1::timestamptz-clock_timestamp()))+0.01)`, deadline); err != nil {
				t.Fatal(err)
			}
			if err := gate.Commit(); err != nil {
				t.Fatal(err)
			}
			if got := <-done; !errors.Is(got, want) {
				t.Errorf("got %v, want %v", got, want)
			}
			var intact bool
			if err := db.QueryRowContext(ctx, `SELECT idle_seconds=60 AND last_activity_at=$2
				AND NOT EXISTS(SELECT FROM machine_activity_reporters WHERE machine_id=$1)
				AND (SELECT idle_input_sequence=0 FROM terminal_sessions WHERE id=$3)
				FROM machine_idle_policies WHERE machine_id=$1`, c.MachineID, before.LastActivityAt, terminal.ID).Scan(&intact); err != nil || !intact {
				t.Error("expired action changed idle state", err)
			}
		})
	}
}
