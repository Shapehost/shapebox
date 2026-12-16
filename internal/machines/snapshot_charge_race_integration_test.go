//go:build integration

package machines

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Hold a source disk change while a capture grant waits for its reservation.
// Start queues on the authenticated node, Delete on the shared machine.
// The grant must use the settled charge and neither waiter may bypass the
// pending capture. Observe both waits in PostgreSQL before opening the gate.
func TestSnapshotGrantWaitsForSourceDiskChange(t *testing.T) {
	s, db, parent, cert, c := snapshotFixture(t, false, true)
	pair, _, err := s.CreateSnapshot(parent, "operator", "project", c.MachineID, "capture")
	if err != nil {
		t.Fatal(err)
	}
	for _, commit := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(parent, 10*time.Second)
		defer cancel()
		gate, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer gate.Rollback()
		var owner int
		if err := gate.QueryRowContext(ctx, `UPDATE machine_reservations SET disk_released_at=clock_timestamp()
 WHERE machine_id=$1 RETURNING pg_backend_pid()`, c.MachineID).Scan(&owner); err != nil {
			t.Fatal(err)
		}
		waiter := func(blocker int, done <-chan error) int {
			t.Helper()
			for {
				var pid int
				if err := db.QueryRowContext(ctx, `SELECT COALESCE(min(pid),0) FROM pg_stat_activity
 WHERE application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(pid))`, blocker).Scan(&pid); err != nil {
					t.Fatal(err)
				}
				if pid != 0 {
					return pid
				}
				select {
				case err := <-done:
					t.Fatal("returned before lock wait", err)
				case <-time.After(5 * time.Millisecond):
				}
			}
		}

		grant := make(chan error, 1)
		go func() {
			a, err := s.AuthorizeSnapshot(ctx, cert, pair.CreateOperationID, pair.Command.SHA256())
			if (err == nil) != (a.Grant.Signature != "") {
				err = errors.New("approval and signature disagree")
			}
			grant <- err
		}()
		pid := waiter(owner, grant)
		lifecycle := make(chan error, 1)
		go func() {
			if commit {
				_, _, err := s.Delete(ctx, "operator", "project", c.MachineID, "delete")
				lifecycle <- err
			} else {
				_, _, err := s.Start(ctx, "operator", "project", c.MachineID, "start")
				lifecycle <- err
			}
		}()
		waiter(pid, lifecycle)

		if commit {
			err = gate.Commit()
		} else {
			err = gate.Rollback()
		}
		if err != nil {
			t.Fatal(err)
		}
		if err = <-grant; (commit && !errors.Is(err, ErrConflict)) || (!commit && err != nil) {
			t.Fatalf("grant after commit=%t: %v", commit, err)
		}
		if err = <-lifecycle; !errors.Is(err, ErrConflict) {
			t.Fatalf("lifecycle request after commit=%t: %v", commit, err)
		}
	}
}
