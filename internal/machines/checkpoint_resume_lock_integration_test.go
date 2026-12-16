//go:build integration

package machines

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Pause after admission and before the audit append. A second connection
// must not be able to change either charge while the command is pending.
func TestResumeHoldsBothChargesUntilCommit(t *testing.T) {
	s, db, parent, cert, source, _ := execStoreFixture(t)
	collectionResumeAttempt(t, s, parent, cert, source, "lock", nil, true)
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	const key = "pending-resume"
	cp, replay, err := s.resumeTx(ctx, tx, "operator", execProject, source.MachineID, key, true)
	if err != nil || replay || cp.ResumeCommand == nil {
		t.Fatal("admission", err)
	}
	probe := func(locked bool) {
		t.Helper()
		// NO KEY UPDATE conflicts with a change of size, but does not
		// mistake a foreign key's KEY SHARE lock for protection.
		for _, q := range []struct{ sql, id string }{
			{"SELECT disk_mib FROM machine_reservations WHERE machine_id=$1 FOR NO KEY UPDATE NOWAIT", source.MachineID},
			{"SELECT disk_mib FROM machine_checkpoint_reservations WHERE checkpoint_id=$1 FOR NO KEY UPDATE NOWAIT", cp.ID},
		} {
			var n int64
			err := db.QueryRowContext(ctx, q.sql, q.id).Scan(&n)
			var pg interface{ SQLState() string }
			if locked {
				if !errors.As(err, &pg) || pg.SQLState() != "55P03" {
					t.Fatalf("expected locked charge for %s, got %d, %v", q.sql, n, err)
				}
			} else if err != nil || n <= 0 {
				t.Fatal("charge unavailable after transaction", err, n)
			}
		}
	}
	probe(true)
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	probe(false)
	result, replay, err := s.Resume(ctx, "operator", execProject, source.MachineID, key)
	if err != nil || replay || result.ID != cp.ID || result.ResumeCommand == nil {
		t.Fatal("retry after rollback", err)
	}
	probe(false)
}
