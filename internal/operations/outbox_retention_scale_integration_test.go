//go:build integration

package operations

import (
	"database/sql"
	"strconv"
	"testing"
	"time"
)

// A zero count with SKIP LOCKED is local to that pass. Drain everything
// except three pending batches, then roll one back. The next pass must
// recover exactly that batch without disturbing any operation's replay.
func TestRuntimeRetentionFleetRollback(t *testing.T) {
	db, ctx := database(t)
	s := Store{DB: db}
	const fleet = 64
	const batch = 257
	var operations [fleet]Operation
	history := func(replay bool) {
		t.Helper()
		for i := range operations {
			op, fresh, err := s.Admit(ctx, request(strconv.Itoa(i)))
			if err != nil || fresh == replay {
				t.Fatal("admission", i, fresh, err)
			}
			if !replay {
				operations[i] = op
			} else if op.ID != operations[i].ID || op.Revision != 2 || op.Status != "succeeded" {
				t.Fatal("changed operation", i)
			}
			for j, status := range []string{"running", "succeeded"} {
				got, fresh, err := s.Transition(ctx, TransitionRequest{ProjectID: op.ProjectID, OperationID: op.ID,
					Key: status, Status: status, ExpectedRevision: int64(j)})
				if err != nil || fresh == replay || got.Revision != int64(j+1) || got.Status != status {
					t.Fatal("transition", i, status, fresh, err)
				}
			}
		}
	}
	history(false)
	// Every operation has a different highest revision. It predates the
	// other observations. Revision 1 is leased, 2 has an expired lease
	// and 3 is recent. Eligible observations all tie on age.
	if _, err := db.ExecContext(ctx, `
 UPDATE outbox_events SET created_at=now()-interval '7 days', delivered_at=now();
 INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload,created_at,lease_owner,lease_until)
 SELECT id||'-'||rev,id,'machine.runtime_observed',rev,jsonb_build_object('rev',rev),
 CASE WHEN rev=3 THEN now() WHEN rev=160+idempotency_key::int THEN now()-interval '5 days'
 ELSE now()-interval '3 days' END,
 CASE WHEN rev IN (1,2) THEN 'worker' END,
 CASE WHEN rev=1 THEN now()+interval '1 hour' WHEN rev=2 THEN now()-interval '1 hour' END
 FROM operations CROSS JOIN LATERAL generate_series(1,160+idempotency_key::int) rev;
 CREATE TABLE expected_events AS
 SELECT e.* FROM outbox_events e JOIN operations o ON o.id=e.operation_id
 WHERE e.event_type<>'machine.runtime_observed' OR e.operation_revision IN (1,3,160+o.idempotency_key::int);
 ANALYZE outbox_events`); err != nil {
		t.Fatal(err)
	}
	var held [3]*sql.Tx
	for i := range held {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		held[i] = tx
		if n, err := pruneRuntimeEvents(ctx, tx, time.Hour, batch); err != nil || n != batch {
			t.Fatal("pending cleanup", i, n, err)
		}
	}
	const eligible = fleet*(160-3) + fleet*(fleet-1)/2
	prune := func(want int64) {
		t.Helper()
		if n, err := s.PruneRuntimeEvents(ctx, time.Hour, 1000); err != nil || n != want {
			t.Fatalf("committed %d want %d: %v", n, want, err)
		}
	}
	for remaining := eligible - len(held)*batch; remaining > 0; remaining -= 1000 {
		prune(int64(min(remaining, 1000)))
	}
	prune(0)
	history(true)
	for _, tx := range held[1:] {
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	prune(0)
	if err := held[0].Rollback(); err != nil {
		t.Fatal(err)
	}
	prune(batch)
	prune(0)
	history(true)
	var intact bool
	if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM expected_events)=$1
 AND NOT EXISTS (SELECT * FROM outbox_events EXCEPT SELECT * FROM expected_events)
 AND NOT EXISTS (SELECT * FROM expected_events EXCEPT SELECT * FROM outbox_events)`, 6*fleet).Scan(&intact); err != nil || !intact {
		t.Fatal("retained events differ from the original rows", err)
	}
	t.Logf("%d operations, %d eligible observations, %d events retained", fleet, eligible, 6*fleet)
}
