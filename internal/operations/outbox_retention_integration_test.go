//go:build integration

package operations

import (
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestRuntimeRetentionPreservesReplay(t *testing.T) {
	db, ctx := database(t)
	s := Store{DB: db}
	op, _, err := s.Admit(ctx, request("history"))
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := s.Admit(ctx, request("other"))
	if err != nil {
		t.Fatal(err)
	}
	first := TransitionRequest{OperationID: op.ID, ProjectID: op.ProjectID, Key: "start", Status: "running", ObservedState: []byte(`{"step":1}`)}
	if _, fresh, err := s.Transition(ctx, first); err != nil || !fresh {
		t.Fatal(err)
	}
	if _, fresh, err := s.Transition(ctx, TransitionRequest{OperationID: op.ID, ProjectID: op.ProjectID, ExpectedRevision: 1, Key: "done", Status: "succeeded"}); err != nil || !fresh {
		t.Fatal(err)
	}
	// Age the actual command and transitions too. A delivered command is
	// still replay evidence. The second operation has no superseding revision.
	if _, err = db.ExecContext(ctx, `UPDATE outbox_events SET created_at=now()-interval '5 days', delivered_at=now()`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload,created_at,lease_owner,lease_until)
 VALUES ('damage',$1,'machine.checkpoint_damaged',2,'{}',now()-interval '4 days',NULL,NULL),
 ('other',$2,'machine.runtime_observed',1,'{}',now()-interval '4 days',NULL,NULL),
 ('locked',$1,'machine.runtime_observed',1,'{}',now()-interval '3 days',NULL,NULL),
 ('expired',$1,'machine.runtime_observed',2,'{}',now()-interval '2 days','old',now()-interval '1 minute'),
 ('leased',$1,'machine.runtime_observed',3,'{}',now()-interval '2 days','worker',now()+interval '1 hour'),
 ('recent',$1,'machine.runtime_observed',4,'{}',now(),NULL,NULL),
 ('highest',$1,'machine.runtime_observed',5,'{}',now()-interval '4 days',NULL,NULL)`, op.ID, other.ID); err != nil {
		t.Fatal(err)
	}
	begin := func() *sql.Tx {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { tx.Rollback() })
		return tx
	}
	prune := func(tx *sql.Tx, want int64) {
		t.Helper()
		n, err := pruneRuntimeEvents(ctx, tx, time.Hour, 1)
		if err != nil || n != want {
			t.Fatalf("removed %d events, want %d, error %v", n, want, err)
		}
	}
	a, b := begin(), begin()
	prune(a, 1)
	// A second transaction skips the uncommitted deletion and takes the
	// expired lease. Replaying a transition cannot require either locked row.
	prune(b, 1)
	if _, fresh, err := s.Admit(ctx, request("history")); err != nil || fresh {
		t.Fatal("admission replay", fresh, err)
	}
	if got, fresh, err := s.Transition(ctx, first); err != nil || fresh || got.Revision != 1 || got.Status != "running" {
		t.Fatal("transition replay", got, fresh, err)
	}
	if err := b.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := a.Rollback(); err != nil {
		t.Fatal(err)
	}
	var present bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM outbox_events WHERE id='locked') AND NOT EXISTS(SELECT FROM outbox_events WHERE id='expired')`).Scan(&present); err != nil || !present {
		t.Fatal("unexpected batch order or rollback", err)
	}
	tx := begin()
	prune(tx, 1)
	prune(tx, 0)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var kept string
	if err := db.QueryRowContext(ctx, `SELECT string_agg(id,',' ORDER BY id) FROM outbox_events WHERE event_type LIKE 'machine.%'`).Scan(&kept); err != nil || kept != "damage,highest,leased,other,recent" {
		t.Fatal("wrong events retained", kept, err)
	}
	var history string
	if err := db.QueryRowContext(ctx, `SELECT string_agg(event_type||':'||operation_revision,',' ORDER BY operation_revision) FROM outbox_events WHERE operation_id=$1 AND event_type IN ('operation.requested','operation.transitioned')`, op.ID).Scan(&history); err != nil || history != "operation.requested:0,operation.transitioned:1,operation.transitioned:2" {
		t.Fatal("event history gap", history, err)
	}
	first.ObservedState = []byte(`{"step":2}`)
	if _, _, err = s.Transition(ctx, first); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatal("lost immutable transition", err)
	}
}

func TestRuntimeRetentionRejectsUnconfiguredOrUnboundedStep(t *testing.T) {
	db, ctx := database(t)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, window := range []time.Duration{0, time.Hour - time.Second, time.Hour + 1, 365*24*time.Hour + time.Second} {
		if _, err := pruneRuntimeEvents(ctx, tx, window, 1); err == nil {
			t.Fatal("invalid retention", window)
		}
	}
	for _, limit := range []int{0, -1, 1001} {
		if _, err := pruneRuntimeEvents(ctx, tx, time.Hour, limit); err == nil {
			t.Fatal("invalid batch", limit)
		}
	}
}

func TestRuntimeRetentionCommittedBatch(t *testing.T) {
	db, ctx := database(t)
	s := Store{DB: db}
	op, _, err := s.Admit(ctx, request("batch"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload,created_at)
 SELECT n::text,$1,'machine.runtime_observed',n,'{}',now()-interval '2 days' FROM generate_series(1,1002) n`, op.ID); err != nil {
		t.Fatal(err)
	}
	// Force a deferred failure after DELETE returns a successful row count.
	if _, err = db.ExecContext(ctx, `CREATE TABLE held_event (id text REFERENCES outbox_events(id) DEFERRABLE INITIALLY DEFERRED);
 INSERT INTO held_event VALUES ('1')`); err != nil {
		t.Fatal(err)
	}
	if n, err := s.PruneRuntimeEvents(ctx, time.Hour, 1000); err == nil || n != 0 {
		t.Fatal("failed commit counted", n, err)
	}
	if _, err = db.ExecContext(ctx, "DROP TABLE held_event"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int64{1000, 1, 0} {
		if n, err := s.PruneRuntimeEvents(ctx, time.Hour, 1000); err != nil || n != want {
			t.Fatal("unexpected committed count", n, want, err)
		}
	}
	var intact bool
	if err = db.QueryRowContext(ctx, `SELECT count(*)=2 AND bool_or(operation_revision=1002 AND event_type='machine.runtime_observed') AND bool_or(event_type='operation.requested') FROM outbox_events WHERE operation_id=$1`, op.ID).Scan(&intact); err != nil || !intact {
		t.Fatal("lost requested row or newest observation", err)
	}
}
