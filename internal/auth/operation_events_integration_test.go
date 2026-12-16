//go:build integration

package auth

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/operations"
)

func TestOperationEventsDurableRevisionDomainAndCommitOrder(t *testing.T) {
	db, ctx := testDB(t)
	service := NewService(db)
	bootstrap, e := GenerateToken()
	if e != nil {
		t.Fatal(e)
	}
	if e = service.IssueBootstrap(ctx, bootstrap, time.Minute); e != nil {
		t.Fatal(e)
	}
	login, e := service.RedeemBootstrap(ctx, bootstrap, "events@example.test", "long events test password", "Events")
	if e != nil {
		t.Fatal(e)
	}
	projects, e := service.Projects(ctx, login.SessionToken)
	if e != nil {
		t.Fatal(e)
	}
	project := projects[0].ID
	store := operations.Store{DB: db}
	op, _, e := store.Admit(ctx, operations.Request{ProjectID: project, Action: "machine.create", IdempotencyKey: "first", DesiredState: json.RawMessage(`{"secret":"never-stream"}`)})
	if e != nil {
		t.Fatal(e)
	}
	batch, e := service.OperationEvents(ctx, login.SessionToken, project, op.ID, -1)
	if e != nil || len(batch.Events) != 1 || batch.Events[0].Revision != 0 || batch.Events[0].Type != "operation.requested" {
		t.Fatal(batch, e)
	}
	// A runtime event's independent counter must never advance this cursor.
	if _, e = db.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload) VALUES('runtime-observed',$1,'machine.runtime_observed',99,'{"secret":"must-not-stream"}')`, op.ID); e != nil {
		t.Fatal(e)
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, `SELECT id FROM operations WHERE id=$1 FOR UPDATE`, op.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = tx.ExecContext(ctx, `UPDATE operations SET revision=1,status='running' WHERE id=$1`, op.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload) VALUES('uncommitted',$1,'operation.transitioned',1,'{"private":"never-stream"}')`, op.ID); e != nil {
		t.Fatal(e)
	}
	batch, e = service.OperationEvents(ctx, login.SessionToken, project, op.ID, 0)
	if e != nil || len(batch.Events) != 0 || batch.Revision != 0 {
		t.Fatal("uncommitted event escaped", batch, e)
	}
	if e = tx.Rollback(); e != nil {
		t.Fatal(e)
	}
	batch, e = service.OperationEvents(ctx, login.SessionToken, project, op.ID, -1)
	if e != nil || len(batch.Events) != 1 {
		t.Fatal("rollback damaged replay", batch, e)
	}
	if _, _, e = store.Transition(ctx, operations.TransitionRequest{ProjectID: project, OperationID: op.ID, Key: "running", ExpectedRevision: 0, Status: "running"}); e != nil {
		t.Fatal(e)
	}
	// Reconstruct the service to demonstrate replay does not depend on process memory.
	service = NewService(db)
	batch, e = service.OperationEvents(ctx, login.SessionToken, project, op.ID, 0)
	if e != nil || len(batch.Events) != 1 || batch.Events[0].Revision != 1 {
		t.Fatal("committed event missing", batch, e)
	}
	if _, _, e = store.Transition(ctx, operations.TransitionRequest{ProjectID: project, OperationID: op.ID, Key: "done", ExpectedRevision: 1, Status: "succeeded"}); e != nil {
		t.Fatal(e)
	}
	batch, e = service.OperationEvents(ctx, login.SessionToken, project, op.ID, -1)
	if e != nil || len(batch.Events) != 3 || !batch.Terminal {
		t.Fatal(batch, e)
	}
	for i, event := range batch.Events {
		if event.Revision != int64(i) || event.OperationID != op.ID || event.CreatedAt.IsZero() {
			t.Fatal("event order changed")
		}
	}
	if _, e = service.OperationEvents(ctx, login.SessionToken, project, op.ID, 3); !errors.Is(e, ErrEventCursor) {
		t.Fatal("future cursor accepted", e)
	}
	if _, e = db.ExecContext(ctx, `DELETE FROM outbox_events WHERE operation_id=$1 AND event_type='operation.transitioned' AND operation_revision=1`, op.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = service.OperationEvents(ctx, login.SessionToken, project, op.ID, 2); !errors.Is(e, ErrEventHistory) {
		t.Fatal("history gap behind cursor ignored", e)
	}

	// Current lifecycle operations only produce a few transitions. Seed a
	// separate, synthetic history to exercise the protocol's hard limit.
	t.Run("history boundary", func(t *testing.T) {
		op, _, err := store.Admit(ctx, operations.Request{ProjectID: project, Action: "machine.create", IdempotencyKey: "boundary", DesiredState: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		for _, head := range []int64{63, 64} {
			if _, err := db.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload)
 SELECT 'boundary-'||i, $1, 'operation.transitioned', i, '{}' FROM generate_series(1,$2::bigint) i
 WHERE i>(SELECT revision FROM operations WHERE id=$1)`, op.ID, head); err != nil {
				t.Fatal(err)
			}
			if _, err := db.ExecContext(ctx, `UPDATE operations SET revision=$2 WHERE id=$1`, op.ID, head); err != nil {
				t.Fatal(err)
			}
			for _, after := range []int64{-1, 62, 63} {
				got, err := service.OperationEvents(ctx, login.SessionToken, project, op.ID, after)
				if head == 64 {
					if !errors.Is(err, ErrEventHistory) || len(got.Events) != 0 {
						t.Fatal("oversized history returned a prefix", after, err)
					}
				} else if err != nil || got.Revision != head || int64(len(got.Events)) != head-after {
					t.Fatal("exact fit", after, err, len(got.Events))
				}
			}
		}
	})
}
