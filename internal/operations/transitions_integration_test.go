//go:build integration

package operations

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestTransitionReplayAfterAdvanceAndStoreRestart(t *testing.T) {
	db, ctx := database(t)
	store := Store{DB: db}
	admitted, _, err := store.Admit(ctx, request("lifecycle"))
	if err != nil {
		t.Fatal(err)
	}
	transition := TransitionRequest{ProjectID: admitted.ProjectID, OperationID: admitted.ID, Key: "start", ExpectedRevision: 0, Status: "running", ObservedState: []byte(`{"stage": "launching"}`)}
	first, created, err := store.Transition(ctx, transition)
	if err != nil || !created || first.Revision != 1 {
		t.Fatalf("first transition %+v %v %v", first, created, err)
	}
	done := transition
	done.Key = "complete"
	done.ExpectedRevision = 1
	done.Status = "succeeded"
	done.ObservedState = []byte(`{"stage":"ready"}`)
	if _, _, err = store.Transition(ctx, done); err != nil {
		t.Fatal(err)
	}
	replay, created, err := (Store{DB: db}).Transition(ctx, transition)
	if err != nil || created || replay.Revision != first.Revision || replay.Status != first.Status || !bytes.Equal(replay.ObservedState, first.ObservedState) {
		t.Fatalf("immutable replay: %+v %v %v", replay, created, err)
	}
	changed := transition
	changed.ObservedState = []byte(`{"stage":"different"}`)
	if _, _, err = store.Transition(ctx, changed); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("mismatched replay: %v", err)
	}
	wrongProject := transition
	wrongProject.ProjectID = "unrelated-project"
	if _, _, err = store.Transition(ctx, wrongProject); !errors.Is(err, ErrNotFound) {
		t.Fatalf("project leak: %v", err)
	}
	latest, created, err := store.Admit(ctx, request("lifecycle"))
	if err != nil || created || latest.Revision != 2 || latest.Status != "succeeded" {
		t.Fatalf("latest operation: %+v %v", latest, err)
	}
	if string(latest.DesiredState) != string(admitted.DesiredState) {
		t.Fatal("transition changed desired state")
	}
	events, err := store.Claim(ctx, "dispatcher", 10, time.Minute)
	if err != nil || len(events) != 3 {
		t.Fatalf("events: %+v %v", events, err)
	}
	revisions := map[int64]bool{}
	for _, event := range events {
		switch event.EventType {
		case "operation.requested":
			if event.Revision != 0 {
				t.Fatal("admission revision")
			}
		case "operation.transitioned":
			revisions[event.Revision] = true
		default:
			t.Fatal("unknown event type")
		}
	}
	if !revisions[1] || !revisions[2] {
		t.Fatalf("missing transition events: %v", revisions)
	}
}

func TestTransitionConcurrentCASAndSameKey(t *testing.T) {
	for _, sameKey := range []bool{false, true} {
		name := "distinct"
		if sameKey {
			name = "same"
		}
		t.Run(name, func(t *testing.T) {
			db, ctx := database(t)
			store := Store{DB: db}
			op, _, err := store.Admit(ctx, request(name))
			if err != nil {
				t.Fatal(err)
			}
			type answer struct {
				result  TransitionResult
				created bool
				err     error
			}
			answers := make(chan answer, 2)
			var wg sync.WaitGroup
			for _, key := range []string{"one", "two"} {
				if sameKey {
					key = "shared"
				}
				wg.Add(1)
				go func(key string) {
					defer wg.Done()
					r, c, e := store.Transition(ctx, TransitionRequest{ProjectID: op.ProjectID, OperationID: op.ID, Key: key, Status: "running"})
					answers <- answer{r, c, e}
				}(key)
			}
			wg.Wait()
			close(answers)
			created, conflicts, replays := 0, 0, 0
			for a := range answers {
				if errors.Is(a.err, ErrRevisionConflict) {
					conflicts++
				} else if a.err != nil {
					t.Fatal(a.err)
				} else if a.created {
					created++
				} else {
					replays++
				}
			}
			if created != 1 || (!sameKey && conflicts != 1) || (sameKey && replays != 1) {
				t.Fatalf("created=%d conflicts=%d replays=%d", created, conflicts, replays)
			}
			var receipts, events int
			if err = db.QueryRowContext(ctx, "SELECT count(*) FROM operation_transitions").Scan(&receipts); err != nil {
				t.Fatal(err)
			}
			if err = db.QueryRowContext(ctx, "SELECT count(*) FROM outbox_events WHERE event_type='operation.transitioned'").Scan(&events); err != nil {
				t.Fatal(err)
			}
			if receipts != 1 || events != 1 {
				t.Fatalf("partial/duplicate transition %d %d", receipts, events)
			}
		})
	}
}

func TestTransitionRollbackOnOutboxFailure(t *testing.T) {
	db, ctx := database(t)
	store := Store{DB: db}
	op, _, err := store.Admit(ctx, request("atomic"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, "ALTER TABLE outbox_events ADD CONSTRAINT injected_transition_failure CHECK(event_type <> 'operation.transitioned')"); err != nil {
		t.Fatal(err)
	}
	transition := TransitionRequest{ProjectID: op.ProjectID, OperationID: op.ID, Key: "fail", Status: "running", ObservedState: []byte(`{"stage":"partial"}`)}
	if _, _, err = store.Transition(ctx, transition); err == nil {
		t.Fatal("expected event insert failure")
	}
	latest, _, err := store.Admit(ctx, request("atomic"))
	if err != nil || latest.Revision != 0 || latest.Status != "pending" || latest.ObservedState != nil {
		t.Fatalf("partial state committed: %+v %v", latest, err)
	}
	var count int
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM operation_transitions").Scan(&count); err != nil || count != 0 {
		t.Fatalf("partial receipt: %d %v", count, err)
	}
	if _, err = db.ExecContext(ctx, "ALTER TABLE outbox_events DROP CONSTRAINT injected_transition_failure"); err != nil {
		t.Fatal(err)
	}
	if _, created, err := store.Transition(ctx, transition); err != nil || !created {
		t.Fatalf("rollback prevented retry: %v", err)
	}
}

func TestTransitionTerminalAndCancellationBoundaries(t *testing.T) {
	db, ctx := database(t)
	store := Store{DB: db}
	for _, terminal := range []string{"failed", "canceled", "succeeded"} {
		op, _, err := store.Admit(ctx, request(terminal))
		if err != nil {
			t.Fatal(err)
		}
		r := TransitionRequest{ProjectID: op.ProjectID, OperationID: op.ID, Key: "terminal", Status: terminal}
		if terminal == "succeeded" {
			if _, _, err = store.Transition(ctx, r); !errors.Is(err, ErrInvalidTransition) {
				t.Fatalf("pending->success: %v", err)
			}
			r.Key = "start"
			r.Status = "running"
			r.ObservedState = []byte(`{"stage":"launching"}`)
			initial, _, err := store.Transition(ctx, r)
			if err != nil {
				t.Fatal(err)
			}
			r.Key = "unsafe-cancel"
			r.ExpectedRevision = 1
			r.Status = "canceled"
			if _, _, err = store.Transition(ctx, r); !errors.Is(err, ErrInvalidTransition) {
				t.Fatalf("running cancellation accepted: %v", err)
			}
			r.Key = "progress"
			r.Status = "running"
			if _, _, err = store.Transition(ctx, r); !errors.Is(err, ErrInvalidTransition) {
				t.Fatalf("implicit progress accepted: %v", err)
			}
			r.Key = "finish"
			r.Status = "succeeded"
			r.ObservedState = nil
			final, _, err := store.Transition(ctx, r)
			if err != nil || !bytes.Equal(final.ObservedState, initial.ObservedState) {
				t.Fatalf("omitted observed state lost: %+v %v", final, err)
			}
			r.ExpectedRevision = 2
		} else {
			r.ObservedState = []byte(`null`)
			final, _, err := store.Transition(ctx, r)
			if err != nil || string(final.ObservedState) != "null" {
				t.Fatalf("explicit null lost: %+v %v", final, err)
			}
			r.ExpectedRevision = 1
		}
		r.Key = "reopen"
		r.Status = "running"
		if _, _, err = store.Transition(ctx, r); !errors.Is(err, ErrInvalidTransition) {
			t.Fatalf("terminal reopened: %v", err)
		}
	}
}
