//go:build integration

package machines

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/operations"
)

// All transitions share one timestamp. Odd page sizes split an operation's
// transitions, so continuing by time or by time and operation alone loses rows.
// Each operation's queue and total durations encode its ordinal independently
// of the SQL cursor ordering.
func TestRuntimeRetentionSettledStepCursor(t *testing.T) {
	db, ctx := machinesDatabase(t)
	reader := NewStore(db)
	cleaner := operations.Store{DB: db}
	const count = 4097
	at := time.Date(2025, 1, 2, 0, 0, 0, 0, time.UTC)
	if _, err := db.ExecContext(ctx, `
 INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status,revision,created_at)
 SELECT lpad(i::text,8,'0'),'project','machine.create',i::text,decode(repeat('00',32),'hex'),'{}','succeeded',2,
 $1::timestamptz - i*interval '1 second' FROM generate_series(1,$2::int) i`, at, count); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `
 INSERT INTO operation_transitions(operation_id,transition_key,request_sha256,expected_revision,resulting_revision,target_status,created_at)
 SELECT id,step,request_sha256,rev-1,rev,step,$1
 FROM operations CROSS JOIN (VALUES('running',1),('succeeded',2)) t(step,rev)`, at); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `
 INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload,created_at)
 SELECT id||'-'||kind||rev,id,kind,rev,jsonb_build_object('operation_id',id,'revision',rev),created_at
 FROM operations CROSS JOIN (VALUES('operation.requested',0),('operation.transitioned',1),('operation.transitioned',2),
 ('machine.runtime_observed',1),('machine.runtime_observed',2)) t(kind,rev);
 CREATE TABLE expected_events AS SELECT * FROM outbox_events WHERE event_type<>'machine.runtime_observed' OR operation_revision=2;
 ANALYZE operations; ANALYZE operation_transitions; ANALYZE outbox_events`); err != nil {
		t.Fatal(err)
	}

	held, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Rollback()
	// This leaves exactly 3,840 eligible rows visible to a SKIP LOCKED pass.
	var n int
	if err := held.QueryRowContext(ctx, `SELECT count(*) FROM (
 SELECT id FROM outbox_events WHERE event_type='machine.runtime_observed' AND operation_revision=1
 ORDER BY created_at,id LIMIT 257 FOR UPDATE) pending`).Scan(&n); err != nil || n != 257 {
		t.Fatal("pending cleanup", n, err)
	}
	prune := func(want int64) {
		t.Helper()
		if n, err := cleaner.PruneRuntimeEvents(ctx, time.Hour, 1000); err != nil || n != want {
			t.Fatal("cleanup", n, want, err)
		}
	}
	cursor := StepCursor{At: at.Add(-time.Second)}
	consumed := 0
	for page, limit := range []int{2047, 2048, 4096, 2048} {
		samples, next, err := reader.OperationStepSamples(ctx, cursor, limit)
		if err != nil {
			t.Fatal(err)
		}
		end := min(consumed+limit, 2*count)
		var want []StepSample
		for i := consumed; i < end; i++ {
			seconds := float64(i/2 + 1)
			if i%2 == 0 {
				want = append(want, StepSample{Class: "create", Step: "queue", Outcome: "running", Seconds: seconds})
			} else {
				want = append(want, StepSample{Class: "create", Step: "execute", Outcome: "succeeded"},
					StepSample{Class: "create", Step: "total", Outcome: "succeeded", Seconds: seconds})
			}
		}
		key := "running"
		if end%2 == 0 {
			key = "succeeded"
		}
		if !slices.Equal(samples, want) || !next.At.Equal(at) || next.Operation != fmt.Sprintf("%08d", (end+1)/2) || next.Key != key {
			t.Fatalf("page %d: %d samples, want %d, cursor %+v", page, len(samples), len(want), next)
		}
		switch page {
		case 0, 1:
			prune(1000)
		case 2:
			prune(1000)
			prune(840)
			prune(0)
			if err := held.Rollback(); err != nil {
				t.Fatal(err)
			}
		case 3:
			prune(257)
			prune(0)
		}
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		if got, retry, err := reader.OperationStepSamples(canceled, cursor, limit); !errors.Is(err, context.Canceled) || len(got) != 0 || retry != cursor {
			t.Fatal("failed read advanced cursor", err)
		}
		again, resumed, err := reader.OperationStepSamples(ctx, cursor, limit)
		if err != nil || !slices.Equal(again, samples) || resumed != next {
			t.Fatal("page changed after cleanup", page, err)
		}
		consumed, cursor = end, next
	}
	if got, end, err := reader.OperationStepSamples(ctx, cursor, 2048); err != nil || len(got) != 0 || end != cursor || consumed != 2*count {
		t.Fatal("incomplete or repeated tail", consumed, err)
	}
	var intact bool
	if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM operations)=$1
 AND (SELECT count(*) FROM operation_transitions)=2*$1
 AND (SELECT count(*) FROM expected_events)=4*$1
 AND NOT EXISTS (SELECT * FROM outbox_events EXCEPT SELECT * FROM expected_events)
 AND NOT EXISTS (SELECT * FROM expected_events EXCEPT SELECT * FROM outbox_events)`, count).Scan(&intact); err != nil || !intact {
		t.Fatal("changed retained evidence", err)
	}
}
