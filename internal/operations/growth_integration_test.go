//go:build integration

package operations

import (
	"encoding/json"
	"strings"
	"testing"
)

// Use ordinary planner settings and shared timestamps. Migration 0080's
// structural checks separately cover exact definitions and prebuilt indexes.
func TestSeededOperationHistoryPlans(t *testing.T) {
	db, ctx := database(t)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	exec := func(q string) {
		t.Helper()
		if _, err := tx.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status,revision,created_at)
 SELECT lpad(i::text,8,'0'),'project','machine.create',i::text,decode(repeat('00',32),'hex'),'{}','succeeded',2,'2025-01-01'
 FROM generate_series(1,8192) i`)
	exec(`INSERT INTO operation_transitions(operation_id,transition_key,request_sha256,expected_revision,resulting_revision,target_status,created_at)
 SELECT id,step,request_sha256,rev-1,rev,step,'2025-01-02'
 FROM operations CROSS JOIN (VALUES('running',1),('succeeded',2)) t(step,rev)`)
	exec(`INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload,created_at)
 SELECT id||'-'||rev,id,'machine.runtime_observed',rev,'{}',created_at + ((id::integer - 1)/16 + rev)*interval '1 second'
 FROM operations CROSS JOIN generate_series(1,2) rev`)
	exec("ANALYZE operations; ANALYZE operation_transitions; ANALYZE outbox_events")
	// Record physical storage for the seeded data and indexes, independent
	// of whether this PostgreSQL version chooses an index for full counts.
	sizes := func() {
		t.Helper()
		rows, err := tx.QueryContext(ctx, `SELECT relname,pg_relation_size(oid),reltuples::bigint FROM pg_class
 WHERE relnamespace=current_schema()::regnamespace AND relname IN
 ('operations','operation_transitions','outbox_events','operations_action_status','operations_created','operation_transitions_created','outbox_runtime_age')
 ORDER BY relname`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			var size, count int64
			if err := rows.Scan(&name, &size, &count); err != nil {
				t.Fatal(err)
			}
			if size <= 0 || count <= 0 {
				t.Fatal("empty relation", name)
			}
			t.Logf("%s rows=%d bytes=%d", name, count, size)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
	}
	explain := func(label, query string, args ...any) string {
		t.Helper()
		var raw []byte
		if err := tx.QueryRowContext(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args...).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var result []struct {
			Plan struct {
				Type  string  `json:"Node Type"`
				Cost  float64 `json:"Total Cost"`
				Hits  int64   `json:"Shared Hit Blocks"`
				Reads int64   `json:"Shared Read Blocks"`
				Rows  int64   `json:"Actual Rows"`
			}
		}
		if err := json.Unmarshal(raw, &result); err != nil || len(result) != 1 {
			t.Fatal("bad plan", err)
		}
		p := result[0].Plan
		t.Logf("%s %s cost=%.2f blocks=%d rows=%d", label, p.Type, p.Cost, p.Hits+p.Reads, p.Rows)
		return string(raw)
	}
	const recent = `SELECT id,action,status,revision,created_at FROM operations ORDER BY created_at DESC,id DESC LIMIT 20`
	const cursor = `SELECT created_at,operation_id,transition_key FROM operation_transitions
 WHERE (created_at,operation_id,transition_key)>('2025-01-02'::timestamptz,'00008180','running')
 ORDER BY created_at,operation_id,transition_key LIMIT 16`
	const counts = `SELECT action,status,count(*) FROM operations GROUP BY action,status LIMIT 4096`
	// A rollback to a savepoint restores all three indexes. Never roll back
	// migration history or delete commands and transition receipts.
	exec("SAVEPOINT baseline")
	exec("DROP INDEX operations_created, operations_action_status, operation_transitions_created")
	explain("before recent", recent)
	explain("before cursor", cursor)
	explain("before counts", counts)
	exec("ROLLBACK TO baseline")
	if !strings.Contains(explain("after recent", recent), "operations_created") || !strings.Contains(explain("after cursor", cursor), "operation_transitions_created") {
		t.Fatal("ordered history queries did not use migration 0080 indexes")
	}
	explain("after counts", counts)
	var keys string
	if err := tx.QueryRowContext(ctx, `SELECT string_agg(operation_id||'/'||transition_key,',' ORDER BY created_at,operation_id,transition_key) FROM (`+cursor+`) page WHERE operation_id<='00008181'`).Scan(&keys); err != nil || keys != "00008180/succeeded,00008181/running,00008181/succeeded" {
		t.Fatal("unstable cursor ties", keys, err)
	}

	// EXPLAIN ANALYZE executes DELETE, but its root Actual Rows counts
	// returned tuples, not deletions. Compare the survivors of each trial
	// with the seed independently of the query. Only revision 1 is eligible.
	// With 16 operations per second the 100th row splits a timestamp tie.
	exec(`CREATE TEMP TABLE expected_survivors ON COMMIT DROP AS
 SELECT * FROM outbox_events WHERE operation_revision=2 OR operation_id::int>100`)
	trial := func(label string) {
		t.Helper()
		plan := explain(label, pruneRuntimeSQL, 3600, 100)
		var remaining int
		var same bool
		if err := tx.QueryRowContext(ctx, `SELECT count(*),
 NOT EXISTS (SELECT * FROM outbox_events EXCEPT SELECT * FROM expected_survivors)
 AND NOT EXISTS (SELECT * FROM expected_survivors EXCEPT SELECT * FROM outbox_events)
 FROM outbox_events`).Scan(&remaining, &same); err != nil || remaining != 16384-100 || !same {
			t.Fatalf("%s: %d survivors, exact match=%t, err=%v", label, remaining, same, err)
		}
		t.Logf("%s: 100 deletions, %d verified survivors, age index used=%t", label, remaining, strings.Contains(plan, "outbox_runtime_age"))
		exec("ROLLBACK TO retention")
	}
	// Restore both the seed and the temporarily removed index after each trial.
	exec("SAVEPOINT retention")
	exec("DROP INDEX outbox_runtime_age")
	trial("before runtime index")
	sizes()
	trial("after runtime index")
	var intact bool
	if err := tx.QueryRowContext(ctx, `SELECT to_regclass('outbox_runtime_age') IS NOT NULL AND (SELECT count(*) FROM operations)=8192
 AND (SELECT count(*) FROM operation_transitions)=16384 AND (SELECT count(*) FROM outbox_events)=16384`).Scan(&intact); err != nil || !intact {
		t.Fatal("evidence changed", err)
	}
}
