//go:build integration

package machines

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Exercise the joined sampler itself with a caught-up cursor and a burst
// of transitions still inside the settle window.
func TestStepSamplesSkipUnsettledBurst(t *testing.T) {
	s, db, ctx, _ := admissionFixture(t)
	exec := func(q string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status,revision,created_at)
 SELECT lpad(i::text,32,'0'),'project','machine.create',i::text,decode(repeat('00',32),'hex'),'{}','succeeded',2,'2025-01-01 00:00:00+00'
 FROM generate_series(1,32768) i`)
	// Place the last 8,192 rows in the future so even a slow test host
	// cannot accidentally age them past the ten-second cutoff.
	exec(`INSERT INTO operation_transitions(operation_id,transition_key,request_sha256,expected_revision,resulting_revision,target_status,created_at)
 SELECT id,step,request_sha256,rev-1,rev,step,
 CASE WHEN id::integer<=28672 THEN '2025-01-02 00:00:00+00'::timestamptz ELSE statement_timestamp()+interval '1 hour' END
 FROM operations CROSS JOIN (VALUES('running',1),('succeeded',2)) t(step,rev)`)
	exec("ANALYZE operations; ANALYZE operation_transitions")
	id := func(i int) string { return fmt.Sprintf("%032d", i) }
	cursor := StepCursor{At: time.Date(2025, 1, 2, 0, 0, 0, 0, time.UTC), Operation: id(28672), Key: "succeeded"}
	var raw []byte
	if err := db.QueryRowContext(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+operationStepSamplesSQL, cursor.At, cursor.Operation, cursor.Key, StepSettle.Seconds(), 2048).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	type plan struct {
		Alias     string
		Index     string `json:"Index Name"`
		Condition string `json:"Index Cond"`
		Filtered  int    `json:"Rows Removed by Filter"`
		Hits      int    `json:"Shared Hit Blocks"`
		Reads     int    `json:"Shared Read Blocks"`
		Plans     []plan
	}
	var result []struct{ Plan plan }
	if err := json.Unmarshal(raw, &result); err != nil || len(result) != 1 {
		t.Fatal(err)
	}
	bounded := false
	var visit func(plan)
	visit = func(p plan) {
		if p.Index == "operation_transitions_created" && strings.Contains(p.Condition, " <= ") && strings.Contains(p.Condition, " > ") {
			bounded = true
		}
		if p.Alias == "t" {
			t.Logf("transition scan: index=%s removed=%d blocks=%d condition=%s", p.Index, p.Filtered, p.Hits+p.Reads, p.Condition)
			if p.Filtered != 0 {
				t.Error("sampler scanned unsettled rows beyond the cursor")
			}
		}
		for _, child := range p.Plans {
			visit(child)
		}
	}
	visit(result[0].Plan)
	if !bounded {
		t.Error("cursor index lacks a lower or upper bound")
	}
	// Read a final eligible operation at the same timestamp as its peers.
	// The queue and execute rows must survive the join with the predecessor.
	before := cursor
	before.Operation = id(28671)
	got, end, err := s.OperationStepSamples(ctx, before, 2048)
	if err != nil || len(got) != 3 || got[0].Step != "queue" || got[1].Step != "execute" || got[2].Step != "total" || end.Key != cursor.Key || end.Operation != cursor.Operation || !end.At.Equal(cursor.At) {
		t.Fatalf("last settled operation: samples=%+v cursor=%+v err=%v", got, end, err)
	}
	samples, next, err := s.OperationStepSamples(ctx, cursor, 2048)
	if err != nil || len(samples) != 0 || next != cursor {
		t.Fatal("unsettled transitions consumed", len(samples), next, err)
	}

	counts, err := s.ObservabilitySnapshot(ctx)
	if err != nil || len(counts.Operations) != 1 || counts.Operations[0] != (OperationCount{Type: "machine.create", Status: "succeeded", Count: 32768}) {
		t.Fatal("operation history count", counts.Operations, err)
	}
	recent, err := s.RecentOperations(ctx, 20)
	if err != nil || len(recent) != 20 {
		t.Fatal("recent operations", len(recent), err)
	}
	for i, op := range recent {
		if op.ID != id(32768-i) {
			t.Fatal("unstable operation order", i, op.ID)
		}
	}
	var transitions int
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM operation_transitions").Scan(&transitions); err != nil || transitions != 65536 {
		t.Fatal("transition history", transitions, err)
	}
}
