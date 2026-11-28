//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// OPS-12 F7 (docs/design/outbox-retention.md): loadCommand reads only the
// revision-0 operation.requested row. Runtime and transition rows of the same
// operation, whatever their payload, never stand in for it, and pruning
// runtime rows (O3) leaves delivery unchanged. Without the revision-0 row
// delivery refuses: that row is load-bearing (C2).
func TestLoadCommandReadsOnlyTheRevisionZeroRequestedRow(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	template := admissionTemplate(t, s, ctx, policy)
	cert := deliveryCert(t, db, ctx, "node-a")
	m, _, e := s.Create(ctx, "operator", "project", strings.Repeat("7", 32), template.ID)
	if e != nil {
		t.Fatal(e)
	}
	original, e := s.NextCommand(ctx, cert)
	if e != nil || original == nil || original.OperationID != m.OperationID {
		t.Fatal(original, e)
	}
	// A decodable command for the same node and operation that differs from
	// the original, stored under every other event type.
	forged := *original
	forged.ReservedVCPUs++
	raw, e := json.Marshal(forged)
	if e != nil {
		t.Fatal(e)
	}
	for i, kind := range []string{"machine.runtime_observed", "operation.transitioned", "machine.runtime_observed"} {
		if _, e = db.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload) VALUES($1,$2,$3,$4,$5)`, fmt.Sprintf("forged-%d", i), m.OperationID, kind, 100+i, string(raw)); e != nil {
			t.Fatal(e)
		}
	}
	load := func() (Command, error) {
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		return loadCommand(ctx, tx, "node-a", m.OperationID)
	}
	if c, e := load(); e != nil || c.SHA256() != original.SHA256() {
		t.Fatal("loadCommand read another row", c, e)
	}
	if next, e := s.NextCommand(ctx, cert); e != nil || next == nil || next.SHA256() != original.SHA256() {
		t.Fatal("delivery read another row", next, e)
	}
	// O3 prunes runtime rows only; delivery is unchanged.
	if _, e = db.ExecContext(ctx, `DELETE FROM outbox_events WHERE operation_id=$1 AND event_type='machine.runtime_observed'`, m.OperationID); e != nil {
		t.Fatal(e)
	}
	if next, e := s.NextCommand(ctx, cert); e != nil || next == nil || next.SHA256() != original.SHA256() {
		t.Fatal("delivery changed after a runtime prune", next, e)
	}
	// The revision-0 row is the command store: without it delivery refuses,
	// even though a transitioned row with a valid command remains.
	if _, e = db.ExecContext(ctx, `DELETE FROM outbox_events WHERE operation_id=$1 AND event_type='operation.requested'`, m.OperationID); e != nil {
		t.Fatal(e)
	}
	if c, e := load(); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("loadCommand without the requested row", c, e)
	}
	if next, e := s.NextCommand(ctx, cert); !errors.Is(e, ErrUnauthorized) || next != nil {
		t.Fatal("delivery without the requested row", next, e)
	}
}

// OPS-12 O1: the table sizes come from the catalog. The row count is the
// planner estimate, which an insert does not move until the next ANALYZE, so
// the snapshot never counts rows.
func TestObservabilityTableSizesFromCatalog(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	sizes := func() map[string]TableSize {
		t.Helper()
		got, e := s.ObservabilitySnapshot(ctx)
		if e != nil {
			t.Fatal(e)
		}
		if len(got.Tables) != len(RetentionTables) {
			t.Fatalf("tables %+v", got.Tables)
		}
		out := map[string]TableSize{}
		for i, tb := range got.Tables {
			if tb.Table != RetentionTables[i] {
				t.Fatalf("table %d is %q, want %q", i, tb.Table, RetentionTables[i])
			}
			out[tb.Table] = tb
		}
		return out
	}
	before := sizes()
	for _, name := range RetentionTables {
		tb := before[name]
		// Empty tables still have their primary key index page.
		if tb.Bytes <= 0 || tb.RowsEstimated != nil || tb.StatsAgeSeconds != nil {
			t.Fatalf("%s before analyze: bytes %d rows %v age %v", name, tb.Bytes, tb.RowsEstimated, tb.StatsAgeSeconds)
		}
	}
	template := admissionTemplate(t, s, ctx, policy)
	m, _, e := s.Create(ctx, "operator", "project", strings.Repeat("8", 32), template.ID)
	if e != nil {
		t.Fatal(e)
	}
	payload := `{"pad":"` + strings.Repeat("x", 2000) + `"}`
	if _, e = db.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload) SELECT 'rt-'||g,$1,'machine.runtime_observed',g,$2::jsonb FROM generate_series(1,300) g`, m.OperationID, payload); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO machine_runtime_observations(operation_id,report_key,machine_id,node_id,request_sha256,report,receipt) SELECT $1,md5(g::text),$2,'node-a',decode(repeat('a',64),'hex'),$3::jsonb,'{}' FROM generate_series(1,200) g`, m.OperationID, m.ID, payload); e != nil {
		t.Fatal(e)
	}
	var outboxRows, observationRows float64
	if e = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM outbox_events),(SELECT count(*) FROM machine_runtime_observations)`).Scan(&outboxRows, &observationRows); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `ANALYZE outbox_events, machine_runtime_observations`); e != nil {
		t.Fatal(e)
	}
	after := sizes()
	// The size includes indexes and TOAST, not only the heap.
	for _, name := range RetentionTables {
		var total, heap int64
		if e = db.QueryRowContext(ctx, `SELECT pg_total_relation_size(to_regclass($1)),pg_relation_size(to_regclass($1))`, name).Scan(&total, &heap); e != nil {
			t.Fatal(e)
		}
		if after[name].Bytes != total || total <= heap {
			t.Fatalf("%s: bytes %d, total %d, heap %d", name, after[name].Bytes, total, heap)
		}
	}
	for name, want := range map[string]float64{"outbox_events": outboxRows, "machine_runtime_observations": observationRows} {
		tb := after[name]
		if tb.Bytes <= before[name].Bytes || tb.RowsEstimated == nil || *tb.RowsEstimated != want || tb.StatsAgeSeconds == nil || *tb.StatsAgeSeconds < 0 || *tb.StatsAgeSeconds > 60 {
			t.Fatalf("%s after analyze: bytes %d (before %d) rows %v want %v age %v", name, tb.Bytes, before[name].Bytes, tb.RowsEstimated, want, tb.StatsAgeSeconds)
		}
	}
	// Below the autoanalyze threshold: the estimate stays where ANALYZE left it.
	if _, e = db.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload) SELECT 'late-'||g,$1,'machine.runtime_observed',1000+g,'{}' FROM generate_series(1,10) g`, m.OperationID); e != nil {
		t.Fatal(e)
	}
	if tb := sizes()["outbox_events"]; tb.RowsEstimated == nil || *tb.RowsEstimated != outboxRows {
		t.Fatalf("rows estimate moved without ANALYZE: %v, analyzed %v", tb.RowsEstimated, outboxRows)
	}
}
