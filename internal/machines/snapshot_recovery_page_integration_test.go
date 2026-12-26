//go:build integration

package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestSnapshotRecoveryPage(t *testing.T) {
	s, db, ctx, _, _, p, backend := publicationRestoreFixture(t)
	active, _, err := s.RestorePublication(ctx, "operator", "project", p.ID, "active", backend)
	if err != nil {
		t.Fatal(err)
	}
	seedRestoreHistory(t, ctx, db, active.OperationID, 1024)
	legacy, err := s.SnapshotRecovery(ctx, "operator", "project", backend)
	if !errors.Is(err, ErrConflict) || !reflect.DeepEqual(legacy, SnapshotRecoveryView{}) {
		t.Fatal("legacy recovery returned partial history", err)
	}
	id := func(n int) string { return fmt.Sprintf("%032d", n) }
	read := func(before string, count int, next string) SnapshotRecoveryView {
		t.Helper()
		v, err := s.SnapshotRecoveryPage(ctx, "operator", "project", backend, before)
		if err != nil || len(v.Restores) != count || v.NextRestoreBefore != next {
			t.Fatal("unexpected restore window", before, len(v.Restores), v.NextRestoreBefore, err)
		}
		if len(v.Snapshots) != 1 || len(v.Publications) != 1 || v.Publications[0].Publication.ID != p.ID || v.Publications[0].RestoreReferences != 1 {
			t.Fatal("restore window changed the catalog or active holds")
		}
		return v
	}
	latest := read("", 1024, id(2))
	last := latest.Restores[1023]
	if last.OperationID != active.OperationID || !last.ReferenceHeld || last.StagingReservedMiB != PublicationStagingMiB || !last.Actions["abort"].Eligible {
		t.Fatal("pending restore missing from newest page", last)
	}
	older := read(latest.NextRestoreBefore, 1, "")
	history := read(active.OperationID, 1024, "")
	for i, item := range history.Restores {
		if item.OperationID != id(i+1) || item.ReferenceHeld || item.StagingReservedMiB != 0 || item.Actions["abort"].Eligible {
			t.Fatal("incorrect released restore", i, item)
		}
	}
	if !reflect.DeepEqual(append(older.Restores, latest.Restores[:1023]...), history.Restores) {
		t.Fatal("missing or repeated restore at the page boundary")
	}
	read(id(1), 0, "")
	for _, tc := range []struct {
		actor, project, before string
		want                   error
	}{
		{"operator", "project", "malformed", ErrInvalid},
		{"operator", "project", id(1025), ErrInvalid},
		{"foreign", "foreign-project", latest.NextRestoreBefore, ErrInvalid},
		{"foreign", "project", latest.NextRestoreBefore, ErrUnauthorized},
		{"viewer", "project", "malformed", ErrUnauthorized},
	} {
		got, err := s.SnapshotRecoveryPage(ctx, tc.actor, tc.project, backend, tc.before)
		if !errors.Is(err, tc.want) || !reflect.DeepEqual(got, SnapshotRecoveryView{}) {
			t.Fatal("unexpected cursor response", tc, err)
		}
	}

	// Corrupt the lookahead row. An inner join would turn an inconsistent
	// catalog into an apparently complete page with no continuation.
	for _, update := range []string{
		`UPDATE operations SET project_id=$1 WHERE id=$2`,
		`UPDATE machines SET project_id=$1 WHERE operation_id=$2`,
	} {
		if _, err := db.ExecContext(ctx, update, "foreign-project", id(1)); err != nil {
			t.Fatal(err)
		}
		got, err := s.SnapshotRecoveryPage(ctx, "operator", "project", backend, "")
		if !errors.Is(err, ErrConflict) || !reflect.DeepEqual(got, SnapshotRecoveryView{}) {
			t.Fatal("inconsistent history returned a page", update, err)
		}
		if _, err := db.ExecContext(ctx, update, "project", id(1)); err != nil {
			t.Fatal(err)
		}
	}
	// Both foreign keys can be valid within the project while the machine
	// belongs to a different original operation.
	result, err := db.ExecContext(ctx, `UPDATE publication_restore_references SET machine_id=(
 SELECT d.source_machine_id FROM disk_snapshots d JOIN snapshot_publications p ON p.snapshot_id=d.id WHERE p.id=$1)
 WHERE operation_id=$2`, p.ID, id(1))
	if err != nil {
		t.Fatal(err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		t.Fatal("wrong fixture row count", n, err)
	}
	for _, before := range []string{"", id(2)} {
		got, err := s.SnapshotRecoveryPage(ctx, "operator", "project", backend, before)
		if !errors.Is(err, ErrConflict) || !reflect.DeepEqual(got, SnapshotRecoveryView{}) {
			t.Fatal("unrelated machine accepted", before, err)
		}
	}

}

func seedRestoreHistory(t *testing.T, ctx context.Context, db *sql.DB, operation string, count int) {
	t.Helper()
	// Keep one real pending admission. Seed released history with equal
	// timestamps so that continuation must use the operation ID as well.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for i, query := range []string{
		`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status)
 SELECT lpad(n::text,32,'0'),project_id,action,'history-'||n,request_sha256,desired_state,'succeeded'
 FROM operations CROSS JOIN generate_series(1,$2::integer) n WHERE id=$1`,
		`INSERT INTO machines(id,project_id,template_id,operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state,current_operation_id)
 SELECT md5('machine-'||o.id),m.project_id,m.template_id,o.id,md5('assignment-'||o.id),m.node_id,m.node_generation_sha256,1,1,'running','running',o.id
 FROM machines m JOIN operations o ON o.project_id=m.project_id AND o.idempotency_key LIKE 'history-%'
 WHERE m.operation_id=$1`,
		`INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256)
 SELECT m.operation_id,m.id,m.node_id,m.assignment_id,1,1,m.node_generation_sha256
 FROM machines m JOIN operations o ON o.id=m.operation_id
 WHERE o.idempotency_key LIKE 'history-%' AND m.project_id=(SELECT project_id FROM operations WHERE id=$1)`,
		`INSERT INTO publication_restore_references(operation_id,publication_id,machine_id,node_id,project_id,issuer_user_id,staging_mib,created_at,released_at)
 SELECT m.operation_id,r.publication_id,m.id,m.node_id,m.project_id,r.issuer_user_id,r.staging_mib,timestamptz '2020-01-01 00:00:00+00',r.created_at
 FROM publication_restore_references r JOIN machines m ON m.project_id=r.project_id JOIN operations o ON o.id=m.operation_id
 WHERE r.operation_id=$1 AND o.idempotency_key LIKE 'history-%' ORDER BY m.operation_id`,
	} {
		args := []any{operation}
		if i == 0 {
			args = append(args, count)
		}
		result, err := tx.ExecContext(ctx, query, args...)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := result.RowsAffected(); err != nil || n != int64(count) {
			t.Fatal("incomplete restore history", n, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// Exercise the actual joined query with a cursor more than six pages into
// a timestamp tie. Check the reference scan, not unrelated join strategies.
func TestSnapshotRecoveryPagePlans(t *testing.T) {
	s, db, ctx, _, _, p, backend := publicationRestoreFixture(t)
	active, _, err := s.RestorePublication(ctx, "operator", "project", p.ID, "active", backend)
	if err != nil {
		t.Fatal(err)
	}
	seedRestoreHistory(t, ctx, db, active.OperationID, 8192)
	id := func(n int) string { return fmt.Sprintf("%032d", n) }
	page, err := s.SnapshotRecoveryPage(ctx, "operator", "project", backend, id(2049))
	if err != nil || len(page.Restores) != 1024 || page.Restores[0].OperationID != id(1025) ||
		page.Restores[1023].OperationID != id(2048) || page.NextRestoreBefore != id(1025) {
		t.Fatal("deep restore window split the timestamp tie incorrectly", err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	exec := func(query string) {
		t.Helper()
		if _, err := tx.ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	exec("ANALYZE publication_restore_references, machines, operations")
	var size int64
	if err := tx.QueryRowContext(ctx, "SELECT pg_relation_size('publication_restore_history')").Scan(&size); err != nil {
		t.Fatal(err)
	}
	t.Logf("restore references=8193 history index bytes=%d", size)
	exec("PREPARE latest_history(text) AS " + restoreHistorySQL(false))
	exec("PREPARE older_history(text,timestamptz,text) AS " + restoreHistorySQL(true))
	for _, mode := range []string{"auto", "force_generic_plan"} {
		exec("SET LOCAL plan_cache_mode = " + mode)
		for _, tc := range []struct {
			statement string
			older     bool
		}{
			{"latest_history('project')", false},
			{"older_history('project','2020-01-01 00:00:00+00','" + id(2049) + "')", true},
		} {
			var raw []byte
			if err := tx.QueryRowContext(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) EXECUTE "+tc.statement).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			type plan struct {
				Index     string `json:"Index Name"`
				Condition string `json:"Index Cond"`
				Rows      int64  `json:"Actual Rows"`
				Loops     int64  `json:"Actual Loops"`
				Filtered  int64  `json:"Rows Removed by Filter"`
				Hits      int64  `json:"Shared Hit Blocks"`
				Reads     int64  `json:"Shared Read Blocks"`
				Plans     []plan
			}
			var result []struct{ Plan plan }
			if err := json.Unmarshal(raw, &result); err != nil || len(result) != 1 {
				t.Fatal("invalid restore plan", err)
			}
			var scan *plan
			var visit func(*plan)
			visit = func(node *plan) {
				if node.Index == "publication_restore_history" {
					scan = node
				}
				for i := range node.Plans {
					visit(&node.Plans[i])
				}
			}
			root := &result[0].Plan
			visit(root)
			if scan == nil {
				t.Fatalf("restore history index unused (mode=%s older=%t)", mode, tc.older)
			}
			t.Logf("mode=%s older=%t rows=%d loops=%d filtered=%d scan blocks=%d total blocks=%d condition=%s", mode, tc.older, scan.Rows, scan.Loops, scan.Filtered, scan.Hits+scan.Reads, root.Hits+root.Reads, scan.Condition)
			if root.Rows != 1025 || scan.Rows != 1025 || scan.Loops != 1 || scan.Filtered != 0 || !strings.Contains(scan.Condition, "project_id") {
				t.Fatal("restore history scan exceeded its window")
			}
			if tc.older && (!strings.Contains(scan.Condition, "created_at") || !strings.Contains(scan.Condition, "operation_id") || !strings.Contains(scan.Condition, " < ")) {
				t.Fatal("missing tuple bound on restore history index")
			}
		}
	}
	exec("DEALLOCATE latest_history")
	exec("DEALLOCATE older_history")
}
