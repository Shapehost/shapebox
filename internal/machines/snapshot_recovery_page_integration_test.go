//go:build integration

package machines

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
)

func TestSnapshotRecoveryPage(t *testing.T) {
	s, db, ctx, _, _, p, backend := publicationRestoreFixture(t)
	active, _, err := s.RestorePublication(ctx, "operator", "project", p.ID, "active", backend)
	if err != nil {
		t.Fatal(err)
	}
	// Keep one real pending admission. Seed released history with equal
	// timestamps so that continuation must use the operation ID as well.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, query := range []string{
		`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status)
 SELECT lpad(n::text,32,'0'),project_id,action,'history-'||n,request_sha256,desired_state,'succeeded'
 FROM operations CROSS JOIN generate_series(1,1024) n WHERE id=$1`,
		`INSERT INTO machines(id,project_id,template_id,operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state,current_operation_id)
 SELECT md5('machine-'||o.id),m.project_id,m.template_id,o.id,md5('assignment-'||o.id),m.node_id,m.node_generation_sha256,1,1,'running','running',o.id
 FROM machines m JOIN operations o ON o.project_id=m.project_id AND o.idempotency_key LIKE 'history-%'
 WHERE m.operation_id=$1`,
		`INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256)
 SELECT m.operation_id,m.id,m.node_id,m.assignment_id,1,1,m.node_generation_sha256
 FROM machines m JOIN operations o ON o.id=m.operation_id
 WHERE o.idempotency_key LIKE 'history-%' AND m.project_id=(SELECT project_id FROM operations WHERE id=$1)`,
		`INSERT INTO publication_restore_references(operation_id,publication_id,machine_id,node_id,project_id,issuer_user_id,staging_mib,created_at,released_at)
 SELECT m.operation_id,r.publication_id,m.id,m.node_id,m.project_id,r.issuer_user_id,r.staging_mib,r.created_at-interval '1 day',r.created_at
 FROM publication_restore_references r JOIN machines m ON m.project_id=r.project_id JOIN operations o ON o.id=m.operation_id
 WHERE r.operation_id=$1 AND o.idempotency_key LIKE 'history-%'`,
	} {
		result, err := tx.ExecContext(ctx, query, active.OperationID)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := result.RowsAffected(); err != nil || n != 1024 {
			t.Fatal("incomplete restore history", n, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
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
}
