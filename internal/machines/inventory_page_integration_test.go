//go:build integration

package machines

import (
	"errors"
	"testing"
)

func TestInventoryPagesKeepActiveMachinesReachable(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	if _, _, err := s.ObserveRuntime(ctx, cert, runtimeReport(c, "running", true)); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, stmt := range []string{
		`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state)
   SELECT 'op-'||i,'project','machine.create','hist-'||i,decode(repeat('00',32),'hex'),'{}'
   FROM generate_series(1,1001) i`,
		`INSERT INTO machines(id,project_id,template_id,operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state,current_operation_id)
   SELECT 'hist-'||i,project_id,template_id,'op-'||i,'as-'||i,node_id,node_generation_sha256,1,1,'deleted','deleted','op-'||i
   FROM machines CROSS JOIN generate_series(1,1001) i`,
		`INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256)
   SELECT operation_id,id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256 FROM machines WHERE id LIKE 'hist-%'`,
	} {
		if _, err = tx.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	q := InventoryQuery{View: "active", Limit: 100}
	page, err := s.ListPage(ctx, "viewer", "project", q)
	if err != nil || len(page.Machines) != 1 || page.Machines[0].ID != c.MachineID || page.NextAfter != "" {
		t.Fatal(len(page.Machines), page.NextAfter, err)
	}
	// A deletion request alone must not move a live machine to history.
	if _, err = db.ExecContext(ctx, `UPDATE machines SET desired_state='deleted' WHERE id=$1`, c.MachineID); err != nil {
		t.Fatal(err)
	}
	page, err = s.ListPage(ctx, "viewer", "project", q)
	if err != nil || len(page.Machines) != 1 || page.Machines[0].ObservedState != "running" {
		t.Fatal(len(page.Machines), err)
	}
	page, err = s.ListPage(ctx, "viewer", "project", InventoryQuery{View: "all", Limit: 1, ID: "hist-99"})
	if err != nil || len(page.Machines) != 1 || page.Machines[0].ID != "hist-99" || page.NextAfter != "" {
		t.Fatal(len(page.Machines), page.NextAfter, err)
	}
	q = InventoryQuery{View: "history", Limit: 1000}
	page, err = s.ListPage(ctx, "viewer", "project", q)
	if err != nil || len(page.Machines) != 1000 || page.NextAfter != page.Machines[999].ID {
		t.Fatal(len(page.Machines), page.NextAfter, err)
	}
	q.After = page.NextAfter
	if _, err := s.ListPage(ctx, "foreign", "project", q); !errors.Is(err, ErrUnauthorized) {
		t.Fatal(err)
	}
	page, err = s.ListPage(ctx, "viewer", "project", q)
	if err != nil || len(page.Machines) != 1 || page.NextAfter != "" || page.Machines[0].ID <= q.After {
		t.Fatal(len(page.Machines), page.NextAfter, err)
	}
	all, err := s.List(ctx, "viewer", "project")
	if err != nil || len(all) != 1002 {
		t.Fatal(len(all), err)
	}
}
