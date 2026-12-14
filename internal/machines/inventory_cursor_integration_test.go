//go:build integration

package machines

import (
	"fmt"
	"testing"
)

// Deleting the machine that supplied next_after must not invalidate an
// active cursor. A historical scan can see only moves ahead of its cursor.
func TestInventoryCursorsAcrossDeleteSettlement(t *testing.T) {
	s, db, ctx, cert, first, template := execStoreFixture(t)
	commands := map[string]Command{first.MachineID: first}
	for i := 1; i < 6; i++ {
		c := execStoreMachine(t, s, ctx, cert, template, fmt.Sprintf("cursor-%d", i))
		commands[c.MachineID] = c
	}
	// Number actual machine IDs in database order, independently of ListPage.
	var ids []string
	rows, err := db.QueryContext(ctx, `SELECT id FROM machines WHERE project_id=$1 ORDER BY id`, execProject)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil || len(ids) != 6 {
		t.Fatal("inventory seed", len(ids), err)
	}
	pending := func(index int) func() {
		t.Helper()
		c := commands[ids[index]]
		stop := observeTeardownStop(t, ctx, s, db, cert, c)
		d, replayed, err := s.Delete(ctx, "operator", execProject, c.MachineID, fmt.Sprintf("delete-%d", index))
		if err != nil || replayed {
			t.Fatal("delete", index, err)
		}
		receipt := deleteReceipt(c, d, stop)
		return func() {
			t.Helper()
			if done, replayed, err := s.CompleteDelete(ctx, cert, receipt); err != nil || replayed || !done.ResourcesReleased {
				t.Fatal("complete", index, err)
			}
		}
	}
	pending(1)()
	pending(4)()
	moveCursor, moveUnread := pending(0), pending(2)
	page := func(view, after string, limit int, want ...int) InventoryPage {
		t.Helper()
		got, err := s.ListPage(ctx, "viewer", execProject, InventoryQuery{View: view, After: after, Limit: limit})
		if err != nil || len(got.Machines) != len(want) {
			t.Fatal(view, "page size", len(got.Machines), err)
		}
		for i, index := range want {
			m := got.Machines[i]
			if m.ID != ids[index] || m.ProjectID != execProject || (view != "all" && (m.ObservedState == "deleted") != (view == "history")) {
				t.Fatal(view, "unexpected machine at", i)
			}
		}
		return got
	}
	active := page("active", "", 1, 0)
	history := page("history", "", 1, 1)
	if active.NextAfter != ids[0] || history.NextAfter != ids[1] {
		t.Fatal("wrong initial cursors")
	}
	if active.Machines[0].DesiredState != "deleted" || active.Machines[0].ObservedState != "stopped" {
		t.Fatal("pending cleanup hidden")
	}
	page("active", active.NextAfter, 1, 2)
	moveCursor()
	moveUnread()
	s = NewStore(db)
	tail := page("active", active.NextAfter, 1, 3)
	if tail.NextAfter != ids[3] || page("active", tail.NextAfter, 1, 5).NextAfter != "" {
		t.Fatal("active continuation")
	}
	if page("history", history.NextAfter, 2, 2, 4).NextAfter != "" {
		t.Fatal("history continuation")
	}
	for _, index := range []int{0, 2} {
		exact, err := s.ListPage(ctx, "viewer", execProject, InventoryQuery{View: "all", ID: ids[index], Limit: 1})
		if err != nil || len(exact.Machines) != 1 || exact.Machines[0].ObservedState != "deleted" || exact.Machines[0].ID != ids[index] {
			t.Fatal("moved machine lookup", index, err)
		}
	}
	page("active", "", 6, 3, 5)
	page("history", "", 6, 0, 1, 2, 4)
	page("all", "", 6, 0, 1, 2, 3, 4, 5)
}
