//go:build integration

package machines

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

// A scratch pass keeps one database cutoff and seeks past the last examined
// (age,id) on this surface. An all-held page is progress, not end of input.
// Start a new sweep at the beginning to pick up releases behind the cursor.
type transferPruneCursor struct {
	age time.Time
	id  string
}

type transferPrunePage struct {
	next        transferPruneCursor
	examined    int
	project, id string
}

// Bound the candidate set before consulting the scratch holds. Select at
// most one eligible record per transaction to isolate a hold that races
// selection. The database may still scan or sort more underlying rows.
func selectTransferPrune(t *testing.T, f *retentionFixture, v sessionSurface, cutoff time.Time, after transferPruneCursor, budget int) transferPrunePage {
	t.Helper()
	order, ok := strings.CutSuffix(v.order, ",id")
	if !ok || budget < 1 || budget > 1024 {
		t.Fatal("invalid fixture order or budget")
	}
	rows, err := f.db.QueryContext(f.ctx, `
 WITH page AS MATERIALIZED (
  SELECT project_id,machine_id,id,`+order+` AS age FROM `+v.table+`
  WHERE (`+v.prunable+`) AND ($2::text='' OR (`+v.order+`) > ($3,$2))
  ORDER BY `+v.order+` LIMIT $4
 )
 SELECT age,id,project_id,EXISTS(SELECT FROM test_transfer_hold h WHERE h.machine_id=page.machine_id)
 FROM page ORDER BY age,id`, cutoff, after.id, after.age, budget)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	page := transferPrunePage{next: after}
	for rows.Next() {
		var held bool
		var project string
		if err := rows.Scan(&page.next.age, &page.next.id, &project, &held); err != nil {
			t.Fatal(err)
		}
		page.examined++
		if !held {
			page.project, page.id = project, page.next.id
			break
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return page
}

func TestTransferFencePruneSelection(t *testing.T) {
	for _, surface := range retentionSurfaces {
		t.Run(surface.table, func(t *testing.T) {
			f := transferEventFixture(t)
			if err := f.s.SetSessionRecordRetention(48 * time.Hour); err != nil {
				t.Fatal(err)
			}
			var v sessionSurface
			for _, candidate := range sessionSurfaces {
				if candidate.table == surface.table {
					v = candidate
				}
			}
			if v.name != surface.name {
				t.Fatal("unknown retention surface")
			}
			makeEnded := func(machine, key, age string) string {
				t.Helper()
				id, err := surface.create(f, f.p, machine, key)
				if err != nil {
					t.Fatal(err)
				}
				addRetentionChildren(t, f, v.name, id)
				if err = surface.end(f, f.p, machine, id); err != nil {
					t.Fatal(err)
				}
				if f.exec(t, surface.age, id, age) != 1 {
					t.Fatal("record not aged")
				}
				return id
			}
			source, other := f.first.MachineID, f.second.MachineID
			held := []string{makeEnded(source, "oldest", "120 hours"), makeEnded(source, "older", "120 hours"), makeEnded(source, "old", "120 hours")}
			// Tie the ordering timestamp across a page boundary.
			col, tie := "expires_at", "min(expires_at)"
			if v.name == "file_transfer" {
				col, tie = "ended_at", "max(ended_at)"
			}
			if f.exec(t, "UPDATE "+v.table+" SET "+col+"=(SELECT "+tie+" FROM "+v.table+" WHERE machine_id=$1) WHERE machine_id=$1", source) != int64(len(held)) {
				t.Fatal("failed to tie held records")
			}
			slices.Sort(held)
			first := makeEnded(other, "first", "84 hours")
			second := makeEnded(other, "second", "72 hours")
			if v.name == "file_transfer" && f.exec(t, "UPDATE file_transfers SET ended_at=NULL WHERE id=$1", second) != 1 {
				t.Fatal("missing legacy transfer")
			}
			recent := makeEnded(other, "recent", "24 hours")
			if f.exec(t, `INSERT INTO test_transfer_hold VALUES ($1)`, source) != 1 {
				t.Fatal("hold missing")
			}
			var cutoff time.Time
			if err := f.db.QueryRowContext(f.ctx, `SELECT clock_timestamp()-interval '48 hours'`).Scan(&cutoff); err != nil {
				t.Fatal(err)
			}
			probe := func(after transferPruneCursor, examined int, want string) transferPrunePage {
				t.Helper()
				page := selectTransferPrune(t, f, v, cutoff, after, 2)
				if page.examined != examined || page.id != want || (examined != 0 && page.next == after) {
					t.Fatalf("unexpected page %+v, want %d examined and %q", page, examined, want)
				}
				return page
			}
			prune := func(page transferPrunePage) (int, error) {
				t.Helper()
				if page.id == "" || page.project != execProject {
					t.Fatal("invalid candidate")
				}
				raw, err := json.Marshal([]string{page.id})
				if err != nil {
					t.Fatal(err)
				}
				return f.s.pruneSessionBatch(f.ctx, v, page.project, string(raw), cutoff)
			}
			apply := func(page transferPrunePage, want int) {
				t.Helper()
				if n, err := prune(page); err != nil || n != want {
					t.Fatal("unexpected prune result", n, err)
				}
				if f.count(t, `SELECT count(*) FROM session_record_tombstones WHERE id=$1 AND surface=$2`, page.id, v.name) != 1 || retentionChildren(t, f, v.name, page.id) != 0 {
					t.Fatal("incomplete maintenance")
				}
			}
			// Existing oldest-first selection gets stuck on this same held prefix.
			for range 2 {
				n, err := f.s.pruneSessionSurface(f.ctx, v, 2)
				checkTransferRefusal(t, err)
				if n != 0 {
					t.Fatal("partial prune")
				}
			}
			start := transferPruneCursor{}
			prefix := probe(start, 2, "")
			if prefix.next.id != held[1] {
				t.Fatal("failed to advance across held prefix")
			}
			candidate := probe(prefix.next, 2, first)
			// A hold arriving after discovery must still be checked in the delete
			// transaction. Keep the prior cursor until the result is known.
			children := retentionChildren(t, f, v.name, first)
			f.exec(t, `INSERT INTO test_transfer_hold VALUES($1)`, other)
			n, err := prune(candidate)
			checkTransferRefusal(t, err)
			if n != 0 || retentionChildren(t, f, v.name, first) != children || f.count(t, `SELECT count(*) FROM session_record_tombstones`) != 0 {
				t.Fatal("stale selection changed state")
			}
			if f.exec(t, `DELETE FROM test_transfer_hold WHERE machine_id=$1`, other) != 1 {
				t.Fatal("release missing")
			}
			retry := probe(prefix.next, 2, first)
			apply(retry, 1)
			apply(candidate, 0) // response lost after commit
			later := probe(retry.next, 1, second)
			apply(later, 1)
			probe(later.next, 0, "")
			if f.count(t, `SELECT count(*) FROM `+v.table+` WHERE machine_id=$1`, source) != 3 || f.count(t, `SELECT count(*) FROM session_record_tombstones`) != 2 {
				t.Fatal("wrong held or pruned count")
			}
			// Release behind the cursor. A new sweep must reconsider every held
			// record, preserving order and leaving the recent record untouched.
			if f.exec(t, `DELETE FROM test_transfer_hold WHERE machine_id=$1`, source) != 1 {
				t.Fatal("release missing")
			}
			cursor := start
			for _, id := range held {
				page := probe(cursor, 1, id)
				apply(page, 1)
				cursor = page.next
			}
			probe(cursor, 0, "")
			probe(start, 0, "")
			if f.count(t, `SELECT count(*) FROM session_record_tombstones`) != 5 || f.count(t, `SELECT count(*) FROM `+v.table+` WHERE id=$1`, recent) != 1 {
				t.Fatal("wrong final retention set")
			}
		})
	}
}
