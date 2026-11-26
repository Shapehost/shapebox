//go:build integration

package machines

import (
	"testing"
)

// SEC-08: a revoked route keeps its host. A later route (another request key,
// as a buggy or colliding caller would present it) cannot claim the host, so
// a released preview hostname never routes to a different route, machine or
// project.
func TestSEC08RevokedPreviewHostIsNeverReissued(t *testing.T) {
	s, db, ctx, _, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	host := "reserved.preview.test"
	r, _, e := s.CreatePreview(ctx, p, execProject, start.MachineID, "first", 8080, host)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.RevokePreview(ctx, p, execProject, start.MachineID, r.ID); e != nil {
		t.Fatal(e)
	}
	if again, replay, e := s.CreatePreview(ctx, p, execProject, start.MachineID, "second", 8080, host); e == nil || replay {
		t.Fatal("revoked host reissued", again.ID, replay, e)
	}
	var rows int
	var owner, machine string
	if e = db.QueryRowContext(ctx, `SELECT count(*),min(project_id),min(machine_id) FROM preview_routes WHERE expected_host=$1`, host).Scan(&rows, &owner, &machine); e != nil {
		t.Fatal(e)
	}
	if rows != 1 || owner != execProject || machine != start.MachineID {
		t.Fatal("host binding changed", rows, owner, machine)
	}
	if _, e = s.ConsumePreviewTicket(ctx, "unknown-ticket", host); e == nil {
		t.Fatal("revoked host accepted a ticket")
	}
	// A fresh host still works for the same machine.
	if _, _, e = s.CreatePreview(ctx, p, execProject, start.MachineID, "third", 8080, "fresh.preview.test"); e != nil {
		t.Fatal(e)
	}
}
