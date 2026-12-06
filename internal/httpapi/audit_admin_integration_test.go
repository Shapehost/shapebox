//go:build integration

package httpapi

import (
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/audit"
)

// SEC-07 at the HTTP layer: with the audit chain head held past the lock
// timeout, the administrator's maintenance-mode route answers the retryable
// 503 temporarily_unavailable and changes nothing: the node stays active and
// no transition is recorded. The exact retry then applies the transition
// once, a further retry is a replay, and the one event names the
// administrator's session.
func TestNodeMaintenanceRouteFailsClosedOnHeldHead(t *testing.T) {
	f := newAuthzFixture(t)
	const unavailable = `{"error":"temporarily_unavailable"}`
	mode := func() (bool, int) {
		t.Helper()
		var maintenance bool
		var transitions int
		if e := f.db.QueryRowContext(f.ctx, `SELECT maintenance,(SELECT count(*) FROM node_maintenance_transitions WHERE node_id='node-a') FROM node_capacities WHERE node_id='node-a'`).Scan(&maintenance, &transitions); e != nil {
			t.Fatal(e)
		}
		return maintenance, transitions
	}
	adminSession := sessionOf(t, f, f.admin.token)
	_, before := mode()
	route := authzRoute{Method: "POST", Path: "/v1/nodes/{node}/maintenance-mode", Class: authzAdmin, Body: `{"from":"active","to":"draining"}`}
	q := f.request(route, f.real(route, ""), f.admin.token)
	if got := heldHead(t, f, q); got.status != 503 || strings.TrimSpace(got.body) != unavailable {
		t.Fatal("maintenance transition without its event", got)
	}
	if maintenance, n := mode(); maintenance || n != before {
		t.Fatal("held head changed the node", maintenance, n)
	}
	if got := f.do(t, q); got.status != 200 || !strings.Contains(got.body, `"replayed":false`) {
		t.Fatal("retry", got)
	}
	if got := f.do(t, q); got.status != 200 || !strings.Contains(got.body, `"replayed":true`) {
		t.Fatal("replay", got)
	}
	if got := routeEvents(t, f, "node.maintenance.set", "node-a"); len(got) != 1 || got[0] != (routeEvent{f.admin.id, "session", adminSession, "node-a", true}) {
		t.Fatal("node.maintenance.set", got)
	}
	receipt, e := audit.VerifyDatabase(f.ctx, f.db, 1, true)
	if e != nil || receipt.Result != audit.ResultPassUnanchoredTail {
		t.Fatal(receipt, e)
	}
}
