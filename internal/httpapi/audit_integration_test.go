//go:build integration

package httpapi

import (
	"regexp"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/audit"
)

// SEC-07: the node revoke route takes an optional reason code and records
// node.revoke with the administrator, the authorizing auth session and the
// request ID (empty here: the fixture serves the handler without the
// control plane's correlation middleware; internal/audit tests the fill). When the audit event cannot be written (the head
// is held past the configured lock timeout) the revoke answers a retryable
// 503 and the node stays enrolled (fail closed, design Q11). An empty body
// still revokes, as before.
func TestNodeRevokeRouteRecordsAuditEvent(t *testing.T) {
	f := newAuthzFixture(t)
	revoke := authzRoute{Method: "POST", Path: "/v1/nodes/{node}/revoke", Class: authzAdmin, Body: authzEmpty}
	q := f.request(revoke, f.real(revoke, ""), f.admin.token)
	state := func() string {
		var s string
		if e := f.db.QueryRowContext(f.ctx, `SELECT state FROM nodes WHERE id='node-a'`).Scan(&s); e != nil {
			t.Fatal(e)
		}
		return s
	}
	previous := state()

	bad := q
	bad.body = `{"reason":"because"}`
	if got := f.do(t, bad); got.status != 400 || state() != previous {
		t.Fatal("invalid reason", got)
	}

	holder, e := f.db.BeginTx(f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = holder.ExecContext(f.ctx, `SELECT 1 FROM audit_chain_head FOR UPDATE`); e != nil {
		t.Fatal(e)
	}
	audit.Configure(audit.Recorder{LockTimeout: 200 * time.Millisecond})
	busy := q
	busy.body = `{"reason":"decommission"}`
	got := f.do(t, busy)
	audit.Configure(audit.Recorder{})
	_ = holder.Rollback()
	if got.status != 503 || got.body != `{"error":"temporarily_unavailable"}` || state() != previous {
		t.Fatal("revoke without its event", got, state())
	}

	if got = f.do(t, busy); got.status != 204 || state() != "Revoked" {
		t.Fatal("revoke", got)
	}
	var actor, session, reason, request, details string
	var admin bool
	if e = f.db.QueryRowContext(f.ctx, `SELECT actor_id,auth_session_id,reason_code,request_id,platform_admin,details->>'previous_state' FROM audit_events WHERE action='node.revoke' AND target_id='node-a'`).Scan(&actor, &session, &reason, &request, &admin, &details); e != nil {
		t.Fatal(e)
	}
	principal, e := f.svc.Authenticate(f.ctx, f.admin.token)
	if e != nil {
		t.Fatal(e)
	}
	if actor != f.admin.id || session != principal.SessionID || session == "" || reason != "decommission" || !admin || details != previous || !regexp.MustCompile(`^([0-9a-f]{16})?$`).MatchString(request) {
		t.Fatal("event", actor, session, reason, request, admin, details)
	}
	receipt, e := audit.VerifyDatabase(f.ctx, f.db, 1, true)
	if e != nil || receipt.Result != audit.ResultPassUnanchoredTail {
		t.Fatal(receipt, e)
	}
}
