//go:build integration

package httpapi

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/audit"
	"github.com/ccycv/agents-cloud/internal/enrollment"
	"github.com/ccycv/agents-cloud/internal/transitiontest"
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

	// The fixture's node holds checkpoint storage (its checkpoint machine is
	// suspending), so a plain revoke is refused with the typed 409 naming the
	// count, and changes nothing (CKP-104).
	var holds, disk int64
	for _, h := range enrollment.CheckpointHoldQueries(`n.id='node-a'`) {
		var n, d int64
		if e := f.db.QueryRowContext(f.ctx, h.Query).Scan(&n, &d); e != nil {
			t.Fatal(e)
		}
		holds, disk = holds+n, disk+d
	}
	if holds == 0 {
		t.Fatal("fixture node holds no checkpoint storage")
	}
	events := func() int {
		var n int
		if e := f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM audit_events WHERE action='node.revoke'`).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	refused := q
	refused.body = `{"reason":"decommission"}`
	got := f.do(t, refused)
	var typed struct {
		Error   string `json:"error"`
		NodeID  string `json:"node_id"`
		Holds   int64  `json:"checkpoint_holds"`
		DiskMiB int64  `json:"checkpoint_hold_disk_mib"`
		Kinds   []struct {
			Kind string `json:"kind"`
		} `json:"holds"`
	}
	if got.status != 409 || json.Unmarshal([]byte(got.body), &typed) != nil || typed.Error != "checkpoint_holds_remain" || typed.NodeID != "node-a" || typed.Holds != holds || typed.DiskMiB != disk || len(typed.Kinds) != len(enrollment.CheckpointHoldKinds) || state() != previous || events() != 0 {
		t.Fatal("revoke with checkpoint holds", got, state())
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
	busy.body = `{"reason":"decommission","accept_checkpoint_hold_leak":true}`
	got = f.do(t, busy)
	audit.Configure(audit.Recorder{})
	_ = holder.Rollback()
	if got.status != 503 || got.body != `{"error":"temporarily_unavailable"}` || state() != previous {
		t.Fatal("revoke without its event", got, state())
	}

	if got = f.do(t, busy); got.status != 200 || state() != "Revoked" {
		t.Fatal("revoke", got)
	}
	var accepted struct {
		NodeID  string `json:"node_id"`
		Revoked bool   `json:"revoked"`
		Leak    struct {
			Basis   string `json:"basis"`
			Holds   int64  `json:"checkpoint_holds"`
			DiskMiB int64  `json:"checkpoint_hold_disk_mib"`
		} `json:"checkpoint_hold_leak"`
	}
	if json.Unmarshal([]byte(got.body), &accepted) != nil || accepted.NodeID != "node-a" || !accepted.Revoked || accepted.Leak.Basis != "accepted" || accepted.Leak.Holds != holds || accepted.Leak.DiskMiB != disk {
		t.Fatal("accepted revoke body", got)
	}
	var recorded int64
	if e = f.db.QueryRowContext(f.ctx, `SELECT checkpoint_holds+cold_source_holds+resume_copy_holds FROM node_revoke_checkpoint_holds WHERE node_id='node-a' AND basis='accepted' AND actor_id=$1`, f.admin.id).Scan(&recorded); e != nil || recorded != holds {
		t.Fatal("hold record", recorded, e)
	}
	// A repeated revoke changes nothing and answers 204 as before.
	if again := f.do(t, refused); again.status != 204 || events() != 1 {
		t.Fatal("repeated revoke", again)
	}
	var actor, session, reason, request, details, leak string
	var admin bool
	if e = f.db.QueryRowContext(f.ctx, `SELECT actor_id,auth_session_id,reason_code,request_id,platform_admin,details->>'previous_state',details->>'checkpoint_hold_leak' FROM audit_events WHERE action='node.revoke' AND target_id='node-a'`).Scan(&actor, &session, &reason, &request, &admin, &details, &leak); e != nil || leak != "accepted" {
		t.Fatal(leak, e)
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

// heldHead runs q with the audit chain head held past a 200 ms lock timeout.
func heldHead(t *testing.T, f *authzFixture, q authzRequest) authzResult {
	t.Helper()
	holder, e := f.db.BeginTx(f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer holder.Rollback()
	if _, e = holder.ExecContext(f.ctx, `SELECT 1 FROM audit_chain_head FOR UPDATE`); e != nil {
		t.Fatal(e)
	}
	audit.Configure(audit.Recorder{LockTimeout: 200 * time.Millisecond})
	defer audit.Configure(audit.Recorder{})
	return f.do(t, q)
}

// routeEvent is the actor, session, admin flag and target of one event.
type routeEvent struct {
	Actor, Authn, Session, Target string
	Admin                         bool
}

func routeEvents(t *testing.T, f *authzFixture, action, target string) []routeEvent {
	t.Helper()
	rows, e := f.db.QueryContext(f.ctx, `SELECT actor_id,authn_method,auth_session_id,target_id,platform_admin FROM audit_events WHERE action=$1 AND target_id=$2 ORDER BY seq`, action, target)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	var out []routeEvent
	for rows.Next() {
		var r routeEvent
		if e = rows.Scan(&r.Actor, &r.Authn, &r.Session, &r.Target, &r.Admin); e != nil {
			t.Fatal(e)
		}
		out = append(out, r)
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	return out
}

func sessionOf(t *testing.T, f *authzFixture, token string) string {
	t.Helper()
	p, e := f.svc.Authenticate(f.ctx, token)
	if e != nil {
		t.Fatal(e)
	}
	return p.SessionID
}

// SEC-07 S3 at the HTTP layer: with the audit chain head held past the lock
// timeout, template registration, transition policy approval and revocation
// and the self-service password change answer the retryable
// 503 temporarily_unavailable and commit nothing. The client's retry of the
// same request then succeeds once, and a further retry of a keyed request is
// a replay: each action has exactly one event, naming the caller's session.
func TestRegistrationAndAccountRoutesFailClosedOnHeldHead(t *testing.T) {
	f := newAuthzFixture(t)
	const unavailable = `{"error":"temporarily_unavailable"}`
	adminSession := sessionOf(t, f, f.admin.token)
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		if e := f.db.QueryRowContext(f.ctx, q, args...).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}

	template := authzRoute{Method: "POST", Path: "/v1/machine-templates", Class: authzAdmin, Body: `{"key":"audit-busy-template","spec":{"name":"audit-busy","pool":"lab","artifact_policy_id":"{policy}","vcpus":1,"memory_mib":256,"overhead_mib":512,"disk_mib":256,"snapshot_mib":512}}`}
	q := f.request(template, f.real(template, ""), f.admin.token)
	if got := heldHead(t, f, q); got.status != 503 || strings.TrimSpace(got.body) != unavailable || count(`SELECT count(*) FROM machine_templates WHERE request_key='audit-busy-template'`) != 0 {
		t.Fatal("template without its event", got)
	}
	first := f.do(t, q)
	var registered struct {
		Template struct {
			ID string `json:"id"`
		} `json:"template"`
		Replayed bool `json:"replayed"`
	}
	if first.status != 200 || json.Unmarshal([]byte(first.body), &registered) != nil || registered.Replayed || registered.Template.ID == "" {
		t.Fatal("template retry", first)
	}
	if again := f.do(t, q); again.status != 200 || !strings.Contains(again.body, `"replayed":true`) {
		t.Fatal("template replay", again)
	}
	if got := routeEvents(t, f, "template.register", registered.Template.ID); len(got) != 1 || got[0] != (routeEvent{f.admin.id, "session", adminSession, registered.Template.ID, true}) {
		t.Fatal("template events", got)
	}

	p, _ := transitiontest.Preparation(time.Now())
	p.PolicyID = strings.Repeat("e", 32)
	body, _ := json.Marshal(map[string]any{"key": "audit-busy-policy", "pool": "lab", "policy": p})
	approve := authzRoute{Method: "POST", Path: "/v1/checkpoint-transition-policies", Class: authzAdmin, Body: string(body)}
	q = f.request(approve, f.real(approve, ""), f.admin.token)
	if got := heldHead(t, f, q); got.status != 503 || strings.TrimSpace(got.body) != unavailable || count(`SELECT count(*) FROM checkpoint_transition_policies WHERE id=$1`, p.PolicyID) != 0 {
		t.Fatal("policy without its event", got)
	}
	for i := 0; i < 2; i++ {
		if got := f.do(t, q); got.status != 200 {
			t.Fatal("policy retry", i, got)
		}
	}
	revoke := authzRoute{Method: "POST", Path: "/v1/checkpoint-transition-policies/" + p.PolicyID + "/revoke", Class: authzAdmin, Body: authzEmpty}
	q = f.request(revoke, f.real(revoke, ""), f.admin.token)
	if got := heldHead(t, f, q); got.status != 503 || strings.TrimSpace(got.body) != unavailable || count(`SELECT count(*) FROM checkpoint_transition_policy_revocations WHERE policy_id=$1`, p.PolicyID) != 0 {
		t.Fatal("revoke without its event", got)
	}
	for i := 0; i < 2; i++ {
		if got := f.do(t, q); got.status != 200 {
			t.Fatal("revoke retry", i, got)
		}
	}
	for _, action := range []string{"transition_policy.create", "transition_policy.revoke"} {
		if got := routeEvents(t, f, action, p.PolicyID); len(got) != 1 || got[0] != (routeEvent{f.admin.id, "session", adminSession, p.PolicyID, true}) {
			t.Fatal(action, got)
		}
	}

	ownerSession := sessionOf(t, f, f.owner.token)
	password := authzRoute{Method: "POST", Path: "/v1/account/password", Class: authzSessionRoute, Body: `{"current_password":"` + authzPassword + `","new_password":"audit busy replacement password"}`}
	q = f.request(password, f.real(password, ""), f.owner.token)
	if got := heldHead(t, f, q); got.status != 503 || strings.TrimSpace(got.body) != unavailable || count(`SELECT count(*) FROM auth_password_changes WHERE user_id=$1`, f.owner.id) != 0 {
		t.Fatal("password change without its event", got)
	}
	if _, e := f.svc.Authenticate(f.ctx, f.owner.token); e != nil {
		t.Fatal("the refused change revoked the session", e)
	}
	if got := f.do(t, q); got.status != 204 {
		t.Fatal("password retry", got)
	}
	if got := f.do(t, q); got.status != 401 {
		t.Fatal("password repeat on the revoked session", got)
	}
	if got := routeEvents(t, f, "auth.password.change", f.owner.id); len(got) != 1 || got[0] != (routeEvent{f.owner.id, "session", ownerSession, f.owner.id, false}) {
		t.Fatal("password events", got)
	}
	receipt, e := audit.VerifyDatabase(f.ctx, f.db, 1, true)
	if e != nil || receipt.Result != audit.ResultPassUnanchoredTail {
		t.Fatal(receipt, e)
	}
}
