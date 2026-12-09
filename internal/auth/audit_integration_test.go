//go:build integration

package auth

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/audit"
)

type authAuditRow struct{ Action, Actor, Authn, Session, Target string }

func authAudit(t *testing.T, ctx context.Context, db *sql.DB) []authAuditRow {
	t.Helper()
	rows, e := db.QueryContext(ctx, `SELECT action,actor_id,authn_method,auth_session_id,target_id FROM audit_events ORDER BY seq`)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	var out []authAuditRow
	for rows.Next() {
		var r authAuditRow
		if e = rows.Scan(&r.Action, &r.Actor, &r.Authn, &r.Session, &r.Target); e != nil {
			t.Fatal(e)
		}
		out = append(out, r)
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	receipt, e := audit.VerifyDatabase(ctx, db, 1, true)
	if e != nil || receipt.Result != audit.ResultPassUnanchoredTail {
		t.Fatalf("audit chain: %+v %v", receipt, e)
	}
	return out
}

func sessionID(t *testing.T, ctx context.Context, db *sql.DB, token string) string {
	t.Helper()
	hash, _ := tokenHash("session", token)
	var id string
	if e := db.QueryRowContext(ctx, `SELECT id FROM auth_sessions WHERE token_hash=$1`, hash).Scan(&id); e != nil {
		t.Fatal(e)
	}
	return id
}

// SEC-07: sessions are pruned at a later login, so the login and logout
// record was lost (design §1.1). Each login (bootstrap, password, OIDC) and
// the first logout of a session now record an event naming the session ID,
// never a token. Failed logins are not recorded here: they need the subject
// commitments and refusal policy of design Q1 and Q7.
func TestAuditLoginAndLogout(t *testing.T) {
	s, db, ctx, _, first := setup(t)
	user := first.User.ID
	if first.SessionID == "" || first.SessionID != sessionID(t, ctx, db, first.SessionToken) {
		t.Fatal("login result session", first.SessionID)
	}
	password, e := s.Login(ctx, "admin@example.com", "correct horse battery staple")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Login(ctx, "admin@example.com", "wrong password"); e == nil {
		t.Fatal("wrong password")
	}
	issuer, subject := "https://id.example/tenant", "subject-1"
	if e = s.BindOIDC(ctx, issuer, subject, first.User.Email); e != nil {
		t.Fatal(e)
	}
	oidc, e := s.LoginOIDC(ctx, issuer, subject)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Logout(ctx, password.SessionToken); e != nil {
		t.Fatal(e)
	}
	if e = s.Logout(ctx, password.SessionToken); e != nil {
		t.Fatal("repeat logout", e)
	}
	if e = s.Logout(ctx, testToken(t)); e != nil {
		t.Fatal("unknown logout", e)
	}
	got := authAudit(t, ctx, db)
	want := []authAuditRow{
		{"auth.login", user, "bootstrap", first.SessionID, first.SessionID},
		{"auth.login", user, "password", password.SessionID, password.SessionID},
		{"auth.login", user, "oidc", oidc.SessionID, oidc.SessionID},
		{"auth.logout", user, "session", password.SessionID, password.SessionID},
	}
	if len(got) != len(want) {
		t.Fatalf("events %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("event %d: %+v, want %+v", i, got[i], want[i])
		}
	}
	// No token or token hash reaches the audit log.
	var leaked int
	for _, token := range []string{first.SessionToken, password.SessionToken, oidc.SessionToken, first.CSRFToken} {
		if e = db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events a WHERE strpos(to_jsonb(a)::text,$1)>0`, token).Scan(&leaked); e != nil || leaked != 0 {
			t.Fatal("token in audit log", e)
		}
	}
	if strings.Contains(password.SessionID, password.SessionToken) {
		t.Fatal("session id is the token")
	}
}
