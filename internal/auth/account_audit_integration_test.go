//go:build integration

package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

// accountEvent is every stored column of one SEC-07 event except the chain
// columns, the event ID and the time, so a test pins the whole row.
type accountEvent struct {
	Action, ActorKind, ActorID, Authn, Session, Outcome, Reason, Project, TargetKind, TargetID, Operation, Request string
	Admin                                                                                                          bool
	Fingerprint                                                                                                    int
	Details                                                                                                        string
}

// accountEvents returns the events of the given actions in seq order, with
// details as canonical JSON text, and checks that the chain verifies.
func accountEvents(t *testing.T, ctx context.Context, db *sql.DB, actions ...string) []accountEvent {
	t.Helper()
	rows, e := db.QueryContext(ctx, `SELECT action,actor_kind,actor_id,authn_method,auth_session_id,outcome,reason_code,project_id,target_kind,target_id,operation_id,request_id,platform_admin,octet_length(node_cert_fingerprint),details::text FROM audit_events WHERE action=ANY($1) ORDER BY seq`, actions)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	var out []accountEvent
	for rows.Next() {
		var r accountEvent
		var details string
		if e = rows.Scan(&r.Action, &r.ActorKind, &r.ActorID, &r.Authn, &r.Session, &r.Outcome, &r.Reason, &r.Project, &r.TargetKind, &r.TargetID, &r.Operation, &r.Request, &r.Admin, &r.Fingerprint, &details); e != nil {
			t.Fatal(e)
		}
		var v map[string]any
		if e = json.Unmarshal([]byte(details), &v); e != nil {
			t.Fatal(e)
		}
		raw, _ := json.Marshal(v)
		r.Details = string(raw)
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

func wantAccountEvents(t *testing.T, got []accountEvent, want ...accountEvent) {
	t.Helper()
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("events:\n got %+v\nwant %+v", got, want)
	}
}

// consecutive requires that the events of one action were appended by one
// RecordAndCommit call: adjacent seqs with one occurred_at.
func consecutive(t *testing.T, ctx context.Context, db *sql.DB, first, second, target string) {
	t.Helper()
	var ok bool
	if e := db.QueryRowContext(ctx, `SELECT a.seq+1=b.seq AND a.occurred_at=b.occurred_at FROM audit_events a, audit_events b WHERE a.action=$1 AND b.action=$2 AND a.target_id=$3 AND b.target_id=$3 ORDER BY a.seq DESC, b.seq DESC LIMIT 1`, first, second, target).Scan(&ok); e != nil || !ok {
		t.Fatal("events not appended together", first, second, e)
	}
}

func noAccountSecret(t *testing.T, ctx context.Context, db *sql.DB, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		var leaked bool
		if e := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit_events a WHERE strpos(to_jsonb(a)::text,$1)>0)`, s).Scan(&leaked); e != nil || leaked {
			t.Fatalf("%q in the audit chain (%v)", s, e)
		}
	}
}

func scalarInt(t *testing.T, ctx context.Context, db *sql.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if e := db.QueryRowContext(ctx, q, args...).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

var accountActions = []string{"auth.password.change", "auth.oidc.unbind", "auth.session.revoke_all", "user.disable"}

// SEC-07 S3: a self-service password change records auth.password.change
// (naming its auth_password_changes row) and auth.session.revoke_all (the
// number of sessions it revoked: the live ones, not one already logged out)
// in one call, as the user under the authorizing session. Refused changes
// and the repeat of the same request record nothing; neither password, the
// password hashes, the session tokens nor the email reach the chain. The
// local administrator recovery records nothing yet (a CLI writer, design
// Q1).
func TestAuditPasswordChange(t *testing.T) {
	s, db, ctx, _, first := setup(t)
	user := first.User.ID
	const old, replacement = "correct horse battery staple", "replacement password not in chain"
	second, e := s.Login(ctx, first.User.Email, old)
	if e != nil {
		t.Fatal(e)
	}
	third, e := s.Login(ctx, first.User.Email, old)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Logout(ctx, third.SessionToken); e != nil {
		t.Fatal(e)
	}
	var oldHash string
	if e = db.QueryRowContext(ctx, `SELECT password_hash FROM auth_users WHERE id=$1`, user).Scan(&oldHash); e != nil {
		t.Fatal(e)
	}

	if _, e = s.ChangePassword(ctx, first.SessionToken, "wrong current password", replacement); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("wrong current password", e)
	}
	if _, e = s.ChangePassword(ctx, first.SessionToken, old, old); !errors.Is(e, ErrInvalidInput) {
		t.Fatal("unchanged password", e)
	}
	if _, e = s.ChangePassword(ctx, third.SessionToken, old, replacement); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("logged-out session", e)
	}
	wantAccountEvents(t, accountEvents(t, ctx, db, accountActions...))

	changed, e := s.ChangePassword(ctx, first.SessionToken, old, replacement)
	if e != nil {
		t.Fatal(e)
	}
	// The same request again is refused: its session is revoked, and from
	// a new session its current password is no longer the password.
	if _, e = s.ChangePassword(ctx, first.SessionToken, old, replacement); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("repeat on the revoked session", e)
	}
	fresh, e := s.Login(ctx, first.User.Email, replacement)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.ChangePassword(ctx, fresh.SessionToken, old, replacement); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("repeat from a new session", e)
	}
	var stored string
	if e = db.QueryRowContext(ctx, `SELECT id FROM auth_password_changes WHERE user_id=$1 AND method='self_service'`, user).Scan(&stored); e != nil || stored != changed.ID {
		t.Fatal("change row", stored, e)
	}
	wantAccountEvents(t, accountEvents(t, ctx, db, accountActions...),
		accountEvent{Action: "auth.password.change", ActorKind: "user", ActorID: user, Authn: "session", Session: first.SessionID, Outcome: "succeeded", TargetKind: "user", TargetID: user, Details: `{"password_change_id":"` + changed.ID + `"}`},
		accountEvent{Action: "auth.session.revoke_all", ActorKind: "user", ActorID: user, Authn: "session", Session: first.SessionID, Outcome: "succeeded", TargetKind: "user", TargetID: user, Details: `{"sessions_revoked":2}`},
	)
	consecutive(t, ctx, db, "auth.password.change", "auth.session.revoke_all", user)

	var newHash string
	if e = db.QueryRowContext(ctx, `SELECT password_hash FROM auth_users WHERE id=$1`, user).Scan(&newHash); e != nil {
		t.Fatal(e)
	}
	noAccountSecret(t, ctx, db, old, replacement, oldHash, newHash, first.SessionToken, second.SessionToken, third.SessionToken, fresh.SessionToken, first.CSRFToken, first.User.Email)

	// Local recovery is a host CLI writer, pending design Q1.
	before := scalarInt(t, ctx, db, `SELECT count(*) FROM audit_events`)
	if _, e = s.RecoverLocalAdministrator(ctx, first.User.Email, "recovered administrator password"); e != nil {
		t.Fatal(e)
	}
	if n := scalarInt(t, ctx, db, `SELECT count(*) FROM audit_events`); n != before {
		t.Fatal("local recovery recorded an event", n, before)
	}
}

// SEC-07 S3: an OIDC unbind (shapebox auth oidc unbind, a host CLI with direct
// database access) records auth.oidc.unbind, naming its auth_oidc_changes
// row, and auth.session.revoke_all in one call, as the operator_cli actor
// "local" with the local_cli method. The exact retry after the removal, an
// unknown mapping and invalid input record nothing; the issuer, subject and
// email never reach the chain. A second unbind after a rebind counts only
// the sessions it revoked.
func TestAuditOIDCUnbind(t *testing.T) {
	s, db, ctx, _, first := setup(t)
	user := first.User.ID
	const issuer, subject = "https://issuer-not-in-chain.example/tenant", "subject-not-in-chain"
	if e := s.BindOIDC(ctx, issuer, subject, first.User.Email); e != nil {
		t.Fatal(e)
	}
	oidc, e := s.LoginOIDC(ctx, issuer, subject)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.UnbindOIDC(ctx, "http://insecure.example", subject); !errors.Is(e, ErrInvalidInput) {
		t.Fatal("invalid issuer", e)
	}
	if e = s.UnbindOIDC(ctx, issuer, "other-subject"); e != nil {
		t.Fatal("unknown mapping", e)
	}
	wantAccountEvents(t, accountEvents(t, ctx, db, accountActions...))

	if e = s.UnbindOIDC(ctx, issuer, subject); e != nil {
		t.Fatal(e)
	}
	if e = s.UnbindOIDC(ctx, issuer, subject); e != nil {
		t.Fatal("exact retry", e)
	}
	if n := scalarInt(t, ctx, db, `SELECT count(*) FROM auth_sessions WHERE user_id=$1 AND revoked_at IS NULL`, user); n != 0 {
		t.Fatal("sessions survived the unbind", n)
	}
	changeID := func(n int) string {
		t.Helper()
		var id string
		if e := db.QueryRowContext(ctx, `SELECT id FROM auth_oidc_changes WHERE user_id=$1 AND action='unbind' ORDER BY created_at,id OFFSET $2`, user, n).Scan(&id); e != nil {
			t.Fatal(e)
		}
		return id
	}
	unbind := func(change string, sessions string) []accountEvent {
		return []accountEvent{
			{Action: "auth.oidc.unbind", ActorKind: "operator_cli", ActorID: "local", Authn: "local_cli", Outcome: "succeeded", TargetKind: "user", TargetID: user, Details: `{"change_id":"` + change + `"}`},
			{Action: "auth.session.revoke_all", ActorKind: "operator_cli", ActorID: "local", Authn: "local_cli", Outcome: "succeeded", TargetKind: "user", TargetID: user, Details: `{"sessions_revoked":` + sessions + `}`},
		}
	}
	first1 := changeID(0)
	wantAccountEvents(t, accountEvents(t, ctx, db, accountActions...), unbind(first1, "2")...)
	consecutive(t, ctx, db, "auth.oidc.unbind", "auth.session.revoke_all", user)

	if e = s.BindOIDC(ctx, issuer, subject, first.User.Email); e != nil {
		t.Fatal(e)
	}
	if e = s.UnbindOIDC(ctx, issuer, subject); e != nil {
		t.Fatal(e)
	}
	second := changeID(1)
	if second == first1 {
		t.Fatal("one change row for two unbinds")
	}
	wantAccountEvents(t, accountEvents(t, ctx, db, accountActions...), append(unbind(first1, "2"), unbind(second, "0")...)...)
	noAccountSecret(t, ctx, db, issuer, subject, "issuer-not-in-chain", first.User.Email, first.SessionToken, oidc.SessionToken)
}

// SEC-07 S3: a user disable revokes every session of the account; the
// revocation is recorded with the disable, as auth.session.revoke_all with
// the administrator, the provisioning operation and the number of sessions
// it revoked. The replay of the same request records nothing; a second
// disable under a new key records its own pair with no session revoked.
func TestAuditUserDisableRevokesSessions(t *testing.T) {
	s, db, ctx, _, admin := setup(t)
	spec := ProvisionSpec{Email: "disabled@example.test"}
	created, e := s.Provision(ctx, admin.SessionToken, provisionKey(t), "user.create", spec, "disabled account password")
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if _, e = s.Login(ctx, spec.Email, "disabled account password"); e != nil {
			t.Fatal(e)
		}
	}
	key := provisionKey(t)
	receipt, e := s.Provision(ctx, admin.SessionToken, key, "user.disable", ProvisionSpec{UserID: created.UserID}, "")
	if e != nil {
		t.Fatal(e)
	}
	if replay, e := s.Provision(ctx, admin.SessionToken, key, "user.disable", ProvisionSpec{UserID: created.UserID}, ""); e != nil || replay.ID != receipt.ID {
		t.Fatal("replay", e)
	}
	again, e := s.Provision(ctx, admin.SessionToken, provisionKey(t), "user.disable", ProvisionSpec{UserID: created.UserID}, "")
	if e != nil {
		t.Fatal(e)
	}
	pair := func(operation, sessions string) []accountEvent {
		return []accountEvent{
			{Action: "user.disable", ActorKind: "user", ActorID: admin.User.ID, Authn: "none", Outcome: "succeeded", TargetKind: "user", TargetID: created.UserID, Operation: operation, Admin: true, Details: `{}`},
			{Action: "auth.session.revoke_all", ActorKind: "user", ActorID: admin.User.ID, Authn: "none", Outcome: "succeeded", TargetKind: "user", TargetID: created.UserID, Operation: operation, Admin: true, Details: `{"sessions_revoked":` + sessions + `}`},
		}
	}
	wantAccountEvents(t, accountEvents(t, ctx, db, accountActions...), append(pair(receipt.ID, "2"), pair(again.ID, "0")...)...)
	consecutive(t, ctx, db, "user.disable", "auth.session.revoke_all", created.UserID)
}

// SEC-07 S3, fail closed (design Q11): with the chain head held past the
// lock timeout, the password change, the OIDC unbind and the user disable
// fail with audit.ErrHeadBusy and commit nothing: the password, the mapping,
// the account and every session are unchanged. Once the head is free the
// same requests go through, each recorded once.
func TestAuditAccountProducersRollBackWithoutTheirEvent(t *testing.T) {
	s, db, ctx, _, admin := setup(t)
	const password, replacement = "correct horse battery staple", "busy replacement password"
	const issuer, subject = "https://id.example/busy", "busy-subject"
	if e := s.BindOIDC(ctx, issuer, subject, admin.User.Email); e != nil {
		t.Fatal(e)
	}
	created, e := s.Provision(ctx, admin.SessionToken, provisionKey(t), "user.create", ProvisionSpec{Email: "busy@example.test"}, "busy account password")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Login(ctx, "busy@example.test", "busy account password"); e != nil {
		t.Fatal(e)
	}
	var hash string
	if e = db.QueryRowContext(ctx, `SELECT password_hash FROM auth_users WHERE id=$1`, admin.User.ID).Scan(&hash); e != nil {
		t.Fatal(e)
	}
	live := func(user string) int {
		return scalarInt(t, ctx, db, `SELECT count(*) FROM auth_sessions WHERE user_id=$1 AND revoked_at IS NULL`, user)
	}
	adminLive, userLive := live(admin.User.ID), live(created.UserID)
	if adminLive != 1 || userLive != 1 {
		t.Fatal("fixture sessions", adminLive, userLive)
	}

	holder, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer holder.Rollback()
	if _, e = holder.ExecContext(ctx, `SELECT 1 FROM audit_chain_head FOR UPDATE`); e != nil {
		t.Fatal(e)
	}
	audit.Configure(audit.Recorder{LockTimeout: 200 * time.Millisecond})
	defer audit.Configure(audit.Recorder{})

	if _, e = s.ChangePassword(ctx, admin.SessionToken, password, replacement); !errors.Is(e, audit.ErrHeadBusy) {
		t.Fatal("password change", e)
	}
	var after string
	if e = db.QueryRowContext(ctx, `SELECT password_hash FROM auth_users WHERE id=$1`, admin.User.ID).Scan(&after); e != nil || after != hash {
		t.Fatal("password changed without its event", e)
	}
	if n := scalarInt(t, ctx, db, `SELECT count(*) FROM auth_password_changes`); n != 0 || live(admin.User.ID) != adminLive {
		t.Fatal("password change committed without its event", n)
	}
	if e = s.UnbindOIDC(ctx, issuer, subject); !errors.Is(e, audit.ErrHeadBusy) {
		t.Fatal("unbind", e)
	}
	if n := scalarInt(t, ctx, db, `SELECT count(*) FROM auth_oidc_identities WHERE issuer=$1 AND subject=$2`, issuer, subject) + scalarInt(t, ctx, db, `SELECT count(*) FROM auth_oidc_changes WHERE action='unbind'`); n != 1 || live(admin.User.ID) != adminLive {
		t.Fatal("unbind committed without its event", n)
	}
	key := provisionKey(t)
	if _, e = s.Provision(ctx, admin.SessionToken, key, "user.disable", ProvisionSpec{UserID: created.UserID}, ""); !errors.Is(e, audit.ErrHeadBusy) {
		t.Fatal("disable", e)
	}
	if n := scalarInt(t, ctx, db, `SELECT count(*) FROM auth_users WHERE id=$1 AND disabled_at IS NOT NULL`, created.UserID) + scalarInt(t, ctx, db, `SELECT count(*) FROM operations WHERE action='admin.user.disable'`); n != 0 || live(created.UserID) != userLive {
		t.Fatal("disable committed without its event", n)
	}
	wantAccountEvents(t, accountEvents(t, ctx, db, accountActions...))

	if e = holder.Rollback(); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Provision(ctx, admin.SessionToken, key, "user.disable", ProvisionSpec{UserID: created.UserID}, ""); e != nil {
		t.Fatal(e)
	}
	if _, e = s.ChangePassword(ctx, admin.SessionToken, password, replacement); e != nil {
		t.Fatal(e)
	}
	if e = s.UnbindOIDC(ctx, issuer, subject); e != nil {
		t.Fatal(e)
	}
	var got []string
	for _, r := range accountEvents(t, ctx, db, accountActions...) {
		got = append(got, r.Action+" "+r.Details)
	}
	if strings.Join(got, "; ") != `user.disable {}; auth.session.revoke_all {"sessions_revoked":1}; auth.password.change {"password_change_id":"`+passwordChangeID(t, ctx, db, admin.User.ID)+`"}; auth.session.revoke_all {"sessions_revoked":1}; auth.oidc.unbind {"change_id":"`+unbindChangeID(t, ctx, db)+`"}; auth.session.revoke_all {"sessions_revoked":0}` {
		t.Fatal("events after release:", got)
	}
}

func passwordChangeID(t *testing.T, ctx context.Context, db *sql.DB, user string) string {
	t.Helper()
	var id string
	if e := db.QueryRowContext(ctx, `SELECT id FROM auth_password_changes WHERE user_id=$1`, user).Scan(&id); e != nil {
		t.Fatal(e)
	}
	return id
}

func unbindChangeID(t *testing.T, ctx context.Context, db *sql.DB) string {
	t.Helper()
	var id string
	if e := db.QueryRowContext(ctx, `SELECT id FROM auth_oidc_changes WHERE action='unbind'`).Scan(&id); e != nil {
		t.Fatal(e)
	}
	return id
}
