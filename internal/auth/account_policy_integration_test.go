//go:build integration

package auth

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func provisionKey(t *testing.T) string {
	t.Helper()
	id, e := identifier()
	if e != nil {
		t.Fatal(e)
	}
	return id
}

// TestDisableAccountRevokesEverySessionImmediately covers INS-02 account
// administration: disabling an account revokes all of its sessions in the
// same transaction (revoked_at, which session-bound tickets/leases/streams
// check), refuses platform administrators and last enabled owners, and
// replays like the other admin mutations.
func TestDisableAccountRevokesEverySessionImmediately(t *testing.T) {
	s, db, ctx, _, admin := setup(t)
	password := "ordinary account password"
	created, e := s.Provision(ctx, admin.SessionToken, provisionKey(t), "user.create", ProvisionSpec{Email: "disable-me@example.test"}, password)
	if e != nil {
		t.Fatal(e)
	}
	user := created.UserID
	var sessions []LoginResult
	for i := 0; i < 3; i++ {
		login, e := s.Login(ctx, "disable-me@example.test", password)
		if e != nil {
			t.Fatal(e)
		}
		sessions = append(sessions, login)
	}
	// The user owns a project together with the admin, so it is not the last owner.
	project, e := s.Provision(ctx, admin.SessionToken, provisionKey(t), "project.create", ProvisionSpec{Name: "Shared", OwnerID: user}, "")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Provision(ctx, admin.SessionToken, provisionKey(t), "member.set", ProvisionSpec{ProjectID: project.ProjectID, UserID: admin.User.ID, Role: "owner"}, ""); e != nil {
		t.Fatal(e)
	}

	// Ordinary accounts cannot disable anyone, including themselves.
	if _, e = s.Provision(ctx, sessions[0].SessionToken, provisionKey(t), "user.disable", ProvisionSpec{UserID: user}, ""); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("ordinary account disabled an account", e)
	}
	// Spec fields other than the route user are refused.
	if _, e = s.Provision(ctx, admin.SessionToken, provisionKey(t), "user.disable", ProvisionSpec{UserID: user, Role: "viewer"}, ""); !errors.Is(e, ErrInvalidInput) {
		t.Fatal("extra spec accepted", e)
	}
	if _, e = s.Provision(ctx, admin.SessionToken, provisionKey(t), "user.disable", ProvisionSpec{UserID: user}, "a password is never accepted"); !errors.Is(e, ErrInvalidInput) {
		t.Fatal("password accepted", e)
	}
	// Platform administrators, including the caller, are refused. The admin
	// gets an enabled co-owner on every project it owns first, so only the
	// administrator rule can refuse it (not the last-owner rule).
	owned, e := s.Projects(ctx, admin.SessionToken)
	if e != nil {
		t.Fatal(e)
	}
	for _, p := range owned {
		if _, e = s.Provision(ctx, admin.SessionToken, provisionKey(t), "member.set", ProvisionSpec{ProjectID: p.ID, UserID: user, Role: "owner"}, ""); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = s.Provision(ctx, admin.SessionToken, provisionKey(t), "user.disable", ProvisionSpec{UserID: admin.User.ID}, ""); !errors.Is(e, ErrProvisionConflict) {
		t.Fatal("platform administrator disabled", e)
	}
	if _, e = s.Provision(ctx, admin.SessionToken, provisionKey(t), "user.disable", ProvisionSpec{UserID: "0123456789abcdef0123456789abcdef"}, ""); !errors.Is(e, ErrNotFound) {
		t.Fatal("unknown account", e)
	}

	key := provisionKey(t)
	receipt, e := s.Provision(ctx, admin.SessionToken, key, "user.disable", ProvisionSpec{UserID: user}, "")
	if e != nil || receipt.Action != "user.disable" || receipt.UserID != user {
		t.Fatal("disable", receipt, e)
	}
	var live, revoked int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE revoked_at IS NULL),count(*) FILTER (WHERE revoked_at IS NOT NULL) FROM auth_sessions WHERE user_id=$1`, user).Scan(&live, &revoked); e != nil || live != 0 || revoked != 3 {
		t.Fatal("sessions not revoked in the disabling transaction", live, revoked, e)
	}
	for _, session := range sessions {
		if _, e = s.Authenticate(ctx, session.SessionToken); !errors.Is(e, ErrUnauthorized) {
			t.Fatal("revoked session authenticated", e)
		}
	}
	if _, e = s.Login(ctx, "disable-me@example.test", password); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("disabled account logged in", e)
	}
	// The admin's own session and authority are unaffected.
	if _, e = s.Authenticate(ctx, admin.SessionToken); e != nil {
		t.Fatal(e)
	}
	// Exact replay returns the historical receipt; a changed target conflicts.
	replay, e := s.Provision(ctx, admin.SessionToken, key, "user.disable", ProvisionSpec{UserID: user}, "")
	if e != nil || replay.ID != receipt.ID {
		t.Fatal("replay", e)
	}
	if _, e = s.Provision(ctx, admin.SessionToken, key, "user.disable", ProvisionSpec{UserID: admin.User.ID}, ""); !errors.Is(e, ErrProvisionConflict) {
		t.Fatal("changed replay", e)
	}
	// The receipt is a completed admin operation under the actor's scope.
	var scope, status string
	if e = db.QueryRowContext(ctx, `SELECT project_id,status FROM operations WHERE id=$1 AND action='admin.user.disable'`, receipt.ID).Scan(&scope, &status); e != nil || scope != "admin:"+admin.User.ID || status != "succeeded" {
		t.Fatal("audit receipt", scope, status, e)
	}
	inventory, e := s.AdminInventory(ctx, admin.SessionToken, "users", "")
	if e != nil {
		t.Fatal(e)
	}
	disabled := false
	for _, entry := range inventory.Entries {
		if entry.ID == user {
			disabled = entry.Disabled
		}
	}
	if !disabled {
		t.Fatal("inventory does not show the disabled account")
	}

	// Disabling the last enabled owner of a project is refused, like the
	// last-owner removal, and leaves the account and its session intact.
	sole, e := s.Provision(ctx, admin.SessionToken, provisionKey(t), "user.create", ProvisionSpec{Email: "sole-owner@example.test"}, password)
	if e != nil {
		t.Fatal(e)
	}
	soleLogin, e := s.Login(ctx, "sole-owner@example.test", password)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Provision(ctx, admin.SessionToken, provisionKey(t), "project.create", ProvisionSpec{Name: "Sole", OwnerID: sole.UserID}, ""); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Provision(ctx, admin.SessionToken, provisionKey(t), "user.disable", ProvisionSpec{UserID: sole.UserID}, ""); !errors.Is(e, ErrProvisionConflict) {
		t.Fatal("last owner disabled", e)
	}
	if _, e = s.Authenticate(ctx, soleLogin.SessionToken); e != nil {
		t.Fatal("refused disable revoked a session", e)
	}
	// Disabling an already-disabled account under a new key succeeds and
	// keeps the original disable time.
	var first, second time.Time
	if e = db.QueryRowContext(ctx, `SELECT disabled_at FROM auth_users WHERE id=$1`, user).Scan(&first); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Provision(ctx, admin.SessionToken, provisionKey(t), "user.disable", ProvisionSpec{UserID: user}, ""); e != nil {
		t.Fatal("repeat disable of a disabled account", e)
	}
	if e = db.QueryRowContext(ctx, `SELECT disabled_at FROM auth_users WHERE id=$1`, user).Scan(&second); e != nil || !first.Equal(second) {
		t.Fatal("disable time rewritten", e)
	}
	// A disabled co-owner does not count as a remaining owner: with the
	// admin demoted, the sole enabled owner of Shared cannot be removed.
	if _, e = s.Provision(ctx, admin.SessionToken, provisionKey(t), "member.remove", ProvisionSpec{ProjectID: project.ProjectID, UserID: admin.User.ID}, ""); !errors.Is(e, ErrProvisionConflict) {
		t.Fatal("last enabled owner removed beside a disabled owner", e)
	}
}

func TestPolicyLoginOptions(t *testing.T) {
	s, db, ctx, _, admin := setup(t)
	if _, e := s.LoginWith(ctx, admin.User.Email, "correct horse battery staple", PasswordLoginOptions{RefusePlatformAdmin: true}); !errors.Is(e, ErrAuthenticationStrength) {
		t.Fatal("platform admin password session accepted", e)
	}
	// A wrong password is still an ordinary failure: the refusal discloses
	// administrator status only to someone who knows the password.
	if _, e := s.LoginWith(ctx, admin.User.Email, "a wrong password entirely", PasswordLoginOptions{RefusePlatformAdmin: true}); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("wrong password", e)
	}
	ordinary, e := s.Provision(ctx, admin.SessionToken, provisionKey(t), "user.create", ProvisionSpec{Email: "ordinary-policy@example.test"}, "ordinary account password")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.LoginWith(ctx, "ordinary-policy@example.test", "ordinary account password", PasswordLoginOptions{RefusePlatformAdmin: true}); e != nil {
		t.Fatal("ordinary password session refused", e)
	}
	if e = s.BindOIDC(ctx, "https://issuer.test", "admin-subject", admin.User.Email); e != nil {
		t.Fatal(e)
	}
	if e = s.BindOIDC(ctx, "https://issuer.test", "ordinary-subject", "ordinary-policy@example.test"); e != nil {
		t.Fatal(e)
	}
	var before int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM auth_sessions WHERE user_id=$1`, admin.User.ID).Scan(&before); e != nil {
		t.Fatal(e)
	}
	if _, e = s.LoginOIDCWith(ctx, "https://issuer.test", "admin-subject", OIDCLoginOptions{RefusePlatformAdmin: true}); !errors.Is(e, ErrAuthenticationStrength) {
		t.Fatal("admin OIDC session without admin strength", e)
	}
	var after int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM auth_sessions WHERE user_id=$1`, admin.User.ID).Scan(&after); e != nil || after != before {
		t.Fatal("refused login created a session", before, after, e)
	}
	if _, e = s.LoginOIDCWith(ctx, "https://issuer.test", "ordinary-subject", OIDCLoginOptions{RefusePlatformAdmin: true}); e != nil {
		t.Fatal("ordinary OIDC session refused by the admin requirement", e)
	}

	// AuthenticatedAt becomes the session's authentication time (capped at
	// now), which FreshSession compares against max_auth_age.
	old, e := s.LoginOIDCWith(ctx, "https://issuer.test", "ordinary-subject", OIDCLoginOptions{AuthenticatedAt: time.Now().Add(-2 * time.Hour)})
	if e != nil {
		t.Fatal(e)
	}
	oldPrincipal, e := s.Authenticate(ctx, old.SessionToken)
	if e != nil {
		t.Fatal(e)
	}
	if fresh, e := s.FreshSession(ctx, oldPrincipal.SessionID, time.Hour); e != nil || fresh {
		t.Fatal("two-hour-old authentication fresh within an hour", fresh, e)
	}
	if fresh, e := s.FreshSession(ctx, oldPrincipal.SessionID, 3*time.Hour); e != nil || !fresh {
		t.Fatal("two-hour-old authentication stale within three hours", fresh, e)
	}
	// The session lifetime still starts now.
	if time.Until(oldPrincipal.ExpiresAt) < 11*time.Hour {
		t.Fatal("expiry derived from auth_time", oldPrincipal.ExpiresAt)
	}
	future, e := s.LoginOIDCWith(ctx, "https://issuer.test", "ordinary-subject", OIDCLoginOptions{AuthenticatedAt: time.Now().Add(time.Hour)})
	if e != nil {
		t.Fatal(e)
	}
	var futureCapped bool
	if e = db.QueryRowContext(ctx, `SELECT created_at<=clock_timestamp() FROM auth_sessions WHERE user_id=$1 AND expires_at=$2`, ordinary.UserID, future.ExpiresAt).Scan(&futureCapped); e != nil || !futureCapped {
		t.Fatal("future auth_time not capped at now", e)
	}
	current, e := s.Login(ctx, "ordinary-policy@example.test", "ordinary account password")
	if e != nil {
		t.Fatal(e)
	}
	principal, e := s.Authenticate(ctx, current.SessionToken)
	if e != nil {
		t.Fatal(e)
	}
	if fresh, e := s.FreshSession(ctx, principal.SessionID, time.Minute); e != nil || !fresh {
		t.Fatal("new password session not fresh", fresh, e)
	}
	if e = s.Logout(ctx, current.SessionToken); e != nil {
		t.Fatal(e)
	}
	if _, e := s.FreshSession(ctx, principal.SessionID, time.Minute); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("revoked session reported", e)
	}
	if _, e := s.FreshSession(ctx, principal.SessionID, 0); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("zero max age accepted", e)
	}
}

// TestDisableSerializesWithOwnerMutations: two platform administrators
// concurrently disable the two enabled owners of one project, or one disables
// an owner while the other removes the remaining owner. Every admin mutation
// takes the provisioning advisory lock before any check
// (lockProvisionAdmin), so exactly one succeeds and the project keeps an
// enabled owner.
func TestDisableSerializesWithOwnerMutations(t *testing.T) {
	s, db, ctx, _, admin := setup(t)
	// A second platform administrator with its own session. Direct SQL only
	// simulates an authority no API grants.
	second, e := s.Provision(ctx, admin.SessionToken, provisionKey(t), "user.create", ProvisionSpec{Email: "second-admin@example.test"}, "second admin password")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_users SET platform_admin=true WHERE id=$1`, second.UserID); e != nil {
		t.Fatal(e)
	}
	secondLogin, e := s.Login(ctx, "second-admin@example.test", "second admin password")
	if e != nil {
		t.Fatal(e)
	}
	tokens := []string{admin.SessionToken, secondLogin.SessionToken}
	for round := 0; round < 8; round++ {
		var owners [2]string
		for i := range owners {
			u, e := s.Provision(ctx, admin.SessionToken, provisionKey(t), "user.create", ProvisionSpec{Email: "owner-" + string(rune('a'+round)) + string(rune('0'+i)) + "@example.test"}, "race owner password")
			if e != nil {
				t.Fatal(e)
			}
			owners[i] = u.UserID
		}
		p, e := s.Provision(ctx, admin.SessionToken, provisionKey(t), "project.create", ProvisionSpec{Name: "Race", OwnerID: owners[0]}, "")
		if e != nil {
			t.Fatal(e)
		}
		if _, e = s.Provision(ctx, admin.SessionToken, provisionKey(t), "member.set", ProvisionSpec{ProjectID: p.ProjectID, UserID: owners[1], Role: "owner"}, ""); e != nil {
			t.Fatal(e)
		}
		// Even rounds: disable both owners. Odd rounds: disable one, remove the other.
		second := ProvisionSpec{UserID: owners[1]}
		secondAction := "user.disable"
		if round%2 == 1 {
			second, secondAction = ProvisionSpec{ProjectID: p.ProjectID, UserID: owners[1]}, "member.remove"
		}
		calls := []struct {
			action string
			spec   ProvisionSpec
		}{{"user.disable", ProvisionSpec{UserID: owners[0]}}, {secondAction, second}}
		start := make(chan struct{})
		results := make(chan error, 2)
		var wg sync.WaitGroup
		for i, c := range calls {
			key := provisionKey(t)
			wg.Add(1)
			go func(token, action, key string, spec ProvisionSpec) {
				defer wg.Done()
				<-start
				_, e := s.Provision(ctx, token, key, action, spec, "")
				results <- e
			}(tokens[i], c.action, key, c.spec)
		}
		close(start)
		wg.Wait()
		close(results)
		success, conflict := 0, 0
		for e := range results {
			switch {
			case e == nil:
				success++
			case errors.Is(e, ErrProvisionConflict):
				conflict++
			default:
				t.Fatal(e)
			}
		}
		var enabledOwners int
		if e = db.QueryRowContext(ctx, `SELECT count(*) FROM project_memberships m JOIN auth_users u ON u.id=m.user_id WHERE m.project_id=$1 AND m.role='owner' AND u.disabled_at IS NULL`, p.ProjectID).Scan(&enabledOwners); e != nil {
			t.Fatal(e)
		}
		if success != 1 || conflict != 1 || enabledOwners != 1 {
			t.Fatalf("round %d (%s): success=%d conflict=%d enabled owners=%d", round, secondAction, success, conflict, enabledOwners)
		}
	}
}
