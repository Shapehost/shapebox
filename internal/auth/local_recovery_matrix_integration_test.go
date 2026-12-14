//go:build integration

package auth

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// A password reset revokes the administrator's local sessions regardless
// of their sign-in method. It doesn't remove identity bindings or roles.
func TestLocalRecoverySessionMatrix(t *testing.T) {
	for _, bound := range []bool{false, true} {
		name := "password_only"
		if bound {
			name = "also_bound"
		}
		t.Run(name, func(t *testing.T) {
			s, db, ctx, _, admin := setup(t)
			observer := NewService(db)
			projects, err := s.Projects(ctx, admin.SessionToken)
			if err != nil || len(projects) != 1 || projects[0].Role != "owner" {
				t.Fatal("bootstrap membership", err)
			}
			const email, password = "ordinary@example.test", "ordinary independent account"
			provision := func(action string, spec ProvisionSpec, pw string) ProvisionReceipt {
				t.Helper()
				key, err := identifier()
				if err != nil {
					t.Fatal(err)
				}
				r, err := s.Provision(ctx, admin.SessionToken, key, action, spec, pw)
				if err != nil {
					t.Fatal(action, err)
				}
				return r
			}
			user := provision("user.create", ProvisionSpec{Email: email}, password)
			provision("member.set", ProvisionSpec{UserID: user.UserID, ProjectID: projects[0].ID, Role: "admin"}, "")
			other, err := observer.Login(ctx, email, password)
			if err != nil {
				t.Fatal(err)
			}
			// A project administrator is ineligible for platform recovery.
			if _, err = s.RecoverLocalAdministrator(ctx, email, nextPassword); !errors.Is(err, ErrUnauthorized) {
				t.Fatal("ordinary account recovery", err)
			}
			sessions := []LoginResult{admin}
			second, err := observer.Login(ctx, admin.User.Email, oldPassword)
			if err != nil {
				t.Fatal(err)
			}
			sessions = append(sessions, second)
			const issuer, subject = "https://issuer.test", "admin-subject"
			if bound {
				if err = s.BindOIDC(ctx, issuer, subject, admin.User.Email); err != nil {
					t.Fatal(err)
				}
				oidc, err := observer.LoginOIDC(ctx, issuer, subject)
				if err != nil {
					t.Fatal(err)
				}
				sessions = append(sessions, oidc)
			}
			for _, login := range sessions {
				if _, err = observer.AdminInventory(ctx, login.SessionToken, "users", ""); err != nil {
					t.Fatal("expected admin before recovery", err)
				}
			}
			receipt, err := s.RecoverLocalAdministrator(ctx, admin.User.Email, nextPassword)
			if err != nil || receipt.UserID != admin.User.ID || receipt.Method != "local_administrator" {
				t.Fatal("recovery receipt", err)
			}
			for _, login := range sessions {
				if _, err = observer.Authenticate(ctx, login.SessionToken); !errors.Is(err, ErrUnauthorized) {
					t.Fatal("surviving administrator login", err)
				}
				if _, err = observer.FreshSession(ctx, login.SessionID, time.Minute); !errors.Is(err, ErrUnauthorized) {
					t.Fatal("surviving session freshness", err)
				}
				if _, err = observer.AdminInventory(ctx, login.SessionToken, "users", ""); !errors.Is(err, ErrUnauthorized) {
					t.Fatal("surviving inventory access", err)
				}
			}
			if _, err = observer.Login(ctx, admin.User.Email, oldPassword); !errors.Is(err, ErrUnauthorized) {
				t.Fatal("prior password accepted", err)
			}
			reset, err := observer.Login(ctx, admin.User.Email, nextPassword)
			if err != nil || !reset.User.PlatformAdmin || reset.User.ID != admin.User.ID {
				t.Fatal("new password login", err)
			}
			if got, err := observer.Projects(ctx, reset.SessionToken); err != nil || !slices.Equal(got, projects) {
				t.Fatal("administrator memberships changed", err)
			}
			if bound {
				fresh, err := observer.LoginOIDC(ctx, issuer, subject)
				if err != nil || fresh.User.ID != admin.User.ID {
					t.Fatal("binding lost", err)
				}
			}
			if got, err := observer.Projects(ctx, other.SessionToken); err != nil || len(got) != 1 || got[0].Role != "admin" || got[0].ID != projects[0].ID {
				t.Fatal("other session or role changed", err)
			}
			if _, err = observer.AdminInventory(ctx, other.SessionToken, "users", ""); !errors.Is(err, ErrUnauthorized) {
				t.Fatal("project admin gained platform access", err)
			}
			if _, err = observer.Login(ctx, email, password); err != nil {
				t.Fatal("ordinary password changed", err)
			}
			var n int
			if err = db.QueryRowContext(ctx, "SELECT count(*) FROM auth_password_changes").Scan(&n); err != nil || n != 1 {
				t.Fatal("change row count", n, err)
			}
		})
	}
}

// Simulate a change in recovery eligibility between the initial lookup and
// the locked write. Wait for this fixture's blocked session before committing.
func TestLocalRecoveryRechecksAuthorityAfterWait(t *testing.T) {
	for _, change := range []string{"demoted", "disabled"} {
		t.Run(change, func(t *testing.T) {
			s, db, ctx, _, admin := setup(t)
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			var pid int
			var hash string
			if err = tx.QueryRowContext(ctx, "SELECT pg_backend_pid(), password_hash FROM auth_users WHERE id=$1 FOR UPDATE", admin.User.ID).Scan(&pid, &hash); err != nil {
				t.Fatal(err)
			}
			stmt := "UPDATE auth_users SET platform_admin=false WHERE id=$1"
			if change == "disabled" {
				stmt = "UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id=$1"
			}
			if _, err = tx.ExecContext(ctx, stmt, admin.User.ID); err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			go func() {
				_, err := s.RecoverLocalAdministrator(ctx, admin.User.Email, nextPassword)
				result <- err
			}()
			deadline := time.Now().Add(10 * time.Second)
			for {
				var waiting bool
				if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity
                    WHERE datname=current_database() AND application_name=current_setting('application_name')
                    AND wait_event_type='Lock' AND $1=ANY(pg_blocking_pids(pid))
                    AND query LIKE '%auth_users%FOR UPDATE%')`, pid).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
				if waiting {
					break
				}
				select {
				case err := <-result:
					t.Fatal("recovery completed before locked recheck", err)
				case <-time.After(10 * time.Millisecond):
				}
				if time.Now().After(deadline) {
					t.Fatal("no recovery lock wait observed")
				}
			}
			if err = tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if err = <-result; !errors.Is(err, ErrUnauthorized) {
				t.Fatal("recovery after eligibility changed", err)
			}
			var unchanged bool
			if err = db.QueryRowContext(ctx, `SELECT password_hash=$2 AND NOT EXISTS (SELECT 1 FROM auth_password_changes WHERE user_id=$1)
                AND NOT EXISTS (SELECT 1 FROM auth_sessions WHERE user_id=$1 AND revoked_at IS NOT NULL)
                FROM auth_users WHERE id=$1`, admin.User.ID, hash).Scan(&unchanged); err != nil || !unchanged {
				t.Fatal("refusal changed credential, receipt or revocation state", err)
			}
		})
	}
}
