//go:build integration

package auth

import (
	"errors"
	"sync"
	"testing"
)

const oldPassword = "correct horse battery staple"
const nextPassword = "different horse battery staple"

func TestPasswordChangeRevokesSessionsPreservesAccounts(t *testing.T) {
	s, db, ctx, _, login := setup(t)
	second, err := s.Login(ctx, login.User.Email, oldPassword)
	if err != nil {
		t.Fatal(err)
	}
	otherID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	encoded, err := s.hashPassword(ctx, oldPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `INSERT INTO auth_users(id,email,password_hash) VALUES($1,'other@example.com',$2)`, otherID, encoded); err != nil {
		t.Fatal(err)
	}
	other, err := s.Login(ctx, "other@example.com", oldPassword)
	if err != nil {
		t.Fatal(err)
	}
	var memberships int
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM project_memberships WHERE user_id=$1`, login.User.ID).Scan(&memberships); err != nil {
		t.Fatal(err)
	}
	receipt, err := s.ChangePassword(ctx, login.SessionToken, oldPassword, nextPassword)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.UserID != login.User.ID || receipt.Method != "self_service" || receipt.ID == "" || receipt.CreatedAt.IsZero() {
		t.Fatal("invalid audit receipt")
	}
	for _, token := range []string{login.SessionToken, second.SessionToken} {
		if _, err = s.Authenticate(ctx, token); !errors.Is(err, ErrUnauthorized) {
			t.Fatal("session survived", err)
		}
	}
	if _, err = s.Login(ctx, login.User.Email, oldPassword); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("old password accepted", err)
	}
	if _, err = s.Login(ctx, login.User.Email, nextPassword); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Authenticate(ctx, other.SessionToken); err != nil {
		t.Fatal("other user changed", err)
	}
	var after int
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM project_memberships WHERE user_id=$1`, login.User.ID).Scan(&after); err != nil || after != memberships {
		t.Fatal("memberships changed", err)
	}
}

func TestPasswordChangeRejectsInvalidAuthority(t *testing.T) {
	for _, state := range []string{"wrong_password", "revoked", "expired", "disabled", "equal"} {
		t.Run(state, func(t *testing.T) {
			s, db, ctx, _, login := setup(t)
			current, next := oldPassword, nextPassword
			var query string
			switch state {
			case "wrong_password":
				current = "not the current password"
			case "revoked":
				query = `UPDATE auth_sessions SET revoked_at=clock_timestamp()`
			case "expired":
				query = `UPDATE auth_sessions SET expires_at=clock_timestamp()-interval '1 second'`
			case "disabled":
				query = `UPDATE auth_users SET disabled_at=clock_timestamp()`
			case "equal":
				next = oldPassword
			}
			if query != "" {
				if _, err := db.ExecContext(ctx, query); err != nil {
					t.Fatal(err)
				}
			}
			_, err := s.ChangePassword(ctx, login.SessionToken, current, next)
			want := ErrUnauthorized
			if state == "equal" {
				want = ErrInvalidInput
			}
			if !errors.Is(err, want) {
				t.Fatal(err)
			}
			var count int
			if err = db.QueryRowContext(ctx, `SELECT count(*) FROM auth_password_changes`).Scan(&count); err != nil || count != 0 {
				t.Fatal("unexpected audit", err)
			}
		})
	}
}

func TestPasswordRecoveryEligibilityAndRollback(t *testing.T) {
	for _, state := range []string{"valid", "missing", "disabled", "nonadmin", "audit_failure"} {
		t.Run(state, func(t *testing.T) {
			s, db, ctx, _, login := setup(t)
			email := login.User.Email
			switch state {
			case "missing":
				email = "missing@example.com"
			case "disabled":
				if _, e := db.ExecContext(ctx, `UPDATE auth_users SET disabled_at=clock_timestamp()`); e != nil {
					t.Fatal(e)
				}
			case "nonadmin":
				if _, e := db.ExecContext(ctx, `UPDATE auth_users SET platform_admin=false`); e != nil {
					t.Fatal(e)
				}
			case "audit_failure":
				if _, e := db.ExecContext(ctx, `ALTER TABLE auth_password_changes ADD CONSTRAINT reject_test CHECK(false)`); e != nil {
					t.Fatal(e)
				}
			}
			r, err := s.RecoverLocalAdministrator(ctx, email, nextPassword)
			if state == "valid" {
				if err != nil || r.Method != "local_administrator" || r.UserID != login.User.ID {
					t.Fatal(r, err)
				}
				if _, err = s.Authenticate(ctx, login.SessionToken); !errors.Is(err, ErrUnauthorized) {
					t.Fatal("session survived", err)
				}
				if _, err = s.Login(ctx, email, nextPassword); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil {
				t.Fatal("recovery unexpectedly succeeded")
			}
			if state == "audit_failure" {
				if _, err = s.Authenticate(ctx, login.SessionToken); err != nil {
					t.Fatal("rollback revoked session", err)
				}
				if _, err = s.Login(ctx, email, oldPassword); err != nil {
					t.Fatal("rollback changed password", err)
				}
			}
		})
	}
}

func TestPasswordSimultaneousChangeOnlyOneWins(t *testing.T) {
	s, db, ctx, _, login := setup(t)
	start := make(chan struct{})
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			<-start
			_, err := s.ChangePassword(ctx, login.SessionToken, oldPassword, nextPassword)
			results <- err
		}()
	}
	close(start)
	successes := 0
	for i := 0; i < 2; i++ {
		err := <-results
		if err == nil {
			successes++
		} else if !errors.Is(err, ErrUnauthorized) {
			t.Fatal(err)
		}
	}
	if successes != 1 {
		t.Fatal("changes committed", successes)
	}
	var count int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM auth_password_changes`).Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
}

func TestPasswordRecoverySerializesConcurrentLogin(t *testing.T) {
	s, _, ctx, _, login := setup(t)
	// A successful old-password login must either precede recovery and be revoked,
	// or observe the changed hash under Login's user lock and fail.
	var wg sync.WaitGroup
	wg.Add(2)
	start := make(chan struct{})
	var logged LoginResult
	var loginErr, recoveryErr error
	go func() { defer wg.Done(); <-start; logged, loginErr = s.Login(ctx, login.User.Email, oldPassword) }()
	go func() {
		defer wg.Done()
		<-start
		_, recoveryErr = s.RecoverLocalAdministrator(ctx, login.User.Email, nextPassword)
	}()
	close(start)
	wg.Wait()
	if recoveryErr != nil {
		t.Fatal(recoveryErr)
	}
	if loginErr != nil && !errors.Is(loginErr, ErrUnauthorized) {
		t.Fatal(loginErr)
	}
	if loginErr == nil {
		if _, err := s.Authenticate(ctx, logged.SessionToken); !errors.Is(err, ErrUnauthorized) {
			t.Fatal("old login survived recovery", err)
		}
	}
	if _, err := s.Login(ctx, login.User.Email, nextPassword); err != nil {
		t.Fatal(err)
	}
}
