//go:build integration

package auth

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestOIDCMappingLoginAndUnbind(t *testing.T) {
	s, db, ctx, _, login := setup(t)
	issuer, subject := "https://id.example/tenant", "subject-1"
	if _, e := s.LoginOIDC(ctx, issuer, subject); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("unmapped admitted", e)
	}
	if e := s.BindOIDC(ctx, issuer, subject, login.User.Email); e != nil {
		t.Fatal(e)
	}
	if e := s.BindOIDC(ctx, issuer, subject, login.User.Email); e != nil {
		t.Fatal("exact replay", e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO auth_users(id,email,password_hash) VALUES('other','other@example.test','unused')`); e != nil {
		t.Fatal(e)
	}
	if e := s.BindOIDC(ctx, issuer, subject, "other@example.test"); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("rebind admitted", e)
	}
	oidc, e := s.LoginOIDC(ctx, issuer, subject)
	if e != nil || oidc.User.ID != login.User.ID {
		t.Fatal(e)
	}
	if e = s.UnbindOIDC(ctx, issuer, subject); e != nil {
		t.Fatal(e)
	}
	if e = s.UnbindOIDC(ctx, issuer, subject); e != nil {
		t.Fatal("exact unbind retry", e)
	}
	for _, token := range []string{login.SessionToken, oidc.SessionToken} {
		if _, e = s.Authenticate(ctx, token); !errors.Is(e, ErrUnauthorized) {
			t.Fatal("session survived unbind", e)
		}
	}
	if _, e = s.LoginOIDC(ctx, issuer, subject); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("unbound login", e)
	}
	var n int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM auth_oidc_changes`).Scan(&n); e != nil || n != 2 {
		t.Fatal("audit mismatch", n, e)
	}
	if e = s.BindOIDC(ctx, issuer, subject, login.User.Email); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id=$1`, login.User.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.LoginOIDC(ctx, issuer, subject); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("disabled login", e)
	}
	if e = s.UnbindOIDC(ctx, issuer, subject); e != nil {
		t.Fatal("disabled cleanup", e)
	}
}
func TestOIDCConcurrentLoginUnbind(t *testing.T) {
	s, _, ctx, _, login := setup(t)
	issuer, subject := "https://id.example", "sub"
	if e := s.BindOIDC(ctx, issuer, subject, login.User.Email); e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	start := make(chan struct{})
	var result LoginResult
	var le, ue error
	go func() { defer wg.Done(); <-start; result, le = s.LoginOIDC(ctx, issuer, subject) }()
	go func() { defer wg.Done(); <-start; ue = s.UnbindOIDC(ctx, issuer, subject) }()
	close(start)
	wg.Wait()
	if ue != nil {
		t.Fatal(ue)
	}
	if le != nil && !errors.Is(le, ErrUnauthorized) {
		t.Fatal(le)
	}
	if le == nil {
		if _, e := s.Authenticate(ctx, result.SessionToken); !errors.Is(e, ErrUnauthorized) {
			t.Fatal("concurrent session escaped", e)
		}
	}
}
func TestOIDCFlowSingleUseBrowserProviderAndExpiry(t *testing.T) {
	s, db, ctx, _, _ := setup(t)
	provider := strings.Repeat("a", 64)
	state, browser, nonce, verifier := testToken(t), testToken(t), testToken(t), testToken(t)
	if e := s.CreateOIDCFlow(ctx, provider, state, browser, nonce, verifier); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.ConsumeOIDCFlow(ctx, provider, state, testToken(t)); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("wrong browser", e)
	}
	if _, _, e := s.ConsumeOIDCFlow(ctx, strings.Repeat("b", 64), state, browser); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("wrong provider", e)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			defer wg.Done()
			n, v, e := s.ConsumeOIDCFlow(ctx, provider, state, browser)
			if e == nil && (n != nonce || v != verifier) {
				e = ErrInvalidInput
			}
			results <- e
		}()
	}
	wg.Wait()
	close(results)
	wins := 0
	for e := range results {
		if e == nil {
			wins++
		} else if !errors.Is(e, ErrUnauthorized) {
			t.Fatal(e)
		}
	}
	if wins != 1 {
		t.Fatal("flow replay", wins)
	}
	state = testToken(t)
	if e := s.CreateOIDCFlow(ctx, provider, state, browser, nonce, verifier); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE auth_oidc_flows SET expires_at=clock_timestamp()-interval '1 second'`); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.ConsumeOIDCFlow(ctx, provider, state, browser); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("expired flow", e)
	}
	if e := s.CreateOIDCFlow(ctx, provider, testToken(t), browser, nonce, verifier); e != nil {
		t.Fatal(e)
	}
	var count int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM auth_oidc_flows`).Scan(&count); e != nil || count != 1 {
		t.Fatal("expiry prune", e, count)
	}
}
func TestOIDCFlowGlobalCapacity(t *testing.T) {
	s, db, ctx, _, _ := setup(t)
	if _, e := db.ExecContext(ctx, `INSERT INTO auth_oidc_flows(provider_key,state_hash,browser_hash,nonce,verifier,expires_at) SELECT repeat('a',64),decode(lpad(to_hex(n),64,'0'),'hex'),decode(repeat('b',64),'hex'),repeat('x',43),repeat('x',43),clock_timestamp()+interval '5 minutes' FROM generate_series(1,1024) n`); e != nil {
		t.Fatal(e)
	}
	if e := s.CreateOIDCFlow(ctx, strings.Repeat("a", 64), testToken(t), testToken(t), testToken(t), testToken(t)); !errors.Is(e, ErrBusy) {
		t.Fatal("capacity exceeded", e)
	}
}
func TestOIDCUnbindAuditFailureRollsBack(t *testing.T) {
	s, db, ctx, _, login := setup(t)
	issuer, subject := "https://id.example", "sub"
	if e := s.BindOIDC(ctx, issuer, subject, login.User.Email); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `ALTER TABLE auth_oidc_changes ADD CONSTRAINT reject_unbind CHECK(action='bind')`); e != nil {
		t.Fatal(e)
	}
	if e := s.UnbindOIDC(ctx, issuer, subject); e == nil {
		t.Fatal("audit failure accepted")
	}
	if _, e := s.Authenticate(ctx, login.SessionToken); e != nil {
		t.Fatal("session changed on rollback", e)
	}
	if _, e := s.LoginOIDC(ctx, issuer, subject); e != nil {
		t.Fatal("mapping removed on rollback", e)
	}
}
