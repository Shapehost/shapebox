//go:build integration

package auth

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestOIDCAccessMatrixPendingFlowAcrossServices(t *testing.T) {
	first, db, ctx, _, admin := setup(t)
	const issuer, subject = "https://issuer.test", "admin-subject"
	if err := first.BindOIDC(ctx, issuer, subject, admin.User.Email); err != nil {
		t.Fatal(err)
	}
	provider := strings.Repeat("a", 64)
	state, browser, nonce, verifier := testToken(t), testToken(t), testToken(t), testToken(t)
	if err := first.CreateOIDCFlow(ctx, provider, state, browser, nonce, verifier); err != nil {
		t.Fatal(err)
	}
	// A different service can consume the pending flow. Its existence says
	// nothing about the identity's current authority at the end of exchange.
	second := NewService(db)
	n, v, err := second.ConsumeOIDCFlow(ctx, provider, state, browser)
	if err != nil || n != nonce || v != verifier {
		t.Fatal("pending flow lost across services", err)
	}
	if err := first.UnbindOIDC(ctx, issuer, subject); err != nil {
		t.Fatal(err)
	}
	if _, err := second.LoginOIDC(ctx, issuer, subject); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("identity removed during exchange", err)
	}
	if err := first.BindOIDC(ctx, issuer, subject, admin.User.Email); err != nil {
		t.Fatal(err)
	}
	third := NewService(db)
	if _, _, err := third.ConsumeOIDCFlow(ctx, provider, state, browser); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("rebind revived consumed flow", err)
	}
	if _, err := third.Authenticate(ctx, admin.SessionToken); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("rebind revived prior session", err)
	}
}

func TestOIDCAccessMatrixReauthenticationIsSessionScoped(t *testing.T) {
	s, _, ctx, _, admin := setup(t)
	const issuer, subject = "https://issuer.test", "admin-subject"
	if err := s.BindOIDC(ctx, issuer, subject, admin.User.Email); err != nil {
		t.Fatal(err)
	}
	login := func(at time.Time) LoginResult {
		t.Helper()
		result, err := s.LoginOIDCWith(ctx, issuer, subject, OIDCLoginOptions{AuthenticatedAt: at})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	stale := login(time.Now().Add(-time.Hour))
	fresh := login(time.Now())
	if stale.SessionID == fresh.SessionID || stale.SessionToken == fresh.SessionToken || stale.CSRFToken == fresh.CSRFToken {
		t.Fatal("reauthentication reused the old session")
	}
	for _, session := range []LoginResult{stale, fresh} {
		principal, err := s.Authenticate(ctx, session.SessionToken)
		if err != nil || principal.User.ID != admin.User.ID {
			t.Fatal("expected a live administrator session", err)
		}
		ok, err := s.FreshSession(ctx, principal.SessionID, 15*time.Minute)
		if err != nil || ok != (session.SessionID == fresh.SessionID) {
			t.Fatal("freshness crossed sessions", err)
		}
	}
	if err := s.Logout(ctx, fresh.SessionToken); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, fresh.SessionToken); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("logged-out session still live", err)
	}
	if _, err := s.Authenticate(ctx, stale.SessionToken); err != nil {
		t.Fatal("logout affected another session", err)
	}
}
