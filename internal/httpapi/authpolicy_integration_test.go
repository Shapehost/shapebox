//go:build integration

package httpapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/authpolicy"
	"github.com/shapehost/shapebox/internal/config"
)

const policyOrigin = "https://dashboard.test"
const policyIssuer = "https://issuer.test"
const policyPassword = "correct horse battery staple"

// lockedBuffer collects slog output written from handler goroutines.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type policyFixture struct {
	t        *testing.T
	clients  int
	svc      *auth.Service
	h        *Handler
	provider *oidcHTTPProvider
	admin    auth.LoginResult
	user     string // ordinary user ID
	logs     *lockedBuffer
}

// newPolicyFixture builds a TLS handler with a platform administrator and an
// ordinary user, both mapped to OIDC subjects of the fake provider. The
// policy is installed directly, as New installs it from configuration.
func newPolicyFixture(t *testing.T, policy *config.AuthenticationPolicyConfig) *policyFixture {
	t.Helper()
	db, ctx := httpDatabase(t)
	svc := auth.NewService(db)
	token, _ := auth.GenerateToken()
	if err := svc.IssueBootstrap(ctx, token, time.Minute); err != nil {
		t.Fatal(err)
	}
	admin, err := svc.RedeemBootstrap(ctx, token, "admin@example.test", policyPassword, "Admin")
	if err != nil {
		t.Fatal(err)
	}
	created, err := svc.Provision(ctx, admin.SessionToken, strings.Repeat("1", 32), "user.create", auth.ProvisionSpec{Email: "user@example.test"}, policyPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.BindOIDC(ctx, policyIssuer, "admin-subject", "admin@example.test"); err != nil {
		t.Fatal(err)
	}
	if err = svc.BindOIDC(ctx, policyIssuer, "user-subject", "user@example.test"); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Listen: "127.0.0.1:443", ExternalOrigin: policyOrigin, DatabaseURLFile: "/unused", TLSCertFile: "/cert", TLSKeyFile: "/key"}
	hh, err := New(svc, cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := hh.(*Handler)
	h.policy = authpolicy.New(policy)
	p := &oidcHTTPProvider{}
	h.oidc = &oidcLogin{config: config.OIDCConfig{Issuer: policyIssuer}, key: strings.Repeat("a", 64), provider: p}
	logs := &lockedBuffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &policyFixture{t: t, svc: svc, h: h, provider: p, admin: admin, user: created.UserID, logs: logs}
}

func (f *policyFixture) do(method, path, body string, session *http.Cookie, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	f.t.Helper()
	r := httptest.NewRequest(method, policyOrigin+path, strings.NewReader(body))
	r.TLS = &tls.ConnectionState{}
	// A distinct client address per request keeps the per-address login
	// throttle out of a test about authentication policy.
	f.clients++
	r.RemoteAddr = fmt.Sprintf("10.%d.%d.%d:4443", f.clients/65536%256, f.clients/256%256, f.clients%256)
	if method != http.MethodGet {
		r.Header.Set("Origin", policyOrigin)
		r.Header.Set("Content-Type", "application/json")
	}
	if session != nil {
		r.AddCookie(session)
		r.Header.Set("X-CSRF-Token", auth.CSRF(session.Value))
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	return w
}

func (f *policyFixture) sessionFrom(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == f.h.cookie && c.Value != "" {
			return c
		}
	}
	return nil
}

// oidcLogin runs start and callback for subject with the given claims and
// returns the session cookie, or nil with the redirect location on refusal.
func (f *policyFixture) oidcLogin(subject string, claims authpolicy.Claims) (*http.Cookie, string, string) {
	f.t.Helper()
	f.provider.subject, f.provider.claims = subject, claims
	w := f.do("POST", "/v1/oidc/start", "{}", nil)
	if w.Code != 200 {
		f.t.Fatal("start", w.Code, w.Body.String())
	}
	var v map[string]string
	if json.Unmarshal(w.Body.Bytes(), &v) != nil {
		f.t.Fatal("start response")
	}
	u, _ := url.Parse(v["authorization_url"])
	browser := w.Result().Cookies()[0]
	w = f.do("GET", "/v1/oidc/callback?state="+u.Query().Get("state")+"&code=valid-code", "", nil, browser)
	return f.sessionFrom(w), w.Header().Get("Location"), v["authorization_url"]
}

func (f *policyFixture) passwordLogin(email string) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.do("POST", "/v1/login", `{"email":"`+email+`","password":"`+policyPassword+`"}`, nil)
}

func strength(acr string, amr ...string) authpolicy.Claims {
	c := authpolicy.Claims{}
	if acr != "" {
		c.ACR, c.ACRPresent, c.ACRValid = acr, true, true
	}
	if amr != nil {
		c.AMR, c.AMRPresent, c.AMRValid = amr, true, true
	}
	return c
}

func TestAuthenticationPolicyOIDCStrengthAndPasswordSessions(t *testing.T) {
	f := newPolicyFixture(t, &config.AuthenticationPolicyConfig{
		AuthenticationStrength: config.AuthenticationStrength{AcceptedACR: []string{"urn:test:mfa", "urn:test:phr"}, RequiredAMR: []string{"mfa"}},
		PlatformAdmin:          &config.AuthenticationStrength{AcceptedACR: []string{"urn:test:phr"}, RequiredAMR: []string{"hwk"}},
		PasswordSessions:       config.PasswordSessionsRefusePlatformAdmin,
	})
	malformedAMR := strength("urn:test:mfa")
	malformedAMR.AMRPresent = true
	for _, tc := range []struct {
		name    string
		subject string
		claims  authpolicy.Claims
		reason  string
	}{
		{"no strength claims", "user-subject", authpolicy.Claims{}, "acr_missing"},
		{"acr not accepted", "user-subject", strength("urn:test:pwd", "mfa"), "acr_not_accepted"},
		{"amr missing", "user-subject", strength("urn:test:mfa"), "amr_missing"},
		{"amr without mfa", "user-subject", strength("urn:test:mfa", "pwd"), "amr_incomplete"},
		{"amr malformed", "user-subject", malformedAMR, "amr_malformed"},
		{"admin with base strength only", "admin-subject", strength("urn:test:mfa", "pwd", "mfa"), "platform_admin_acr_not_accepted"},
		{"admin without hardware key", "admin-subject", strength("urn:test:phr", "mfa"), "platform_admin_amr_incomplete"},
	} {
		t.Run("refused "+tc.name, func(t *testing.T) {
			session, location, _ := f.oidcLogin(tc.subject, tc.claims)
			if session != nil || location != "/login#oidc-error" {
				t.Fatal("login accepted", location)
			}
			if !strings.Contains(f.logs.String(), "reason="+tc.reason) {
				t.Fatalf("refusal %s not logged: %s", tc.reason, f.logs.String())
			}
		})
	}
	user, location, _ := f.oidcLogin("user-subject", strength("urn:test:mfa", "pwd", "mfa"))
	if user == nil || location != "/" {
		t.Fatal("ordinary user with MFA refused", location)
	}
	if w := f.do("GET", "/v1/session", "", user); w.Code != 200 {
		t.Fatal("session", w.Code)
	}
	// The stricter administrator requirement does not apply to ordinary users.
	if user2, _, _ := f.oidcLogin("user-subject", strength("urn:test:mfa", "mfa")); user2 == nil {
		t.Fatal("ordinary user held to the administrator requirement")
	}
	admin, location, _ := f.oidcLogin("admin-subject", strength("urn:test:phr", "pwd", "mfa", "hwk"))
	if admin == nil || location != "/" {
		t.Fatal("administrator with phishing-resistant MFA refused", location)
	}
	if w := f.do("GET", "/v1/admin/users", "", admin); w.Code != 200 {
		t.Fatal("admin inventory", w.Code)
	}
	// Local password sessions: ordinary accounts may still use them, platform
	// administrators may not (after the password is verified).
	if w := f.passwordLogin("user@example.test"); w.Code != 200 {
		t.Fatal("ordinary password login", w.Code)
	}
	w := f.passwordLogin("admin@example.test")
	if w.Code != 403 || !strings.Contains(w.Body.String(), `"password_session_refused"`) || f.sessionFrom(w) != nil {
		t.Fatal("admin password session", w.Code, w.Body.String())
	}
	if w = f.do("POST", "/v1/login", `{"email":"admin@example.test","password":"a wrong password entirely"}`, nil); w.Code != 401 {
		t.Fatal("wrong admin password disclosed the policy", w.Code)
	}
	// Refusal logs carry only typed reasons: no subject, claim value, email,
	// token or cookie.
	logs := f.logs.String()
	for _, secret := range []string{"user-subject", "admin-subject", "urn:test", "hwk", "@example.test", user.Value, admin.Value, "valid-code"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("log contains %q: %s", secret, logs)
		}
	}
	if !strings.Contains(logs, "stage=password_login") || !strings.Contains(logs, "reason=password_session_refused") {
		t.Fatal("password refusal not logged", logs)
	}
}

func TestAuthenticationPolicyRefuseAllPasswordSessions(t *testing.T) {
	f := newPolicyFixture(t, &config.AuthenticationPolicyConfig{AuthenticationStrength: config.AuthenticationStrength{RequiredAMR: []string{"mfa"}}, PasswordSessions: config.PasswordSessionsRefuse})
	for _, body := range []string{`{"email":"user@example.test","password":"` + policyPassword + `"}`, `{"email":"nobody@example.test","password":"` + policyPassword + `"}`, `{"email":"user@example.test","password":"a wrong password entirely"}`} {
		// Every account answers identically, before any lookup.
		if w := f.do("POST", "/v1/login", body, nil); w.Code != 403 || !strings.Contains(w.Body.String(), "password_session_refused") {
			t.Fatal("password login", w.Code, w.Body.String())
		}
	}
	if session, _, _ := f.oidcLogin("user-subject", strength("", "pwd", "mfa")); session == nil {
		t.Fatal("OIDC with mfa refused")
	}
}

func TestAuthenticationPolicyStepUpForSensitiveActions(t *testing.T) {
	f := newPolicyFixture(t, &config.AuthenticationPolicyConfig{MaxAuthAgeSeconds: 600})
	// max_age makes OIDC Core require auth_time.
	if session, _, _ := f.oidcLogin("admin-subject", authpolicy.Claims{}); session != nil || !strings.Contains(f.logs.String(), "reason=auth_time_missing") {
		t.Fatal("token without auth_time accepted")
	}
	old := authpolicy.Claims{AuthTimePresent: true, AuthTimeValid: true, AuthTime: time.Now().Add(-time.Hour)}
	stale, location, _ := f.oidcLogin("admin-subject", old)
	if stale == nil || location != "/" {
		t.Fatal("old auth_time refused at login", location)
	}
	// Reads and other non-sensitive routes keep working.
	if w := f.do("GET", "/v1/session", "", stale); w.Code != 200 {
		t.Fatal("session", w.Code)
	}
	if w := f.do("GET", "/v1/admin/users", "", stale); w.Code != 200 {
		t.Fatal("admin read", w.Code)
	}
	disable := "/v1/admin/users/" + f.user + "/disable"
	body := `{"key":"` + strings.Repeat("2", 32) + `","spec":{}}`
	for _, route := range [][2]string{{disable, body}, {authzTeardownPath, authzTeardownBody}, {"/v1/nodes/node-a/revoke", "{}"}, {"/v1/admin/users", `{"key":"` + strings.Repeat("3", 32) + `","spec":{"email":"new@example.test"},"password":"` + policyPassword + `"}`}} {
		w := f.do("POST", route[0], route[1], stale)
		if w.Code != 401 || !strings.Contains(w.Body.String(), `"reauthentication_required"`) {
			t.Fatal("stale sensitive action", route[0], w.Code, w.Body.String())
		}
	}
	if !strings.Contains(f.logs.String(), "stage=sensitive_action") || !strings.Contains(f.logs.String(), "user="+f.admin.User.ID) {
		t.Fatal("step-up refusal not logged", f.logs.String())
	}
	// The refusal did not end the session or change the account.
	if w := f.do("GET", "/v1/session", "", stale); w.Code != 200 {
		t.Fatal("step-up refusal ended the session", w.Code)
	}
	// A fresh authentication (the provider honoured max_age) may act.
	recent := authpolicy.Claims{AuthTimePresent: true, AuthTimeValid: true, AuthTime: time.Now().Add(-30 * time.Second)}
	fresh, _, authURL := f.oidcLogin("admin-subject", recent)
	if fresh == nil {
		t.Fatal("recent auth_time refused")
	}
	_ = authURL // the fake provider builds its own URL; oidclogin tests pin max_age
	if w := f.do("POST", authzTeardownPath, authzTeardownBody, fresh); w.Code != 404 || !strings.Contains(w.Body.String(), `"not_found"`) {
		t.Fatal("teardown approval without an inbox", w.Code, w.Body.String())
	}
	if w := f.do("POST", disable, body, fresh); w.Code != 200 {
		t.Fatal("fresh sensitive action", w.Code, w.Body.String())
	}
	// Password sessions carry their login time; ageing one past max_auth_age
	// refuses sensitive actions but not logout.
	w := f.passwordLogin("admin@example.test")
	password := f.sessionFrom(w)
	if password == nil {
		t.Fatal("password login", w.Code)
	}
	if w = f.do("POST", "/v1/admin/projects", `{"key":"`+strings.Repeat("4", 32)+`","spec":{"name":"Fresh","owner_id":"`+f.admin.User.ID+`"}}`, password); w.Code != 200 {
		t.Fatal("fresh password session refused", w.Code, w.Body.String())
	}
	if _, err := f.svc.Database().ExecContext(context.Background(), `UPDATE auth_sessions SET created_at=created_at-interval '11 minutes' WHERE user_id=$1`, f.admin.User.ID); err != nil {
		t.Fatal(err)
	}
	if w = f.do("POST", "/v1/admin/projects", `{"key":"`+strings.Repeat("5", 32)+`","spec":{"name":"Stale","owner_id":"`+f.admin.User.ID+`"}}`, password); w.Code != 401 {
		t.Fatal("aged password session acted", w.Code)
	}
	if w = f.do("POST", "/v1/logout", "{}", password); w.Code != 204 {
		t.Fatal("logout needs step-up", w.Code)
	}
}

// Without authentication_policy nothing changes: tokens without strength
// claims sign in, administrators use passwords, and old sessions act.
func TestAuthenticationPolicyAbsentIsUnchanged(t *testing.T) {
	f := newPolicyFixture(t, nil)
	if session, location, _ := f.oidcLogin("admin-subject", authpolicy.Claims{}); session == nil || location != "/" {
		t.Fatal("OIDC without claims refused", location)
	}
	w := f.passwordLogin("admin@example.test")
	session := f.sessionFrom(w)
	if session == nil {
		t.Fatal("admin password login", w.Code)
	}
	if _, err := f.svc.Database().ExecContext(context.Background(), `UPDATE auth_sessions SET created_at=created_at-interval '11 hours' WHERE user_id=$1`, f.admin.User.ID); err != nil {
		t.Fatal(err)
	}
	if w = f.do("POST", "/v1/admin/users/"+f.user+"/disable", `{"key":"`+strings.Repeat("6", 32)+`","spec":{}}`, session); w.Code != 200 {
		t.Fatal("old session refused without policy", w.Code, w.Body.String())
	}
	if strings.Contains(f.logs.String(), "authentication_policy") {
		t.Fatal("policy logged without policy", f.logs.String())
	}
}

// Disabling an account over HTTP revokes its live browser sessions at once.
func TestAccountDisableOverHTTPRevokesSessions(t *testing.T) {
	f := newPolicyFixture(t, nil)
	victim, _, _ := f.oidcLogin("user-subject", authpolicy.Claims{})
	w := f.passwordLogin("user@example.test")
	second := f.sessionFrom(w)
	if victim == nil || second == nil {
		t.Fatal("logins")
	}
	admin := &http.Cookie{Name: f.h.cookie, Value: f.admin.SessionToken}
	// Ordinary users cannot use the route; the route user comes from the path.
	if w = f.do("POST", "/v1/admin/users/"+f.user+"/disable", `{"key":"`+strings.Repeat("7", 32)+`","spec":{}}`, victim); w.Code != 401 {
		t.Fatal("ordinary user disabled an account", w.Code)
	}
	if w = f.do("POST", "/v1/admin/users/"+f.user+"/disable", `{"key":"`+strings.Repeat("8", 32)+`","spec":{"user_id":"`+f.admin.User.ID+`"}}`, admin); w.Code != 400 {
		t.Fatal("spec user accepted", w.Code)
	}
	if w = f.do("POST", "/v1/admin/users/"+f.user+"/disable", `{"key":"`+strings.Repeat("9", 32)+`","spec":{}}`, admin); w.Code != 200 {
		t.Fatal("disable", w.Code, w.Body.String())
	}
	for _, c := range []*http.Cookie{victim, second} {
		if w = f.do("GET", "/v1/session", "", c); w.Code != 401 {
			t.Fatal("disabled account session alive", w.Code)
		}
	}
	if _, location, _ := f.oidcLogin("user-subject", authpolicy.Claims{}); location != "/login#oidc-error" {
		t.Fatal("disabled account signed in through OIDC")
	}
	if w = f.passwordLogin("user@example.test"); w.Code != 401 {
		t.Fatal("disabled account signed in with password", w.Code)
	}
	if !strings.Contains(f.logs.String(), "account_administration") || !strings.Contains(f.logs.String(), "user="+f.user) || !strings.Contains(f.logs.String(), "actor="+f.admin.User.ID) {
		t.Fatal("disable not logged", f.logs.String())
	}
	if w = f.do("GET", "/v1/admin/users", "", admin); w.Code != 200 || !strings.Contains(w.Body.String(), `"disabled":true`) {
		t.Fatal("inventory", w.Body.String())
	}
}
