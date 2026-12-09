//go:build integration

package httpapi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/authpolicy"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/oidclogin"
)

type oidcHTTPProvider struct {
	subject string
	claims  authpolicy.Claims
	calls   int
}

func (p *oidcHTTPProvider) AuthURL(state, nonce, verifier string) string {
	return "https://issuer.test/auth?state=" + state
}
func (p *oidcHTTPProvider) VerifyIdentity(_ context.Context, code, nonce, verifier string) (oidclogin.Identity, error) {
	p.calls++
	if code != "valid-code" || nonce == "" || verifier == "" {
		return oidclogin.Identity{}, errors.New("rejected")
	}
	return oidclogin.Identity{Subject: p.subject, Claims: p.claims}, nil
}

func TestOIDCHTTPBrowserBindingReplayAndLocalFallback(t *testing.T) {
	db, ctx := httpDatabase(t)
	svc := auth.NewService(db)
	token, _ := auth.GenerateToken()
	if err := svc.IssueBootstrap(ctx, token, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RedeemBootstrap(ctx, token, "oidc@example.test", "correct horse battery staple", "OIDC lab"); err != nil {
		t.Fatal(err)
	}
	if err := svc.BindOIDC(ctx, "https://issuer.test", "operator", "oidc@example.test"); err != nil {
		t.Fatal(err)
	}
	hh, err := New(svc, config.Config{Listen: "127.0.0.1:443", ExternalOrigin: "https://dashboard.test", DatabaseURLFile: "/unused", TLSCertFile: "/cert", TLSKeyFile: "/key"})
	if err != nil {
		t.Fatal(err)
	}
	h := hh.(*Handler)
	p := &oidcHTTPProvider{subject: "operator"}
	h.oidc = &oidcLogin{config: config.OIDCConfig{Issuer: "https://issuer.test"}, key: strings.Repeat("a", 64), provider: p}
	request := func(method, path, body, origin string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://dashboard.test"+path, strings.NewReader(body))
		r.TLS = &tls.ConnectionState{}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		r.Header.Set("Content-Type", "application/json")
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	start := func() (string, *http.Cookie) {
		t.Helper()
		w := request("POST", "/v1/oidc/start", "{}", "https://dashboard.test")
		if w.Code != 200 {
			t.Fatal("start", w.Code)
		}
		var v map[string]string
		if json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatal("response")
		}
		u, e := url.Parse(v["authorization_url"])
		if e != nil {
			t.Fatal(e)
		}
		cc := w.Result().Cookies()
		if len(cc) != 1 || !cc[0].Secure || !cc[0].HttpOnly || cc[0].SameSite != http.SameSiteLaxMode {
			t.Fatal("browser cookie")
		}
		return u.Query().Get("state"), cc[0]
	}
	if w := request("POST", "/v1/oidc/start", "{}", "https://evil.test"); w.Code != 403 {
		t.Fatal("cross-origin start")
	}
	r := httptest.NewRequest("POST", "https://dashboard.test/v1/oidc/start", strings.NewReader("{}"))
	r.TLS = &tls.ConnectionState{}
	r.Header.Set("Origin", "https://dashboard.test")
	r.Header.Set("Content-Type", "text/plain")
	denied := httptest.NewRecorder()
	h.ServeHTTP(denied, r)
	if denied.Code != 415 {
		t.Fatal("non-JSON start accepted")
	}
	state, cookie := start()
	path := "/v1/oidc/callback?state=" + state + "&code=valid-code"
	for _, cc := range [][]*http.Cookie{nil, {{Name: oidcBrowserCookie, Value: strings.Repeat("x", 43)}}, {cookie, cookie}} {
		w := request("GET", path, "", "", cc...)
		if w.Code != 303 || w.Header().Get("Location") != "/login#oidc-error" || p.calls != 0 {
			t.Fatal("unbound callback")
		}
	}
	w := request("GET", path, "", "", cookie)
	if w.Code != 303 || w.Header().Get("Location") != "/" || p.calls != 1 {
		t.Fatal("login")
	}
	var session *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == h.cookie {
			session = c
		}
	}
	if session == nil {
		t.Fatal("session missing")
	}
	// Like password login, the OIDC callback learns its session, so the
	// redirect target is charged as a recognized session.
	if hint := h.limits.hints[sessionDigest(session.Value)]; hint.user == "" {
		t.Fatal("OIDC session not recognized")
	}
	if w = request("GET", "/v1/session", "", "", session); w.Code != 200 {
		t.Fatal("session invalid")
	}
	if w = request("GET", path, "", "", cookie); w.Header().Get("Location") != "/login#oidc-error" || p.calls != 1 {
		t.Fatal("replay exchanged")
	}
	if err := svc.UnbindOIDC(ctx, "https://issuer.test", "operator"); err != nil {
		t.Fatal(err)
	}
	if w = request("GET", "/v1/session", "", "", session); w.Code != 401 {
		t.Fatal("unbound session retained")
	}
	state, cookie = start()
	w = request("GET", "/v1/oidc/callback?state="+state+"&code=valid-code", "", "", cookie)
	if w.Header().Get("Location") != "/login#oidc-error" {
		t.Fatal("unmapped accepted")
	}
	h.oidc.provider = nil
	h.oidc.load = func(context.Context) (oidcProvider, error) { return nil, errors.New("provider offline") }
	if w = request("POST", "/v1/oidc/start", "{}", "https://dashboard.test"); w.Code != 503 {
		t.Fatal("outage")
	}
	if w = request("POST", "/v1/login", `{"email":"oidc@example.test","password":"correct horse battery staple"}`, "https://dashboard.test"); w.Code != 200 {
		t.Fatal("local fallback", w.Code)
	}
}
