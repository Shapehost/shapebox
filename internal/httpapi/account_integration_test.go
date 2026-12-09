//go:build integration

package httpapi

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAccountPasswordHTTPAuthorityAndRevocation(t *testing.T) {
	db, ctx := httpDatabase(t)
	s := auth.NewService(db)
	token, _ := auth.GenerateToken()
	if e := s.IssueBootstrap(ctx, token, time.Minute); e != nil {
		t.Fatal(e)
	}
	first, e := s.RedeemBootstrap(ctx, token, "account@example.test", "original account password", "Account")
	if e != nil {
		t.Fatal(e)
	}
	second, e := s.Login(ctx, "account@example.test", "original account password")
	if e != nil {
		t.Fatal(e)
	}
	raw, e := New(s, config.Config{Listen: "127.0.0.1:443", ExternalOrigin: "https://console.example.test", DatabaseURLFile: "/unused", TLSCertFile: "/unused", TLSKeyFile: "/unused"})
	if e != nil {
		t.Fatal(e)
	}
	h := raw.(*Handler)
	call := func(origin, csrf, current string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(map[string]string{"current_password": current, "new_password": "replacement account password"})
		r := httptest.NewRequest("POST", "https://console.example.test/v1/account/password", bytes.NewReader(b))
		r.TLS = &tls.ConnectionState{}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", csrf)
		r.AddCookie(&http.Cookie{Name: h.cookie, Value: first.SessionToken})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, c := range []struct{ origin, csrf string }{{"https://foreign.test", first.CSRFToken}, {"https://console.example.test", ""}} {
		if w := call(c.origin, c.csrf, "original account password"); w.Code != 403 {
			t.Fatal("authority bypass", w.Code)
		}
	}
	if w := call("https://console.example.test", first.CSRFToken, "incorrect password"); w.Code != 401 {
		t.Fatal("wrong password accepted", w.Code)
	}
	if _, e := s.Authenticate(ctx, second.SessionToken); e != nil {
		t.Fatal("failed mutation revoked session")
	}
	w := call("https://console.example.test", first.CSRFToken, "original account password")
	if w.Code != 204 {
		t.Fatal("change failed", w.Code)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].MaxAge != -1 || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatal("cookie not cleared")
	}
	for _, v := range []string{first.SessionToken, second.SessionToken} {
		if _, e := s.Authenticate(ctx, v); e == nil {
			t.Fatal("session survived")
		}
	}
	if _, e := s.Login(ctx, "account@example.test", "original account password"); e == nil {
		t.Fatal("old password survived")
	}
	if _, e := s.Login(ctx, "account@example.test", "replacement account password"); e != nil {
		t.Fatal(e)
	}
}
