package httpapi

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
)

func TestRequestBoundaryBeforeDatabase(t *testing.T) {
	cfg := config.Config{Listen: "127.0.0.1:8080", ExternalOrigin: "http://127.0.0.1:8080", DatabaseURLFile: "/unused", DevLoopback: true}
	h, err := New(auth.NewService(&sql.DB{}), cfg)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, method, path, origin, content, host, body string
		want                                            int
	}{
		{"login_origin", "POST", "/v1/login", "", "application/json", "127.0.0.1:8080", "{}", 403},
		{"login_foreign_origin", "POST", "/v1/login", "https://attacker.invalid", "application/json", "127.0.0.1:8080", "{}", 403},
		{"form_rejected", "POST", "/v1/login", cfg.ExternalOrigin, "application/x-www-form-urlencoded", "127.0.0.1:8080", "password=x", 415},
		{"url_credential_rejected", "GET", "/v1/session?token=secret", "", "", "127.0.0.1:8080", "", 400},
		{"host_rebinding", "GET", "/", "", "", "attacker.invalid", "", 400},
		{"missing_cookie", "GET", "/v1/session", "", "", "127.0.0.1:8080", "", 401},
		{"unknown_json", "POST", "/v1/login", cfg.ExternalOrigin, "application/json", "127.0.0.1:8080", `{"unknown":true}`, 400},
		{"trailing_json", "POST", "/v1/login", cfg.ExternalOrigin, "application/json", "127.0.0.1:8080", "{} {}", 400},
		{"oversize", "POST", "/v1/login", cfg.ExternalOrigin, "application/json", "127.0.0.1:8080", `{"email":"` + strings.Repeat("x", 17000) + `"}`, 400},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(tt.method, tt.path, strings.NewReader(tt.body))
			r.Host = tt.host
			if tt.origin != "" {
				r.Header.Set("Origin", tt.origin)
			}
			if tt.content != "" {
				r.Header.Set("Content-Type", tt.content)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tt.want {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("cacheable auth response")
			}
		})
	}
}
func TestPublicPageHasNoInlineScripts(t *testing.T) {
	cfg := config.Config{Listen: "127.0.0.1:8080", ExternalOrigin: "http://127.0.0.1:8080", DatabaseURLFile: "/unused", DevLoopback: true}
	h, err := New(auth.NewService(&sql.DB{}), cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/setup", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `src="/app.js"`) {
		t.Fatal("setup page absent")
	}
	policy := w.Header().Get("Content-Security-Policy")
	for _, directive := range strings.Split(policy, ";") {
		if strings.HasPrefix(strings.TrimSpace(directive), "script-src") && strings.TrimSpace(directive) != "script-src 'self'" {
			t.Fatal("script policy broadened")
		}
	}
	if !strings.Contains(policy, "script-src 'self';") || !strings.Contains(policy, "style-src 'self'; style-src-elem 'self' 'unsafe-inline';") {
		t.Fatal("terminal style policy missing or broader than element styles")
	}
}
