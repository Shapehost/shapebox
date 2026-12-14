//go:build integration

package httpapi

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/auth"
)

func TestServerClientHeaderCannotReplaceSessionOrBrowserChecks(t *testing.T) {
	f := newEventFixture(t)
	logs := &lockedBuffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	cookie := &http.Cookie{Name: f.handler.cookie, Value: f.token}
	operation := "/v1/projects/" + f.project + "/operations/" + f.operation
	request := func(method, path string) *http.Request {
		r := httptest.NewRequest(method, f.server.URL+path, strings.NewReader("{}"))
		// Even an actual session token in the wrong channel conveys no authority.
		r.Header.Set("Authorization", "Bearer "+f.token)
		return r
	}
	for _, tc := range []struct{ name, path string }{
		{"session", "/v1/session"},
		{"operation", operation},
		{"events", operation + "/events"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := request(http.MethodGet, tc.path)
			requireServerClientRefusal(t, f.handler, r, 401, "unauthorized")
			r.AddCookie(cookie)
			r.AddCookie(cookie)
			requireServerClientRefusal(t, f.handler, r, 401, "unauthorized")
		})
	}
	t.Run("logout protections", func(t *testing.T) {
		r := request(http.MethodPost, "/v1/logout")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", auth.CSRF(f.token))
		r.AddCookie(cookie)
		requireServerClientRefusal(t, f.handler, r, 403, "invalid_origin")
		r.Header.Set("Origin", f.server.URL)
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		requireServerClientRefusal(t, f.handler, r, 403, "invalid_origin")
		r.Header.Del("Sec-Fetch-Site")
		r.Header.Del("X-CSRF-Token")
		requireServerClientRefusal(t, f.handler, r, 403, "invalid_csrf")
		if _, err := f.service.Authenticate(f.ctx, f.token); err != nil {
			t.Fatal("refused logout invalidated the session", err)
		}
	})
	for _, suffix := range []string{"", "/events"} {
		r := request(http.MethodGet, "/v1/projects/foreign/operations/"+f.operation+suffix)
		r.AddCookie(cookie)
		requireServerClientRefusal(t, f.handler, r, 404, "not_found")
	}
	// The legacy browser route uses only its cookie even when a proxy
	// supplies an unrelated Authorization header.
	session := request(http.MethodGet, "/v1/session")
	session.AddCookie(cookie)
	session.Header.Set("Authorization", "Bearer unrelated")
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, session)
	if w.Code != 200 {
		t.Fatal("browser session not recognized", w.Code)
	}
	logout := request(http.MethodPost, "/v1/logout")
	logout.AddCookie(cookie)
	logout.Header.Set("Origin", f.server.URL)
	logout.Header.Set("Content-Type", "application/json")
	logout.Header.Set("X-CSRF-Token", auth.CSRF(f.token))
	w = httptest.NewRecorder()
	f.handler.ServeHTTP(w, logout)
	if w.Code != 204 {
		t.Fatal("browser logout refused", w.Code)
	}
	for _, path := range []string{operation, operation + "/events"} {
		r := request(http.MethodGet, path)
		r.AddCookie(cookie)
		requireServerClientRefusal(t, f.handler, r, 401, "unauthorized")
	}
	waitStreamSlots(t, f.handler, 0)
	if strings.Contains(logs.String(), f.token) || strings.Contains(logs.String(), auth.CSRF(f.token)) {
		t.Fatal("request credentials appeared in application logs")
	}
}
