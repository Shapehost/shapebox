//go:build integration

package httpapi

import (
	"net/http"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/machines"
)

// Exercise the shared dispatcher: transition routes must not shadow Android
// actions or bypass the browser authentication and request-integrity checks.
func TestAndroidRoutePreservedWithTransitionDispatch(t *testing.T) {
	f := newEventFixture(t)
	f.handler.machines = machines.NewStore(f.db)
	path := "/v1/projects/" + f.project + "/machines/" + strings.Repeat("f", 32) + "/android/actions"
	for _, tc := range []struct {
		name, method, csrf, origin string
		cookie                     bool
		want                       int
	}{
		{"unauthenticated", "POST", auth.CSRF(f.token), f.server.URL, false, 401},
		{"foreign-origin", "POST", auth.CSRF(f.token), "https://foreign.example", true, 403},
		{"wrong-csrf", "POST", "wrong", f.server.URL, true, 403},
		{"routed-invalid-input", "POST", auth.CSRF(f.token), f.server.URL, true, 400},
		{"routed-unsupported-method", "PUT", auth.CSRF(f.token), f.server.URL, true, 405},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := http.NewRequestWithContext(f.ctx, tc.method, f.server.URL+path, strings.NewReader(`{"unknown":true}`))
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("X-CSRF-Token", tc.csrf)
			if tc.cookie {
				r.AddCookie(&http.Cookie{Name: "agents-cloud-dev", Value: f.token})
			}
			response, err := http.DefaultClient.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != tc.want {
				t.Fatalf("status %d, want %d", response.StatusCode, tc.want)
			}
		})
	}
}
