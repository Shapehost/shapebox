//go:build integration

package httpapi

import (
	"net/http"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/auth"
)

// M5-06 S0. Even a replay of a real admitted resume has no caller-selected node.
func TestLocalResumeRejectsNodeSelection(t *testing.T) {
	f, _, machine, _, _, _ := transitionHTTPFixture(t)
	path := f.server.URL + "/v1/projects/" + f.project + "/machines/" + machine + "/resume"
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{"key":"resume","node_id":"node-b"}`, http.StatusBadRequest},
		{`{"key":"resume","node_id":"node-a"}`, http.StatusBadRequest},
		{`{"key":"resume"}`, http.StatusAccepted},
	} {
		req, err := http.NewRequestWithContext(f.ctx, http.MethodPost, path, strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", f.server.URL)
		req.Header.Set("X-CSRF-Token", auth.CSRF(f.token))
		req.AddCookie(&http.Cookie{Name: "shapebox-dev", Value: f.token})
		resp, err := f.server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%s returned %d, want %d", tc.body, resp.StatusCode, tc.want)
		}
	}
}
