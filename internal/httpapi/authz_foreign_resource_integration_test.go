//go:build integration

package httpapi

import (
	"maps"
	"strings"
	"testing"
)

// A1 complements W1's foreign account checks. Keep the endpoint, session and
// parent IDs fixed so a nonexistent project or machine cannot mask a difference
// between an existing child resource and a missing one.
func TestForeignAndUnknownWorkflowResources(t *testing.T) {
	f := newAuthzFixture(t)
	routes := make(map[string]authzRoute)
	for _, route := range authzRoutes {
		routes[route.name()] = route
	}
	for _, tc := range []struct {
		name, path string
		ticket     string
		socket     string
	}{
		{"listing", "/v1/projects/{project}/machines", "", ""},
		{"machine", authzMachine("idle-policy"), "", ""},
		{"terminals", authzMachine("terminals/{id}"), "/tickets", "/attach"},
		{"desktops", authzMachine("desktops/{id}"), "/tickets", "/attach"},
		{"files", authzMachine("files/{id}"), "", ""},
		{"file-transfers", authzMachine("file-transfers/{id}"), "/tickets", "/stream"},
		{"previews", authzMachine("previews/{id}"), "/bootstrap-tickets", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			route := func(method, suffix string) authzRoute {
				t.Helper()
				name := method + " " + tc.path + suffix
				r, ok := routes[name]
				if !ok {
					t.Fatalf("missing matrix route %s", name)
				}
				return r
			}
			read := route("GET", "")
			real := f.real(read, authzHex(t))
			missing := real
			switch {
			case strings.Contains(tc.path, "{id}"):
				missing.id = authzHex(t)
			case strings.Contains(tc.path, "{machine}"):
				missing.machine = authzHex(t)
			default:
				missing.project = authzHex(t)
			}
			if got := f.do(t, f.request(read, real, f.owner.token)); got.status != 200 {
				t.Fatalf("fixture owner read returned %d", got.status)
			}
			before := f.digest(t)
			if got := f.do(t, f.request(read, missing, f.owner.token)); got != authzUnknownAnswer(read) {
				t.Fatalf("owner read of unknown resource returned unexpected response (status %d)", got.status)
			}
			compare := func(r authzRoute) {
				t.Helper()
				existing := f.do(t, f.request(r, real, f.foreign.token))
				unknown := f.do(t, f.request(r, missing, f.foreign.token))
				if existing != unknown || existing != authzUnknownAnswer(r) {
					t.Errorf("%s expected identical generic denials, got statuses %d and %d", r.name(), existing.status, unknown.status)
				}
			}
			compare(read)
			if tc.ticket != "" {
				compare(route("POST", tc.ticket))
			}
			if tc.socket != "" {
				compare(route("GET", tc.socket))
			}
			if !maps.Equal(before, f.digest(t)) {
				t.Error("refused requests changed persistent state")
			}
		})
	}
}
