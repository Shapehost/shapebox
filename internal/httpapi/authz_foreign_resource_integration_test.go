//go:build integration

package httpapi

import (
	"maps"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/auth"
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
		post       string
		socket     string
	}{
		{"listing", "/v1/projects/{project}/machines", "", ""},
		{"machine", authzMachine("idle-policy"), "", ""},
		{"exec", authzMachine("exec/{id}"), "", ""},
		{"exec-jobs", authzMachine("exec-jobs/{id}"), "/cancel", ""},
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
			if tc.post != "" {
				compare(route("POST", tc.post))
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

// Keep the same authenticated session and resource IDs across removal. Losing
// operator access in A must not invalidate the user's ownership of B.
func TestExecMembershipRemovalIsProjectScoped(t *testing.T) {
	f := newAuthzFixture(t)
	user := f.foreign
	change := func(action, role string) {
		t.Helper()
		spec := auth.ProvisionSpec{ProjectID: f.projectA, UserID: user.id, Role: role}
		if _, err := f.svc.Provision(f.ctx, f.admin.token, authzHex(t), action, spec, ""); err != nil {
			t.Fatal(action, err)
		}
	}
	change("member.set", "operator")
	request := func(method, path string) authzRequest {
		t.Helper()
		for _, route := range authzRoutes {
			if route.Method == method && route.Path == path {
				return f.request(route, f.real(route, authzHex(t)), user.token)
			}
		}
		t.Fatalf("missing matrix route %s %s", method, path)
		return authzRequest{}
	}
	exec := request("GET", authzMachine("exec/{id}"))
	job := request("GET", authzMachine("exec-jobs/{id}"))
	cancel := request("POST", authzMachine("exec-jobs/{id}/cancel"))
	other := authzRequest{method: "GET", path: "/v1/projects/" + f.projectB + "/machines", session: user.token}
	for _, q := range []authzRequest{exec, job, other} {
		if got := f.do(t, q); got.status != 200 {
			t.Fatalf("expected read access before removal, got %d", got.status)
		}
	}
	change("member.remove", "")
	before := f.digest(t)
	for _, q := range []authzRequest{exec, job, cancel} {
		if got := f.do(t, q); got != (authzResult{403, `{"error":"unauthorized"}`}) {
			t.Fatalf("expected generic denial after removal for %s %s, got %d", q.method, q.path, got.status)
		}
	}
	if !maps.Equal(before, f.digest(t)) {
		t.Fatal("refused exec requests changed persistent state")
	}
	if got := f.do(t, other); got.status != 200 {
		t.Fatalf("same session lost access to its other project, got %d", got.status)
	}
}
