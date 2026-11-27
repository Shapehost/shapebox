//go:build integration

package httpapi

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/ccycv/agents-cloud/internal/auth"
)

// authzProbeMethods are the methods probed on every matrix and node path that
// has no matrix row for them (findings register SEC-21).
var authzProbeMethods = []string{http.MethodGet, http.MethodPost, http.MethodDelete, http.MethodPut, http.MethodPatch, http.MethodHead, http.MethodOptions}

// authzUnroutedAnswers are the exact answers, other than 405
// method_not_allowed and the router's 404 not_found, that the dispatcher gives
// a method without a matrix row on a matrix or node path, each with the reason
// it is a refusal rather than a served route. An entry that no longer
// reproduces fails the test, so the list stays exact.
var authzUnroutedAnswers = map[string]struct{ answer, reason string }{}

// authzBodyMethod reports whether a probe of method m carries a JSON body and
// the mutation headers, so the answer is the router's, not a gate's.
func authzBodyMethod(m string) bool {
	return m != http.MethodGet && m != http.MethodHead && m != http.MethodOptions
}

// methodsMatchDispatcher derives the served method+path pairs from the real
// dispatcher: every matrix path and every node path is probed, by an actor
// the route authorizes, with each method that has no matrix row. The answer
// must be the router's refusal (405 method_not_allowed or 404 not_found) or
// a documented authzUnroutedAnswers entry, so registering a new method on an
// existing path without a matrix row fails here (SEC-21). The probes must
// not change persistent state.
func (f *authzFixture) methodsMatchDispatcher(t *testing.T, counts map[string]int) {
	before := f.digest(t)
	registered := map[string]map[string]bool{}
	var paths []authzRoute
	for _, r := range authzRoutes {
		if registered[r.Path] == nil {
			registered[r.Path] = map[string]bool{}
			paths = append(paths, r)
		}
		registered[r.Path][r.Method] = true
	}
	notFound := authzResult{404, `{"error":"not_found"}`}
	seen := map[string]bool{}
	check := func(name string, got authzResult) {
		counts["methods"]++
		if x, ok := authzUnroutedAnswers[name]; ok && got.String() == x.answer {
			seen[name] = true
			return
		}
		if (got.status == 405 && got.code() == "method_not_allowed") || got == notFound {
			return
		}
		t.Errorf("%s answers %s: the dispatcher serves a method that has no authorization matrix row; add the row (SEC-21) or justify the refusal in authzUnroutedAnswers", name, got)
	}
	for _, route := range paths {
		session := f.owner.token
		if route.Class == authzAdmin || route.AdminMember {
			session = f.admin.token
		}
		if route.Class == authzPublic {
			session = ""
		}
		for _, m := range authzProbeMethods {
			if registered[route.Path][m] {
				continue
			}
			probe := route
			probe.Method = m
			q := f.request(probe, f.real(route, authzHex(t)), session)
			q.body = ""
			if authzBodyMethod(m) {
				q.body, q.origin, q.contentType = authzEmpty, authzOrigin, "application/json"
				if session != "" {
					q.csrf = auth.CSRF(session)
				}
			}
			check(m+" "+route.Path, f.do(t, q))
		}
	}
	for _, path := range authzNodePaths(t) {
		want := http.MethodPost
		protocol, socket := authzNodeSockets[path]
		if socket {
			want = http.MethodGet
		}
		for _, m := range authzProbeMethods {
			if m == want {
				continue
			}
			q := authzRequest{method: m, path: path, clientCert: f.nodeCert, socket: protocol}
			if authzBodyMethod(m) {
				q.body, q.contentType = authzEmpty, "application/json"
			}
			check(m+" "+path, f.do(t, q))
		}
	}
	for name := range authzUnroutedAnswers {
		if !seen[name] {
			t.Errorf("authzUnroutedAnswers entry %q no longer reproduces; remove it", name)
		}
	}
	authzSameDigest(t, "unregistered method probes", before, f.digest(t))
}

// validBodyDecisions sends each SEC-19 route's structurally valid body as
// every refused actor and as the authorized platform admin member of A: the
// refused actors get exactly the unknown answer, the authorized actor the
// route's documented answer, so the same body is told apart by authorization
// alone (SEC-19). The policy route runs first (authzRoutes order) and
// approves the policy the prepare body names, so the prepare admission's
// state checks are reachable.
func (f *authzFixture) validBodyDecisions(t *testing.T, counts map[string]int) {
	refused := authzResult{403, `{"error":"unauthorized"}`}
	done := 0
	for _, route := range authzRoutes {
		want, ok := authzSEC19Routes[route.name()]
		if !ok {
			continue
		}
		done++
		real := f.real(route, authzHex(t))
		from := func(project string) authzValues { return authzValues{project, real.machine, real.id, real.op} }
		type actor struct {
			name string
			s    authzSession
			v    authzValues
		}
		actors := []actor{{"non-admin project owner", f.owner, real}, {"project viewer", f.viewer, real}, {"foreign owner", f.foreign, real}}
		if route.Class == authzProject {
			actors = append(actors,
				actor{"foreign owner naming A's machine from its own project", f.foreign, from(f.projectB)},
				actor{"platform admin naming A's machine from its own project", f.admin, from(f.home)},
				actor{"platform admin naming A's machine from its bare project", f.admin, from(f.bare)},
				actor{"platform admin naming A's machine from a project it is not a member of", f.admin, from(f.projectB)},
			)
		}
		for _, a := range actors {
			counts["valid-body"]++
			q := f.request(route, a.v, a.s.token)
			if got := f.do(t, q); got != refused {
				t.Errorf("%s by %s with a valid body: %s, want %s (SEC-19)", route.name(), a.name, got, refused)
			}
			if reused, ok := authzReuseKey(q); ok && route.Class == authzProject {
				if got := f.do(t, reused); got != refused {
					t.Errorf("%s by %s with a valid body and a reused key: %s, want %s (SEC-19)", route.name(), a.name, got, refused)
				}
			}
		}
		counts["valid-body"]++
		got := f.do(t, f.request(route, real, f.admin.token))
		if got == refused || (want == "200" && got.status != 200) || (want != "200" && got.String() != want) {
			t.Errorf("%s by the authorized platform admin member of A: %s, want %s (SEC-19)", route.name(), got, want)
		}
		t.Logf("valid body %-90s authorized %.160s", route.name(), got)
	}
	if done != len(authzSEC19Routes) {
		t.Fatalf("probed %d SEC-19 routes, want %d", done, len(authzSEC19Routes))
	}
}

// viewerViewDesktop is the matrix case for a view desktop a project viewer
// creates (SEC-24). Documented rule (docs/android-viewer-input.md):
// project viewers may create view sessions; only owners, administrators and
// operators may request control. A desktop session is bound to the user and
// auth session that created it (internal/machines/desktop.go desktopLoad;
// docs/desktop-implementation.md), so every other actor — the project owner,
// an operator, another viewer, the creator's other session, a platform
// administrator who is an admin member of A, another project's owner — is
// refused reading, ticketing, attaching and revoking it exactly like an
// unknown id, without changing state. The creator may read, ticket, attach
// and revoke it.
func (f *authzFixture) viewerViewDesktop(t *testing.T, counts map[string]int) {
	find := func(method, suffix string) authzRoute {
		for _, r := range authzRoutes {
			if r.Method == method && r.Path == authzMachine(suffix) {
				return r
			}
		}
		t.Fatalf("no matrix route %s %s", method, suffix)
		return authzRoute{}
	}
	create, get, del := find("POST", "desktops"), find("GET", "desktops/{id}"), find("DELETE", "desktops/{id}")
	tickets, attach := find("POST", "desktops/{id}/tickets"), find("GET", "desktops/{id}/attach")
	refused := authzResult{403, `{"error":"unauthorized"}`}
	denied := authzResult{403, `{"error":"desktop_denied"}`}
	login := func(email string) authzSession {
		t.Helper()
		r, e := f.svc.Login(f.ctx, email, authzPassword)
		if e != nil {
			t.Fatal(email, e)
		}
		return authzSession{r.User.ID, r.SessionToken}
	}
	member := func(email, role string) authzSession {
		t.Helper()
		r, e := f.svc.Provision(f.ctx, f.admin.token, authzHex(t), "user.create", auth.ProvisionSpec{Email: email}, authzPassword)
		if e != nil {
			t.Fatal(email, e)
		}
		if _, e = f.svc.Provision(f.ctx, f.admin.token, authzHex(t), "member.set", auth.ProvisionSpec{ProjectID: f.projectA, UserID: r.UserID, Role: role}, ""); e != nil {
			t.Fatal(email, e)
		}
		return login(email)
	}
	operator := member("matrix-desktop-operator@example.test", "operator")
	viewer2 := member("matrix-desktop-viewer@example.test", "viewer")
	otherSession := login("matrix-viewer@example.test")

	a := authzValues{f.projectA, f.machine, "", f.operation}
	q := f.request(create, a, f.viewer.token)
	q.body = `{"key":"authz-matrix-viewer-view","mode":"view"}`
	got := f.do(t, q)
	counts["viewer-desktop"]++
	var created struct {
		Desktop struct {
			ID        string `json:"id"`
			UserID    string `json:"user_id"`
			Discovery struct {
				Mode string `json:"mode"`
			} `json:"discovery"`
		} `json:"desktop"`
	}
	if got.status != 202 || json.Unmarshal([]byte(got.body), &created) != nil || created.Desktop.ID == "" || created.Desktop.UserID != f.viewer.id || created.Desktop.Discovery.Mode != "view" {
		t.Fatalf("viewer creating a view desktop: %s, want 202 with a view session", got)
	}
	q.body = `{"key":"authz-matrix-viewer-control","mode":"control"}`
	if got := f.do(t, q); got != refused {
		t.Errorf("viewer creating a control desktop: %s, want %s", got, refused)
	}
	counts["viewer-desktop"]++
	a.id = created.Desktop.ID
	from := func(project string) authzValues { return authzValues{project, a.machine, a.id, a.op} }

	before := f.digest(t)
	for _, x := range []struct {
		name string
		s    authzSession
		v    authzValues
	}{
		{"project owner", f.owner, a},
		{"project operator", operator, a},
		{"another project viewer", viewer2, a},
		{"the creator's other auth session", otherSession, a},
		{"platform admin, admin member of A", f.admin, a},
		{"foreign owner", f.foreign, a},
		{"foreign owner from its own project", f.foreign, from(f.projectB)},
		{"platform admin from its own project", f.admin, from(f.home)},
	} {
		for _, c := range []struct {
			route authzRoute
			want  authzResult
		}{{get, refused}, {tickets, refused}, {attach, denied}, {del, refused}} {
			counts["viewer-desktop"]++
			if got := f.do(t, f.request(c.route, x.v, x.s.token)); got != c.want {
				t.Errorf("%s of a viewer's view desktop by %s: %s, want %s (SEC-24)", c.route.name(), x.name, got, c.want)
			}
		}
	}
	authzSameDigest(t, "refused access to a viewer's view desktop", before, f.digest(t))

	// The creator keeps full use of its own view session.
	got = f.do(t, f.request(get, a, f.viewer.token))
	if got.status != 200 || json.Unmarshal([]byte(got.body), &created.Desktop) != nil || created.Desktop.Discovery.Mode != "view" {
		t.Errorf("creator reading its view desktop: %s", got)
	}
	for _, c := range []struct {
		route   authzRoute
		refusal authzResult
	}{{tickets, refused}, {attach, denied}} {
		counts["viewer-desktop"]++
		got := f.do(t, f.request(c.route, a, f.viewer.token))
		if got == c.refusal || got.status == 401 {
			t.Errorf("%s of its view desktop by the creating viewer: %s", c.route.name(), got)
		}
		t.Logf("creator %s: %.160s", c.route.name(), got)
	}
	counts["viewer-desktop"]++
	if got := f.do(t, f.request(del, a, f.viewer.token)); got.status != 200 {
		t.Errorf("creator revoking its view desktop: %s", got)
	}
}
