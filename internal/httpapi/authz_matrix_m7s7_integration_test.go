//go:build integration

package httpapi

// M7-03 source remainders (exit-gate slice M7-S7) for the authorization
// matrix: the reused-key probe for keys stored outside `operations`
// (residual of SEC-58) and an Android requester who lost membership of the
// project (residual of SEC-09).

import (
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
)

// authzOutsideOperationsKeys maps each keyed machine admission whose
// idempotency record lives outside `operations` to that table. The matrix
// fixture admits one record in each of these tables for project A with the
// key "fixture" (newAuthzFixture). Android actions share machine_execs with
// exec. Reboot retire and collect keep their keys in
// machine_reboot_retirements and machine_reboot_collections, which need a
// recovery root registration the matrix fixture does not hold; their
// reused-key probe is TestRebootAdmissionsCheckRegistrationBeforeReusedKey in
// internal/machines.
var authzOutsideOperationsKeys = map[string]string{
	authzMachine("keepalive-leases"): "machine_keepalive_leases",
	authzMachine("exec"):             "machine_execs",
	authzMachine("android/actions"):  "machine_execs",
	authzMachine("exec-jobs"):        "machine_exec_jobs",
	authzMachine("files"):            "machine_files",
	authzMachine("file-transfers"):   "file_transfers",
	authzMachine("previews"):         "preview_routes",
	authzMachine("desktops"):         "desktop_sessions",
	authzMachine("terminals"):        "terminal_sessions",
}

// TestAuthorizationMatrixReusedKeyOutsideOperations is the reused-key probe of
// the matrix for keys stored outside `operations` (SEC-58 residual). The
// matrix seeds authzReusedKey only in `operations`, so for these routes its
// reused-key probe was the same request as a fresh key. Here project A's
// fixture records are re-keyed to authzReusedKey, so the key record exists in
// every one of those tables. The owner of A then names an unknown machine and
// project B's machine under that key: each answer must be the unknown answer,
// exactly as with a fresh key, never the changed-request 409 the stored
// record would give, and the refusals must change nothing. The same key on
// A's own machine reaches the record (a replay of the fixture record or a
// 409), which proves the probe is live.
func TestAuthorizationMatrixReusedKeyOutsideOperations(t *testing.T) {
	f := newAuthzFixture(t)
	tables := map[string]bool{}
	for _, table := range authzOutsideOperationsKeys {
		tables[table] = true
	}
	for table := range tables {
		r, e := f.db.ExecContext(f.ctx, `UPDATE `+table+` SET request_key=$1 WHERE request_key='fixture'`, authzReusedKey)
		if e != nil {
			t.Fatal(table, e)
		}
		if n, e := r.RowsAffected(); e != nil || n != 1 {
			t.Fatalf("%s: re-keyed %d fixture rows, want 1 (%v)", table, n, e)
		}
	}
	// A real machine of project B, so the foreign case names an existing
	// machine that is not A's.
	store := machines.NewStoreWithSigner(f.db, f.signer)
	foreign, _, e := store.Create(f.ctx, f.foreign.id, f.projectB, "matrix-foreign-machine", f.template)
	if e != nil {
		t.Fatal("foreign machine", e)
	}
	ghostMachine, ghostID := authzHex(t), authzHex(t)

	var routes []authzRoute
	for _, route := range authzRoutes {
		if route.Method == "POST" && authzOutsideOperationsKeys[route.Path] != "" {
			routes = append(routes, route)
		}
	}
	if len(routes) != len(authzOutsideOperationsKeys) {
		t.Fatalf("found %d matrix routes for %d keyed admissions outside operations", len(routes), len(authzOutsideOperationsKeys))
	}

	before := f.digest(t)
	for _, route := range routes {
		want := authzUnknownAnswer(route)
		real := f.real(route, ghostID)
		for _, c := range []struct {
			name string
			v    authzValues
		}{
			{"unknown machine", authzValues{f.projectA, ghostMachine, real.id, real.op}},
			{"project B's machine", authzValues{f.projectA, foreign.ID, real.id, real.op}},
		} {
			fresh := f.request(route, c.v, f.owner.token)
			reused, ok := authzReuseKey(fresh)
			if !ok {
				t.Fatalf("%s carries no matrix key", route.name())
			}
			for _, q := range []struct {
				key string
				q   authzRequest
			}{{"fresh", fresh}, {"reused", reused}} {
				if got := f.do(t, q.q); got != want {
					t.Errorf("%s naming %s with the %s key: %s, want %s", route.name(), c.name, q.key, got, want)
				}
			}
		}
	}
	after := f.digest(t)
	for name, sum := range before {
		if after[name] != sum {
			t.Errorf("refused reused-key probes changed table %s", name)
		}
	}

	// Liveness: on A's own machine the reused key reaches the stored record.
	// The fixture request equals the matrix body for every route except
	// Android (its key record is the exec), so the answer is either the
	// replay of the fixture record or the changed-request 409; never the
	// unknown answer.
	for _, route := range routes {
		q, _ := authzReuseKey(f.request(route, f.real(route, ghostID), f.owner.token))
		got := f.do(t, q)
		if got == authzUnknownAnswer(route) || !(got.status < 300 || got == (authzResult{409, `{"error":"conflict"}`})) {
			t.Errorf("%s on the own machine with the reused key: %s, want a replay or 409 conflict (the key record must be reached)", route.name(), got)
		}
	}
}

// TestAuthorizationMatrixAndroidRequesterWithoutMembership covers the
// requester of an Android action who no longer holds a control role in the
// project (SEC-09 residual). GetAndroid binds the row to the requester and
// its auth session, so every cross-project actor of the matrix is refused by
// that binding alone and deleting the androidPrincipal check went unnoticed.
// Here the requester itself asks, with the same session, after its
// membership is lowered to viewer and after it is removed: both must answer
// the unknown answer. The restored owner reads the action again.
func TestAuthorizationMatrixAndroidRequesterWithoutMembership(t *testing.T) {
	f := newAuthzFixture(t)
	var route authzRoute
	for _, r := range authzRoutes {
		if r.Method == "GET" && r.Path == authzMachine("android/actions/{id}") {
			route = r
		}
	}
	if route.Resource != "android" {
		t.Fatal("matrix has no Android action read route")
	}
	q := f.request(route, f.real(route, authzHex(t)), f.owner.token)
	read := func(what string, allowed bool) {
		t.Helper()
		got := f.do(t, q)
		if allowed && (got.status != 200 || !strings.Contains(got.body, f.resources["android"])) {
			t.Fatalf("%s: requester read %s, want 200 with the action", what, got)
		}
		if want := authzUnknownAnswer(route); !allowed && got != want {
			t.Errorf("%s: requester read %s, want %s", what, got, want)
		}
	}
	exec := func(query string) {
		t.Helper()
		if _, e := f.db.ExecContext(f.ctx, query, f.projectA, f.owner.id); e != nil {
			t.Fatal(query, e)
		}
	}
	read("owner", true)
	exec(`UPDATE project_memberships SET role='viewer' WHERE project_id=$1 AND user_id=$2`)
	read("lowered to viewer", false)
	exec(`DELETE FROM project_memberships WHERE project_id=$1 AND user_id=$2`)
	read("removed from the project", false)
	exec(`INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,$2,'owner')`)
	read("restored owner", true)
}
