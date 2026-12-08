//go:build integration

package httpapi

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/ratelimit"
)

// samePool opens another pool on db's schema: a second control-plane process
// on the same database. Its backends carry the schema tag, so the schema
// cleanup of httpDatabase terminates them.
func samePool(t *testing.T, db *sql.DB) *sql.DB {
	t.Helper()
	var schema string
	if err := db.QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgx.ParseConfig(os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.RuntimeParams["search_path"] = schema
	cfg.RuntimeParams["application_name"] = schema
	other := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { other.Close() })
	return other
}

const sharedOrigin = "http://127.0.0.1:8080"

func sharedConfig() config.Config {
	return config.Config{Listen: "127.0.0.1:8080", ExternalOrigin: sharedOrigin, DatabaseURLFile: "/unused", DevLoopback: true}
}

// sharedProcess builds one control-plane Handler on db, with the shared
// classes refilling one token per 1000 s so real time never refills them
// during the test.
func sharedProcess(t *testing.T, db *sql.DB, mutation, ticket ratelimit.Rate) *Handler {
	t.Helper()
	raw, err := New(auth.NewService(db), sharedConfig())
	if err != nil {
		t.Fatal(err)
	}
	h := raw.(*Handler)
	h.sharedClasses.loginAddress.Rate.PerSecond = 0.001
	h.sharedClasses.loginAccount.Rate.PerSecond = 0.001
	h.sharedClasses.mutation.Rate = mutation
	h.sharedClasses.ticket.Rate = ticket
	return h
}

// sharedUsers bootstraps the first account and copies its password to the
// others (no HTTP request, so no budget is spent), returning one session per
// account.
func sharedUsers(t *testing.T, db *sql.DB, emails ...string) []string {
	t.Helper()
	svc := auth.NewService(db)
	token, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.IssueBootstrap(t.Context(), token, time.Minute); err != nil {
		t.Fatal(err)
	}
	login, err := svc.RedeemBootstrap(t.Context(), token, emails[0], "shared limits password", "Shared")
	if err != nil {
		t.Fatal(err)
	}
	sessions := []string{login.SessionToken}
	for i, email := range emails[1:] {
		if _, err = db.ExecContext(t.Context(), `INSERT INTO auth_users(id,email,password_hash) SELECT $1,$2,password_hash FROM auth_users WHERE email=$3`, fmt.Sprint("shared-user-", i), email, emails[0]); err != nil {
			t.Fatal(err)
		}
		next, err := svc.Login(t.Context(), email, "shared limits password")
		if err != nil {
			t.Fatal(err)
		}
		sessions = append(sessions, next.SessionToken)
	}
	return sessions
}

func sharedLogin(h *Handler, remote, email, password string) int {
	body, _ := json.Marshal(map[string]string{"email": email, "password": password})
	r := httptest.NewRequest("POST", sharedOrigin+"/v1/login", bytes.NewReader(body))
	r.RemoteAddr = remote
	r.Header.Set("Origin", sharedOrigin)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

func sharedPost(h *Handler, token, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", sharedOrigin+path, bytes.NewReader([]byte(body)))
	r.RemoteAddr = "192.0.2.50:1"
	r.Header.Set("Origin", sharedOrigin)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", auth.CSRF(token))
	r.AddCookie(&http.Cookie{Name: "agents-cloud-dev", Value: token})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// Two control-plane processes (two Handlers on two pools of one database)
// share the login budget per address and per account, and a restarted
// process does not refill it. Revert-sensitive: without the shared check each
// process admits its own in-process burst, so attempt 11 from one address and
// attempt 7 on one account are admitted (401) instead of refused (429).
func TestSharedLoginBudgetAcrossControlPlaneProcesses(t *testing.T) {
	db, _ := httpDatabase(t)
	sharedUsers(t, db, "victim@example.test", "other@example.test")
	unlimited := ratelimit.Rate{Burst: ratelimit.MaxBurst, PerSecond: ratelimit.MaxPerSecond}
	a := sharedProcess(t, db, unlimited, unlimited)
	b := sharedProcess(t, samePool(t, db), unlimited, unlimited)
	process := func(i int) *Handler { return map[bool]*Handler{true: a, false: b}[i%2 == 0] }

	// One address, alternating processes, distinct accounts: 10 attempts in
	// total, although each process has spent only 5 of its own 10.
	for i := 0; i <= int(loginClient.burst); i++ {
		want := 401
		if i == int(loginClient.burst) {
			want = 429
		}
		if code := sharedLogin(process(i), "192.0.2.1:4000", fmt.Sprintf("spray-%d@example.test", i), "wrong password value"); code != want {
			t.Fatalf("address attempt %d: %d, want %d", i, code, want)
		}
	}
	// A restarted process does not refill the address budget.
	restarted := sharedProcess(t, samePool(t, db), unlimited, unlimited)
	if code := sharedLogin(restarted, "192.0.2.1:4001", "spray-x@example.test", "wrong password value"); code != 429 {
		t.Fatal("restart refilled the address budget", code)
	}

	// One account, alternating processes, distinct addresses.
	for i := 0; i <= int(loginAccount.burst); i++ {
		want := 401
		if i == int(loginAccount.burst) {
			want = 429
		}
		if code := sharedLogin(process(i), fmt.Sprintf("198.51.100.%d:1", i), "victim@example.test", "wrong password value"); code != want {
			t.Fatalf("account attempt %d: %d, want %d", i, code, want)
		}
	}
	// Even the right password is refused on a restarted process, and the
	// refusal is the login throttle's (identical for unknown accounts).
	if code := sharedLogin(restarted, "198.51.100.200:1", "  VICTIM@example.test", "shared limits password"); code != 429 {
		t.Fatal("restart refilled the account budget", code)
	}
	if code := sharedLogin(b, "198.51.100.201:1", "other@example.test", "shared limits password"); code != 200 {
		t.Fatal("other account locked out", code)
	}
}

// The per-user ticket issuance and project mutation budgets are shared by
// every process and survive a restart; a refusal is a typed 429 with
// Retry-After.
func TestSharedUserBudgetsAcrossControlPlaneProcesses(t *testing.T) {
	db, _ := httpDatabase(t)
	sessions := sharedUsers(t, db, "busy@example.test", "calm@example.test")
	token, other := sessions[0], sessions[1]
	mutation, ticket := ratelimit.Rate{Burst: 3, PerSecond: 0.001}, ratelimit.Rate{Burst: 2, PerSecond: 0.001}
	a := sharedProcess(t, db, mutation, ticket)
	b := sharedProcess(t, samePool(t, db), mutation, ticket)
	process := func(i int) *Handler { return map[bool]*Handler{true: a, false: b}[i%2 == 0] }
	refused := func(w *httptest.ResponseRecorder) bool {
		var body struct{ Error, Scope string }
		json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code == 429 && body.Error == "rate_limited" && body.Scope == "user" && w.Header().Get("Retry-After") != ""
	}
	for _, c := range []struct {
		path  string
		burst int
	}{
		{"/v1/projects/p-1/machines/m-1/start", 3},
		{"/v1/projects/p-1/machines/m-1/terminals/t-1/tickets", 2},
	} {
		for i := 0; i <= c.burst; i++ {
			w := sharedPost(process(i), token, c.path, `{}`)
			if got := refused(w); got != (i == c.burst) {
				t.Fatalf("%s attempt %d: %d %s", c.path, i, w.Code, w.Body.String())
			}
		}
		restarted := sharedProcess(t, samePool(t, db), mutation, ticket)
		if w := sharedPost(restarted, token, c.path, `{}`); !refused(w) {
			t.Fatalf("%s: restart refilled the user budget: %d %s", c.path, w.Code, w.Body.String())
		}
		if w := sharedPost(b, other, c.path, `{}`); refused(w) {
			t.Fatalf("%s: another user shares the budget", c.path)
		}
	}
}

// Database outage of the shared tier, per class: credential and ticket
// classes fail closed (503), project mutations fail open (the route runs),
// and the login page never touches the shared tier at all.
func TestSharedLimitOutagePolicyPerClass(t *testing.T) {
	db, ctx := httpDatabase(t)
	token := sharedUsers(t, db, "outage@example.test")[0]
	unlimited := ratelimit.Rate{Burst: ratelimit.MaxBurst, PerSecond: ratelimit.MaxPerSecond}
	h := sharedProcess(t, db, unlimited, unlimited)
	if _, err := db.ExecContext(ctx, `ALTER TABLE request_limit_cells RENAME TO request_limit_cells_offline`); err != nil {
		t.Fatal(err)
	}
	if code := sharedLogin(h, "192.0.2.7:1", "outage@example.test", "wrong password value"); code != 503 {
		t.Fatal("login must fail closed", code)
	}
	if w := sharedPost(h, token, "/v1/account/password", `{"current_password":"shared limits password","new_password":"another long password"}`); w.Code != 503 {
		t.Fatal("password change must fail closed", w.Code, w.Body.String())
	}
	if w := sharedPost(h, token, "/v1/projects/p-1/machines/m-1/terminals/t-1/tickets", `{}`); w.Code != 503 {
		t.Fatal("ticket issuance must fail closed", w.Code, w.Body.String())
	}
	if w := sharedPost(h, token, "/v1/projects/p-1/machines/m-1/start", `{"key":"k"}`); w.Code == 503 || w.Code == 429 {
		t.Fatal("project mutation must fail open", w.Code, w.Body.String())
	}
	calls, failures := h.shared.Calls(), h.shared.Failures()
	if failures != 4 {
		t.Fatal("shared failures", failures)
	}
	for _, p := range []string{"/login", "/app.js", "/app.css"} {
		r := httptest.NewRequest("GET", sharedOrigin+p, nil)
		r.RemoteAddr = "192.0.2.8:1"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal("login page refused during shared-tier outage", p, w.Code)
		}
	}
	if h.shared.Calls() != calls {
		t.Fatal("login page reached the shared tier")
	}
	if _, err := db.ExecContext(ctx, `ALTER TABLE request_limit_cells_offline RENAME TO request_limit_cells`); err != nil {
		t.Fatal(err)
	}
	if code := sharedLogin(h, "192.0.2.7:1", "outage@example.test", "wrong password value"); code != 401 {
		t.Fatal("login did not recover", code)
	}
}
