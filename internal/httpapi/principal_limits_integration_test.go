//go:build integration

package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

const eventsPassword = "long HTTP events password"

// addEventsUser creates another user with the fixture's password and the given
// role in the fixture project, and returns a fresh session token.
func (f *eventFixture) addEventsUser(t *testing.T, id, role string) string {
	t.Helper()
	email := id + "@example.test"
	if _, e := f.db.ExecContext(f.ctx, `INSERT INTO auth_users(id,email,password_hash) SELECT $1,$2,password_hash FROM auth_users WHERE email='events-http@example.test'`, id, email); e != nil {
		t.Fatal(e)
	}
	if role != "" {
		if _, e := f.db.ExecContext(f.ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,$2,$3)`, f.project, id, role); e != nil {
			t.Fatal(e)
		}
	}
	return f.session(t, email)
}
func (f *eventFixture) session(t *testing.T, email string) string {
	t.Helper()
	login, e := f.service.Login(f.ctx, email, eventsPassword)
	if e != nil {
		t.Fatal(e)
	}
	return login.SessionToken
}
func (f *eventFixture) openAs(t *testing.T, token string) (*http.Response, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, 8*time.Second)
	request, e := http.NewRequestWithContext(ctx, "GET", f.server.URL+"/v1/projects/"+f.project+"/operations/"+f.operation+"/events", nil)
	if e != nil {
		t.Fatal(e)
	}
	request.AddCookie(&http.Cookie{Name: "agents-cloud-dev", Value: token})
	response, e := http.DefaultClient.Do(request)
	if e != nil {
		cancel()
		t.Fatal(e)
	}
	return response, cancel
}

// M7-03 §5 item 3: the 32-slot operation-event pool is shared by every tenant.
// One user (across all of its sessions) may hold at most 8 streams and one
// project at most 16; refusals are typed 429s and every slot is released when
// the streams end.
func TestOperationSSEPerUserAndProjectShares(t *testing.T) {
	f := newEventFixture(t)
	var cancels []context.CancelFunc
	var bodies []io.Closer
	defer func() {
		for i := range cancels {
			cancels[i]()
			bodies[i].Close()
		}
	}()
	hold := func(token string) {
		t.Helper()
		response, cancel := f.openAs(t, token)
		cancels, bodies = append(cancels, cancel), append(bodies, response.Body)
		if response.StatusCode != 200 {
			t.Fatal("stream refused before share", response.StatusCode)
		}
		readEvent(t, bufio.NewReader(response.Body))
	}
	refused := func(token, scope string) {
		t.Helper()
		response, cancel := f.openAs(t, token)
		defer cancel()
		defer response.Body.Close()
		var body struct{ Error, Scope string }
		if response.StatusCode != 429 || json.NewDecoder(response.Body).Decode(&body) != nil || body.Error != "too_many_streams" || body.Scope != scope || response.Header.Get("Retry-After") == "" {
			t.Fatalf("want typed %s refusal, got %d %+v", scope, response.StatusCode, body)
		}
	}
	// User A: four sessions × two streams reach the user share of 8.
	tokens := []string{f.token, f.session(t, "events-http@example.test"), f.session(t, "events-http@example.test"), f.session(t, "events-http@example.test")}
	for _, token := range tokens {
		hold(token)
		hold(token)
	}
	refused(f.session(t, "events-http@example.test"), "user")
	// User B fills the project share of 16; user C in the same project is refused.
	b := []string{f.addEventsUser(t, "events-b", "viewer")}
	for i := 0; i < 3; i++ {
		b = append(b, f.session(t, "events-b@example.test"))
	}
	for _, token := range b {
		hold(token)
		hold(token)
	}
	refused(f.addEventsUser(t, "events-c", "viewer"), "project")
	if slots, users, projects := f.handler.eventPool.InUse(); slots != 16 || users != 2 || projects != 1 {
		t.Fatal("pool accounting", slots, users, projects)
	}
	for i := range cancels {
		cancels[i]()
		bodies[i].Close()
	}
	cancels, bodies = nil, nil
	waitStreamSlots(t, f.handler, 0)
	if _, users, projects := f.handler.eventPool.InUse(); users != 0 || projects != 0 {
		t.Fatal("principal counters leaked", users, projects)
	}
	hold(f.token)
}

// M7-03 §5 item 3 / F5: login throttling is keyed per client address and per
// account identifier under a global ceiling. One address can no longer starve
// every login, one targeted account cannot lock out others, and refusals for
// existing and unknown accounts are identical.
func TestLoginThrottleKeyedWithoutAccountEnumeration(t *testing.T) {
	f := newEventFixture(t)
	f.addEventsUser(t, "target", "")
	// Freeze the throttle clock: Argon2 attempts under -race take long enough
	// for buckets to refill in real time.
	clock := &fakeClock{t: time.Now()}
	f.handler.login.mu.Lock()
	f.handler.login.now = clock.now
	f.handler.login.mu.Unlock()
	origin := f.server.URL
	login := func(remote, email, password string) (int, string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"email": email, "password": password})
		r := httptest.NewRequest("POST", origin+"/v1/login", bytes.NewReader(body))
		r.RemoteAddr = remote
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	// One flooding address is refused after its own burst ...
	for i := 0; i < int(loginClient.burst)+3; i++ {
		code, _ := login("192.0.2.1:4000", fmt.Sprintf("spray-%d@example.test", i), "wrong password value")
		if want := map[bool]int{true: 401, false: 429}[i < int(loginClient.burst)]; code != want {
			t.Fatalf("flood attempt %d: %d want %d", i, code, want)
		}
	}
	// ... and no longer starves a different client (the old global bucket did).
	if code, body := login("198.51.100.7:5000", "events-http@example.test", eventsPassword); code != 200 {
		t.Fatal("legitimate login starved by another address", code, body)
	}
	// A targeted existing account and an unknown account, attacked from
	// rotating addresses, produce identical status and body sequences.
	sequence := func(email, prefix string) []string {
		var out []string
		for i := 0; i < int(loginAccount.burst)+2; i++ {
			code, body := login(fmt.Sprintf("%s.%d:6000", prefix, i), email, "wrong password value")
			out = append(out, fmt.Sprint(code, " ", body))
		}
		return out
	}
	existing := sequence("target@example.test", "203.0.113")
	unknown := sequence("nobody@example.test", "198.18.0")
	for i := range existing {
		if existing[i] != unknown[i] {
			t.Fatalf("attempt %d distinguishes accounts: %q vs %q", i, existing[i], unknown[i])
		}
	}
	if existing[int(loginAccount.burst)-1][:3] != "401" || existing[int(loginAccount.burst)][:3] != "429" {
		t.Fatal("account bucket not enforced", existing)
	}
	// Normalized variants share the account bucket, even with the right password.
	if code, _ := login("198.18.1.1:1", "  TARGET@Example.test ", eventsPassword); code != 429 {
		t.Fatal("case/whitespace variant bypassed the account bucket", code)
	}
	// The targeted account does not lock out other accounts.
	if code, body := login("198.18.1.2:1", "events-http@example.test", eventsPassword); code != 200 {
		t.Fatal("other account locked out", code, body)
	}
}
