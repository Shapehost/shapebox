//go:build integration

package httpapi

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/authpolicy"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/operations"
)

func TestOIDCAccessMatrixOpenStream(t *testing.T) {
	for _, change := range []string{"eviction", "unbind", "membership removal", "disable"} {
		t.Run(change, func(t *testing.T) {
			f := newEventFixture(t)
			provision := func(key, action string, spec auth.ProvisionSpec, password string) auth.ProvisionReceipt {
				t.Helper()
				receipt, err := f.service.Provision(f.ctx, f.token, strings.Repeat(key, 32), action, spec, password)
				if err != nil {
					t.Fatal(action, err)
				}
				return receipt
			}
			const email = "viewer@example.test"
			user := provision("1", "user.create", auth.ProvisionSpec{Email: email}, eventsPassword).UserID
			provision("2", "member.set", auth.ProvisionSpec{ProjectID: f.project, UserID: user, Role: "viewer"}, "")
			if err := f.service.BindOIDC(f.ctx, policyIssuer, "viewer", email); err != nil {
				t.Fatal(err)
			}
			// Give this session a distinct, earlier auth_time so pruning is
			// deterministic even if subsequent logins share a timestamp.
			login, err := f.service.LoginOIDCWith(f.ctx, policyIssuer, "viewer", auth.OIDCLoginOptions{AuthenticatedAt: time.Now().Add(-time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			resp, cancel := f.openAs(t, login.SessionToken)
			defer cancel()
			defer resp.Body.Close()
			reader := bufio.NewReader(resp.Body)
			if resp.StatusCode != 200 || !strings.Contains(readEvent(t, reader), "operation.requested") {
				t.Fatal("viewer could not read initial event", resp.StatusCode)
			}

			want := http.StatusUnauthorized
			switch change {
			case "eviction":
				for i := 0; i < 10; i++ {
					if _, err := f.service.LoginOIDC(f.ctx, policyIssuer, "viewer"); err != nil {
						t.Fatal(err)
					}
				}
			case "unbind":
				if err := f.service.UnbindOIDC(f.ctx, policyIssuer, "viewer"); err != nil {
					t.Fatal(err)
				}
			case "membership removal":
				provision("3", "member.remove", auth.ProvisionSpec{ProjectID: f.project, UserID: user}, "")
				want = http.StatusNotFound
			case "disable":
				provision("3", "user.disable", auth.ProvisionSpec{UserID: user}, "")
			}
			store := operations.Store{DB: f.db}
			if _, _, err := store.Transition(f.ctx, operations.TransitionRequest{ProjectID: f.project, OperationID: f.operation, Key: "running", Status: "running"}); err != nil {
				t.Fatal(err)
			}
			if rest, err := io.ReadAll(reader); err != nil || strings.Contains(string(rest), "data:") {
				t.Fatal("stream failed to close before a later revision", err)
			}
			waitStreamSlots(t, f.handler, 0)
			replay, stop := f.openAs(t, login.SessionToken)
			defer stop()
			defer replay.Body.Close()
			if replay.StatusCode != want {
				t.Fatalf("reconnect returned %d, want %d", replay.StatusCode, want)
			}
			// Recognition by the limiter cannot authorize the reconnect. A
			// failed authentication must also discard any stale recognition.
			if want == http.StatusUnauthorized {
				f.handler.limits.mu.Lock()
				_, recognized := f.handler.limits.hints[sessionDigest(login.SessionToken)]
				f.handler.limits.mu.Unlock()
				if recognized {
					t.Fatal("unauthorized reconnect retained limiter hint")
				}
			}
		})
	}
}

func TestOIDCAccessMatrixPolicyChangeAndProviderRefusal(t *testing.T) {
	f := newPolicyFixture(t, nil)
	password := f.sessionFrom(f.passwordLogin("admin@example.test"))
	old, _, _ := f.oidcLogin("admin-subject", authpolicy.Claims{})
	if password == nil || old == nil {
		t.Fatal("pre-policy sessions missing")
	}
	f.h.policy = authpolicy.New(&config.AuthenticationPolicyConfig{
		AuthenticationStrength: config.AuthenticationStrength{RequiredAMR: []string{"mfa"}},
		PlatformAdmin:          &config.AuthenticationStrength{RequiredAMR: []string{"hwk"}},
		PasswordSessions:       config.PasswordSessionsRefusePlatformAdmin,
	})
	if w := f.passwordLogin("admin@example.test"); w.Code != 403 {
		t.Fatal("new password login", w.Code)
	}
	if weak, location, _ := f.oidcLogin("admin-subject", strength("", "mfa")); weak != nil || location != "/login#oidc-error" {
		t.Fatal("new admin login without required method")
	}
	fresh, _, _ := f.oidcLogin("admin-subject", strength("", "mfa", "hwk"))
	if fresh == nil {
		t.Fatal("new admin login refused")
	}
	// A provider refusing a later sign-in does not signal local revocation.
	start := f.do("POST", "/v1/oidc/start", "{}", nil)
	var flow struct {
		URL string `json:"authorization_url"`
	}
	if start.Code != 200 || json.Unmarshal(start.Body.Bytes(), &flow) != nil || len(start.Result().Cookies()) != 1 {
		t.Fatal("could not start flow", start.Code)
	}
	u, err := url.Parse(flow.URL)
	if err != nil || u.Query().Get("state") == "" {
		t.Fatal("authorization URL missing state")
	}
	// With the global bucket empty, this process reserves one callback
	// for a started flow, even if the provider returns an error.
	clock := &fakeClock{t: time.Now()}
	f.h.login.now = clock.now
	f.h.login.global = tokenBucket{last: clock.t}
	callback := "/v1/oidc/callback?error=access_denied&state=" + u.Query().Get("state")
	browser := start.Result().Cookies()[0]
	denied := f.do("GET", callback, "", nil, browser)
	if denied.Code != 303 || denied.Header().Get("Location") != "/login#oidc-error" || f.sessionFrom(denied) != nil {
		t.Fatal("provider refusal created a session")
	}
	if replay := f.do("GET", callback, "", nil, browser); replay.Code != 429 || f.sessionFrom(replay) != nil {
		t.Fatal("flow got a second reserved callback", replay.Code)
	}
	for _, session := range []*http.Cookie{password, old, fresh} {
		if w := f.do("GET", "/v1/admin/users", "", session); w.Code != 200 {
			t.Fatal("existing admin session lost local access", w.Code)
		}
	}
}

func TestOIDCAccessMatrixOperationMembership(t *testing.T) {
	f := newEventFixture(t)
	for _, role := range []string{"viewer", "operator", "admin", "owner", "nonmember"} {
		t.Run(role, func(t *testing.T) {
			want := 200
			member := role
			if role == "nonmember" {
				member = ""
				want = 404
			}
			id := "role-" + role
			token := f.addEventsUser(t, id, member)
			if role == "nonmember" {
				if _, err := f.db.ExecContext(f.ctx, `UPDATE auth_users SET platform_admin=true WHERE id=$1`, id); err != nil {
					t.Fatal(err)
				}
			}
			path := "/v1/projects/" + f.project + "/operations/" + f.operation
			r := httptest.NewRequest(http.MethodGet, f.server.URL+path, nil)
			r.AddCookie(&http.Cookie{Name: f.handler.cookie, Value: token})
			w := httptest.NewRecorder()
			f.handler.ServeHTTP(w, r)
			if w.Code != want {
				t.Fatalf("operation HTTP %d want %d", w.Code, want)
			}
			resp, cancel := f.openAs(t, token)
			defer cancel()
			defer resp.Body.Close()
			if resp.StatusCode != want {
				t.Fatalf("events HTTP %d want %d", resp.StatusCode, want)
			}
			if want == 200 && !strings.Contains(readEvent(t, bufio.NewReader(resp.Body)), "operation.requested") {
				t.Fatal("first event missing")
			}
		})
	}
}
