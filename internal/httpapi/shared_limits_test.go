package httpapi

import (
	"bytes"
	"net/http/httptest"
	"regexp"
	"sort"
	"testing"

	"github.com/shapehost/shapebox/internal/config"
)

// Every POST route of the authorization matrix is classified into exactly the
// documented shared per-user class (docs/operator/request-limits.md#shared-budgets).
// A new ticket or expensive mutation route must be added here and to
// sharedUserKind.
func TestSharedUserClassificationMatchesAuthzMatrix(t *testing.T) {
	want := map[string]sharedKind{
		"POST /v1/node-enrollments":                               sharedTicket,
		"POST /v1/nodes/{node}/certificate-recovery":              sharedTicket,
		"POST " + authzMachine("previews"):                        sharedTicket,
		"POST " + authzMachine("previews/{id}/bootstrap-tickets"): sharedTicket,
		"POST " + authzMachine("desktops/{id}/tickets"):           sharedTicket,
		"POST " + authzMachine("terminals/{id}/tickets"):          sharedTicket,
		"POST " + authzMachine("file-transfers/{id}/tickets"):     sharedTicket,
		"POST /v1/projects/{project}/machines":                    sharedMutation,
		"POST " + authzMachine("start"):                           sharedMutation,
		"POST " + authzMachine("wake"):                            sharedMutation,
		"POST " + authzMachine("suspend"):                         sharedMutation,
		"POST " + authzMachine("resume"):                          sharedMutation,
		"POST " + authzMachine("snapshots"):                       sharedMutation,
		"POST /v1/projects/{project}/snapshots/{id}/restore":      sharedMutation,
		"POST /v1/projects/{project}/snapshots/{id}/publications": sharedMutation,
		"POST /v1/projects/{project}/publications/{id}/restore":   sharedMutation,
	}
	placeholder := regexp.MustCompile(`\{[a-z]+\}`)
	seen := map[string]bool{}
	var unexpected []string
	for _, route := range authzRoutes {
		path := placeholder.ReplaceAllStringFunc(route.Path, func(p string) string { return p[1:len(p)-1] + "-1" })
		r := httptest.NewRequest(route.Method, path, nil)
		got := sharedUserKind(r)
		if w, ok := want[route.name()]; ok {
			seen[route.name()] = true
			if got != w {
				t.Errorf("%s: shared kind %d, want %d", route.name(), got, w)
			}
		} else if got != sharedNone {
			unexpected = append(unexpected, route.name())
		}
	}
	sort.Strings(unexpected)
	if len(unexpected) > 0 {
		t.Errorf("routes charged to a shared class without being documented: %v", unexpected)
	}
	for name := range want {
		if !seen[name] {
			t.Errorf("%s is no longer in the authorization matrix", name)
		}
	}
	for _, path := range []string{"/v1/projects//machines", "/v1/projects/p/machines/m/start/", "/v2/node-enrollments", "/v1/node-enrollments/x"} {
		if k := sharedUserKind(httptest.NewRequest("POST", path, nil)); k != sharedNone {
			t.Errorf("%s classified %d", path, k)
		}
	}
	if k := sharedUserKind(httptest.NewRequest("GET", "/v1/projects/p/machines", nil)); k != sharedNone {
		t.Error("GET classified", k)
	}
}

// The credential classes mirror the in-process login and redeem throttles,
// the attacker-keyed classes have a bounded slot count, and only the project
// mutation class fails open.
func TestSharedClassesBoundedAndPolicy(t *testing.T) {
	c := newSharedClasses(config.DefaultRequestLimits().Shared)
	ids := map[int16]bool{}
	for name, class := range map[string]struct {
		got      int16
		slots    uint64
		failOpen bool
		wantSlot bool
		wantOpen bool
	}{
		"login_address":    {c.loginAddress.ID, c.loginAddress.Slots, c.loginAddress.FailOpen, true, false},
		"login_account":    {c.loginAccount.ID, c.loginAccount.Slots, c.loginAccount.FailOpen, true, false},
		"redeem_address":   {c.redeem.ID, c.redeem.Slots, c.redeem.FailOpen, true, false},
		"ticket_issue":     {c.ticket.ID, c.ticket.Slots, c.ticket.FailOpen, false, false},
		"project_mutation": {c.mutation.ID, c.mutation.Slots, c.mutation.FailOpen, false, true},
	} {
		if ids[class.got] || class.got < 1 {
			t.Errorf("%s: duplicate or invalid class id %d", name, class.got)
		}
		ids[class.got] = true
		if class.wantSlot != (class.slots > 0 && class.slots <= 1<<16) || class.failOpen != class.wantOpen {
			t.Errorf("%s: slots %d fail-open %v", name, class.slots, class.failOpen)
		}
	}
	if c.loginAddress.Rate.Burst != loginClient.burst || c.loginAddress.Rate.PerSecond != loginClient.rate || c.loginAccount.Rate.Burst != loginAccount.burst || c.loginAccount.Rate.PerSecond != loginAccount.rate || c.redeem.Rate.Burst != redeemClient.burst || c.redeem.Rate.PerSecond != redeemClient.rate {
		t.Fatal("credential classes drifted from the in-process throttle", c)
	}
}

// Without a database the credential routes fail closed after the in-process
// tier admitted them: 503, one shared attempt, and the authentication service
// is never reached.
func TestSharedCredentialClassFailsClosedWithoutDatabase(t *testing.T) {
	h, db, _ := limitedHandler(t, generousLimits(), loopbackConfig())
	r := httptest.NewRequest("POST", "http://127.0.0.1:8080/v1/login", bytes.NewReader([]byte(`{"email":"a@example.test","password":"long enough password"}`)))
	r.RemoteAddr = "192.0.2.10:1"
	r.Header.Set("Origin", "http://127.0.0.1:8080")
	r.Header.Set("Content-Type", "application/json")
	w := serve(h, r)
	if w.Code != 503 || w.Header().Get("Retry-After") != "1" || !bytes.Contains(w.Body.Bytes(), []byte("temporarily_unavailable")) {
		t.Fatal("login must fail closed", w.Code, w.Body.String())
	}
	if h.shared.Calls() != 1 || h.shared.Failures() != 1 || db.n.Load() != 1 {
		t.Fatal("shared tier attempts", h.shared.Calls(), h.shared.Failures(), db.n.Load())
	}
}
