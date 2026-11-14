package userclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIdleActionsAuthBoundsAndCapacity(t *testing.T) {
	calls := 0
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		calls++
		if _, e := r.Cookie("agents-cloud-dev"); e != nil {
			t.Error("no session")
		}
		if r.Method == "POST" && (r.Header.Get("X-CSRF-Token") != "secret-csrf" || r.Header.Get("Origin") == "") {
			t.Error("no mutation authority")
		}
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(raw))
		if strings.HasSuffix(r.URL.Path, "/wake") {
			w.WriteHeader(409)
			io.WriteString(w, `{"error":"capacity_unavailable","status":"capacity_unavailable"}`)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"accepted": true})
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	if e := c.Login(context.Background(), "a@example.com", "password123"); e != nil {
		t.Fatal(e)
	}
	p, m := strings.Repeat("a", 32), strings.Repeat("b", 32)
	if _, e := c.IdleAction(context.Background(), p, m, "idle-policy", "", "", 0, IdlePolicy{}); e != nil {
		t.Fatal(e)
	}
	if _, e := c.IdleAction(context.Background(), p, m, "idle-policy-set", "", "", 0, IdlePolicy{Version: 1}); e != nil {
		t.Fatal(e)
	}
	before := calls
	for _, ttl := range []int{0, 29, 301} {
		if _, e := c.IdleAction(context.Background(), p, m, "keepalive", "", "stable", ttl, IdlePolicy{}); e == nil {
			t.Fatal("bad TTL")
		}
	}
	if calls != before {
		t.Fatal("invalid input sent")
	}
	for i := 0; i < 2; i++ {
		if _, e := c.IdleAction(context.Background(), p, m, "keepalive", "", "stable", 60, IdlePolicy{}); e != nil {
			t.Fatal(e)
		}
	}
	if bodies[len(bodies)-1] != bodies[len(bodies)-2] {
		t.Fatal("stable key/body changed")
	}
	before = calls
	_, e := c.IdleAction(context.Background(), p, m, "wake", "", "", 0, IdlePolicy{})
	var api *APIError
	if !errors.As(e, &api) || api.Code != "capacity_unavailable" || calls != before+1 {
		t.Fatal("capacity not surfaced once", e)
	}
}

func TestActivityReportPreservesIdentityAndNeverRetries(t *testing.T) {
	calls := 0
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		calls++
		if r.Method != "POST" || !strings.HasSuffix(r.URL.Path, "/activity") || r.Header.Get("X-CSRF-Token") != "secret-csrf" {
			t.Error("wrong activity authority")
		}
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(raw))
		w.WriteHeader(204)
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	if e := c.Login(context.Background(), "a@example.com", "password123"); e != nil {
		t.Fatal(e)
	}
	p, m := strings.Repeat("a", 32), strings.Repeat("b", 32)
	for i := 0; i < 2; i++ {
		if e := c.ReportActivity(context.Background(), p, m, "app-worker", 2, 17); e != nil {
			t.Fatal(e)
		}
	}
	if calls != 2 || bodies[0] != bodies[1] || bodies[0] != `{"reporter":"app-worker","generation":2,"sequence":17}` {
		t.Fatal("changed report identity", bodies)
	}
	for _, r := range []string{"", strings.Repeat("x", 65), "bad\x00reporter"} {
		if e := c.ReportActivity(context.Background(), p, m, r, 2, 18); e == nil {
			t.Fatal("invalid reporter accepted")
		}
	}
	if e := c.ReportActivity(context.Background(), p, m, "app", 0, 18); e == nil {
		t.Fatal("invalid generation")
	}
	if e := c.ReportActivity(context.Background(), p, m, "app", 2, 0); e == nil {
		t.Fatal("invalid sequence")
	}
	if calls != 2 {
		t.Fatal("invalid report sent")
	}
}
