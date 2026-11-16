package userclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDisposalExactDurableReplayAndRevocation(t *testing.T) {
	var bodies []string
	revoked := false
	lost := true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/v1/projects/project/machines/"+strings.Repeat("e", 32)+"/checkpoint-resume-dispose" || r.Header.Get("X-CSRF-Token") != "secret-csrf" {
			t.Error("wrong typed authority")
		}
		var body json.RawMessage
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("invalid body")
		}
		bodies = append(bodies, string(body))
		if lost {
			lost = false
			conn, _, e := w.(http.Hijacker).Hijack()
			if e != nil {
				t.Error(e)
				return
			}
			conn.Close()
			return
		}
		if revoked {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"error":"forbidden"}`))
			return
		}
		w.Write([]byte(`{"checkpoint":{"id":"retirement"},"replayed":true}`))
	}))
	defer server.Close()
	dir := privateDir(t)
	c := openTest(t, server.URL, dir)
	ctx := context.Background()
	if e := c.Login(ctx, "admin@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	retirement := strings.Repeat("a", 32)
	machine := strings.Repeat("e", 32)
	if _, e := c.DisposeCheckpointResume(ctx, "dispose-one", "project", machine, retirement); e == nil {
		t.Fatal("lost response credited")
	}
	c.Close()
	c = openTest(t, server.URL, dir)
	defer c.Close()
	if _, e := c.DisposeCheckpointResume(ctx, "dispose-one", "project", machine, retirement); e != nil {
		t.Fatal(e)
	}
	revoked = true
	if _, e := c.DisposeCheckpointResume(ctx, "dispose-one", "project", machine, retirement); e == nil {
		t.Fatal("cached success bypassed revocation")
	}
	if len(bodies) != 3 || bodies[0] != bodies[1] || bodies[1] != bodies[2] {
		t.Fatal("exact replay lost", len(bodies))
	}
	for _, changed := range []struct{ project, machine, retirement string }{{"other", machine, retirement}, {"project", strings.Repeat("f", 32), retirement}, {"project", machine, strings.Repeat("f", 32)}} {
		if _, e := c.DisposeCheckpointResume(ctx, "dispose-one", changed.project, changed.machine, changed.retirement); e == nil {
			t.Fatal("changed inputs reused key")
		}
	}
	for _, bad := range []string{"", "../operation", strings.Repeat("f", 31)} {
		if _, e := c.DisposeCheckpointResume(ctx, "invalid", "project", machine, bad); e == nil {
			t.Fatal("invalid retirement accepted")
		}
	}
	if len(bodies) != 3 {
		t.Fatal("invalid requests reached server")
	}
	var payload map[string]json.RawMessage
	if json.Unmarshal([]byte(bodies[0]), &payload) != nil || len(payload) != 2 || payload["key"] == nil || payload["retirement_operation_id"] == nil {
		t.Fatal("unexpected body", bodies[0])
	}
}
func TestDisposalStatusRequiresCurrentAuthentication(t *testing.T) {
	calls := 0
	revoked := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		calls++
		if r.Method != "GET" || r.URL.Path != "/v1/projects/project/machines/"+strings.Repeat("a", 32)+"/checkpoint-resume-disposals/"+strings.Repeat("b", 32) {
			t.Error("wrong status target")
		}
		if _, e := r.Cookie("agents-cloud-dev"); e != nil {
			t.Error("unauthenticated status")
		}
		if revoked {
			w.WriteHeader(403)
			w.Write([]byte(`{"error":"forbidden"}`))
			return
		}
		w.Write([]byte(`{"status":"pending"}`))
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	ctx := context.Background()
	if _, e := c.CheckpointResumeDisposal(ctx, "project", strings.Repeat("a", 32), strings.Repeat("b", 32)); e == nil || calls != 0 {
		t.Fatal("missing login accepted")
	}
	if e := c.Login(ctx, "admin@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	if _, e := c.CheckpointResumeDisposal(ctx, "project", strings.Repeat("a", 32), strings.Repeat("b", 32)); e != nil {
		t.Fatal(e)
	}
	revoked = true
	if _, e := c.CheckpointResumeDisposal(ctx, "project", strings.Repeat("a", 32), strings.Repeat("b", 32)); e == nil {
		t.Fatal("cached status bypassed revocation")
	}
	if _, e := c.CheckpointResumeDisposal(ctx, "project", strings.Repeat("a", 32), "../escape"); e == nil || calls != 2 {
		t.Fatal("invalid operation reached server")
	}
}
