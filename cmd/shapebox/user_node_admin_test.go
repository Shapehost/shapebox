package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// CKP-104: node-revoke surfaces checkpoint_holds_remain with the count and the
// two ways forward, and sends the acceptance only with
// --accept-checkpoint-hold-leak.
func TestUserNodeRevokeCheckpointHoldGate(t *testing.T) {
	node := "0123456789abcdef0123456789abcdef"
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "agents-cloud-dev", Value: "session", Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "admin"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		if r.URL.Path != "/v1/nodes/"+node+"/revoke" || r.Method != "POST" {
			t.Error("wrong revoke route", r.Method, r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(body))
		if strings.Contains(string(body), "accept_checkpoint_hold_leak") {
			w.Write([]byte(`{"node_id":"` + node + `","revoked":true,"checkpoint_hold_leak":{"basis":"accepted","checkpoint_holds":2,"checkpoint_hold_disk_mib":640,"holds":[]}}`))
			return
		}
		w.WriteHeader(409)
		w.Write([]byte(`{"error":"checkpoint_holds_remain","node_id":"` + node + `","checkpoint_holds":2,"checkpoint_hold_disk_mib":640,"holds":[]}`))
	}))
	defer server.Close()
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	dir, _ = filepath.EvalSymlinks(dir)
	common := []string{"--origin", server.URL, "--dev-loopback", "--state-dir", dir}
	var output bytes.Buffer
	if e := userCommandInput(append(append([]string{"login"}, common...), "--email", "admin@example.test", "--password-stdin"), strings.NewReader("private-password\n"), &output); e != nil {
		t.Fatal(e)
	}
	output.Reset()
	e := userCommandInput(append(append([]string{"node-revoke"}, common...), "--node", node, "--confirm", node, "--reason", "decommission"), strings.NewReader(""), &output)
	if e == nil || output.Len() != 0 || !strings.Contains(e.Error(), "checkpoint_holds_remain (2 checkpoint holds, 640 MiB)") || !strings.Contains(e.Error(), "not revoked") || !strings.Contains(e.Error(), "--accept-checkpoint-hold-leak") {
		t.Fatal("refusal", e, output.String())
	}
	if e = userCommandInput(append(append([]string{"node-revoke"}, common...), "--node", node, "--confirm", node, "--reason", "decommission", "--accept-checkpoint-hold-leak"), strings.NewReader(""), &output); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(output.String(), `"checkpoint_hold_leak":{"basis":"accepted","checkpoint_holds":2`) {
		t.Fatal("accepted output", output.String())
	}
	if len(bodies) != 2 || bodies[0] != `{"reason":"decommission"}` || bodies[1] != `{"accept_checkpoint_hold_leak":true,"reason":"decommission"}` {
		t.Fatalf("bodies %q", bodies)
	}
}
