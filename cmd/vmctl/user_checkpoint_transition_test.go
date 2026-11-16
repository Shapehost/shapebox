package main

import (
	"bytes"
	"encoding/json"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/userclient"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTransitionCLIRejectsMixedAndAuthorityFlags(t *testing.T) {
	for _, args := range [][]string{
		{"checkpoint-transition-policy-approve"},
		{"checkpoint-transition-policy-approve", "--request", "r", "--input-file", "/missing", "--project", "p"},
		{"checkpoint-transition-prepare", "--request", "r", "--input-file", "/missing"},
		{"checkpoint-transition-prepare", "--request", "r", "--input-file", "/missing", "--project", "p", "--machine", "m", "--force"},
		{"checkpoint-transition-policy-revoke", "--policy", "p", "--request", "r"},
		{"checkpoint-transition-policy-revoke", "--policy", "p", "--body", "{}"},
	} {
		var out bytes.Buffer
		if err := userCommandInput(args, strings.NewReader("must not read"), &out); err == nil || out.Len() != 0 {
			t.Fatal("accepted invalid flags", args)
		}
	}
}

func TestTransitionCLIAuthenticatedPolicyAndRevocation(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "agents-cloud-dev", Value: "session", Path: "/", HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "admin"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		calls++
		if r.Method != "POST" || r.Header.Get("X-CSRF-Token") != "csrf" {
			t.Error("missing authority")
		}
		if _, e := r.Cookie("agents-cloud-dev"); e != nil {
			t.Error(e)
		}
		if r.URL.Path != "/v1/checkpoint-transition-policies" && r.URL.Path != "/v1/checkpoint-transition-policies/"+strings.Repeat("a", 32)+"/revoke" {
			t.Error("unexpected route", r.URL.Path)
		}
		w.Write([]byte(`{"execution_authorized":false}`))
	}))
	defer server.Close()
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	dir, _ = filepath.EvalSymlinks(dir)
	common := []string{"--origin", server.URL, "--dev-loopback", "--state-dir", filepath.Join(dir, "state")}
	now := time.Now().UTC()
	spec := userclient.TransitionPolicyInput{Pool: "lab", Policy: hostruntime.CheckpointTransitionPolicy{Version: 1, PolicyID: strings.Repeat("a", 32), Contract: hostruntime.CheckpointTransitionContract, SourceHelperSHA256: strings.Repeat("b", 64), TargetHelperSHA256: strings.Repeat("c", 64), AuditEvidenceSHA256: strings.Repeat("d", 64), NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}}
	raw, _ := json.Marshal(spec)
	path := filepath.Join(dir, "policy.json")
	if e := os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	var out bytes.Buffer
	login := append([]string{"login"}, common...)
	login = append(login, "--email", "admin@example.test", "--password-stdin")
	if e := userCommandInput(login, strings.NewReader("password\n"), &out); e != nil {
		t.Fatal(e)
	}
	approve := append([]string{"checkpoint-transition-policy-approve"}, common...)
	approve = append(approve, "--request", "p1", "--input-file", path)
	revoke := append([]string{"checkpoint-transition-policy-revoke"}, common...)
	revoke = append(revoke, "--policy", spec.Policy.PolicyID)
	for _, args := range [][]string{approve, approve, revoke} {
		out.Reset()
		if e := userCommandInput(args, strings.NewReader("must not consume"), &out); e != nil || strings.TrimSpace(out.String()) != `{"execution_authorized":false}` {
			t.Fatal(e, out.String())
		}
	}
	if calls != 3 {
		t.Fatal("replay bypassed server", calls)
	}
}
