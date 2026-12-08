package main

import (
	"bytes"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/userclient"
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

func TestTransitionCLILifecycleTargets(t *testing.T) {
	project, target := strings.Repeat("a", 32), strings.Repeat("b", 32)
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "agents-cloud-dev", Value: "session", Path: "/", HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "operator"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		if r.Method != "POST" || r.Header.Get("X-CSRF-Token") != "csrf" {
			t.Error("missing current authority")
		}
		paths = append(paths, r.URL.Path)
		w.Write([]byte(`{"accepted":true}`))
	}))
	defer server.Close()
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	os.Chmod(dir, 0700)
	input := filepath.Join(dir, "input.json")
	os.WriteFile(input, []byte(`{}`), 0600)
	common := []string{"--origin", server.URL, "--dev-loopback", "--state-dir", filepath.Join(dir, "state")}
	var out bytes.Buffer
	login := append([]string{"login"}, common...)
	if err := userCommandInput(append(login, "--email", "operator@example.test", "--password-stdin"), strings.NewReader("password\n"), &out); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct{ action, flag, request, path string }{
		{"checkpoint-transition-cleanup", "--machine", "cleanup", "/machines/" + target + "/checkpoint-transition-cleanup"},
		{"checkpoint-transition-collect", "--checkpoint", "collect", "/checkpoints/" + target + "/transition-collect"},
		{"checkpoint-transition-ownership-observation", "--checkpoint", "", "/checkpoints/" + target + "/transition-ownership-observation"},
	} {
		args := append([]string{item.action}, common...)
		args = append(args, "--project", project, item.flag, target, "--input-file", input)
		if item.request != "" {
			args = append(args, "--request", item.request)
		}
		out.Reset()
		if err := userCommandInput(args, strings.NewReader("unused"), &out); err != nil {
			t.Fatal(err)
		}
		if paths[len(paths)-1] != "/v1/projects/"+project+item.path {
			t.Fatal(paths)
		}
		before := len(paths)
		bad := append(append([]string{}, args...), "--machine", target)
		if item.flag == "--machine" {
			bad = append(append([]string{}, args...), "--checkpoint", target)
		}
		if err := userCommandInput(bad, strings.NewReader("unused"), &out); err == nil || len(paths) != before {
			t.Fatal("mixed target reached transport")
		}
	}
}
