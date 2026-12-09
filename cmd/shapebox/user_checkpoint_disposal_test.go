package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDisposalCLIRejectsMissingAndAuthorityFlags(t *testing.T) {
	for _, args := range [][]string{
		{"checkpoint-resume-dispose"},
		{"checkpoint-resume-dispose", "--project", "p", "--machine", "m", "--request", "r", "--retirement-operation", "o", "--body", "{}"},
		{"checkpoint-resume-dispose", "--project", "p", "--machine", "m", "--request", "r", "--retirement-operation", "o", "--reservation-bytes", "1"},
		{"checkpoint-resume-dispose", "--project", "p", "--machine", "m", "--request", "r", "--retirement-operation", "o", "--operation", "x"},
		{"checkpoint-resume-disposal", "--project", "p", "--machine", "m"},
		{"checkpoint-resume-disposal", "--project", "p", "--machine", "m", "--operation", "o", "--request", "r"},
		{"checkpoint-resume-disposal", "--project", "p", "--machine", "m", "--operation", "o", "extra"},
	} {
		var out bytes.Buffer
		if e := userCommandInput(args, strings.NewReader("never consumed"), &out); e == nil || out.Len() != 0 {
			t.Fatal("invalid flags accepted", args)
		}
	}
}

func TestDisposalCLIAuthenticatedSubmitAndRead(t *testing.T) {
	machine, retirement, operation := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "agents-cloud-dev", Value: "session", Path: "/", HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "admin"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		calls++
		if _, e := r.Cookie("agents-cloud-dev"); e != nil {
			t.Error("missing authentication")
		}
		base := "/v1/projects/project/machines/" + machine
		if r.Method == "POST" {
			if r.URL.Path != base+"/checkpoint-resume-dispose" || r.Header.Get("X-CSRF-Token") != "csrf" {
				t.Error("wrong submit authority")
			}
			var body map[string]string
			if json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 2 || body["retirement_operation_id"] != retirement || len(body["key"]) != 32 {
				t.Error("wrong typed body", body)
			}
		} else if r.Method != "GET" || r.URL.Path != base+"/checkpoint-resume-disposals/"+operation {
			t.Error("wrong lookup")
		}
		w.Write([]byte(`{"status":"pending"}`))
	}))
	defer server.Close()
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	dir, _ = filepath.EvalSymlinks(dir)
	common := []string{"--origin", server.URL, "--dev-loopback", "--state-dir", dir}
	var out bytes.Buffer
	login := append([]string{"login"}, common...)
	login = append(login, "--email", "admin@example.test", "--password-stdin")
	if e := userCommandInput(login, strings.NewReader("password\n"), &out); e != nil {
		t.Fatal(e)
	}
	for _, action := range []string{"checkpoint-resume-dispose", "checkpoint-resume-disposal"} {
		args := append([]string{action}, common...)
		args = append(args, "--project", "project", "--machine", machine)
		if action == "checkpoint-resume-dispose" {
			args = append(args, "--request", "dispose-one", "--retirement-operation", retirement)
		} else {
			args = append(args, "--operation", operation)
		}
		out.Reset()
		if e := userCommandInput(args, strings.NewReader("must-not-be-read"), &out); e != nil || strings.TrimSpace(out.String()) != `{"status":"pending"}` {
			t.Fatal(e, out.String())
		}
	}
	if calls != 2 {
		t.Fatal(calls)
	}
}
