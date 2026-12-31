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

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/userclient"
)

func TestUserProvisioningRejectsSecretFlagsAndInvalidTargets(t *testing.T) {
	for _, args := range [][]string{{"user-create", "--password", "secret-must-not-echo"}, {"user-create", "--request", "new"}, {"admin-users", "--spec-stdin"}, {"member-set", "--request", "m", "--spec-stdin", "--project", "p"}, {"project-create", "--request", "p", "--spec-stdin", "--user", "x"}, {"user-disable", "--request", "d", "--spec-stdin"}, {"user-disable", "--request", "d", "--spec-stdin", "--user", "x", "--project", "p"}, {"user-disable", "--user", "x", "--spec-stdin"}, {"user-disable", "--request", "d", "--user", "x"}} {
		var out bytes.Buffer
		e := userCommandInput(args, strings.NewReader("{}"), &out)
		if e == nil || strings.Contains(e.Error(), "secret-must-not-echo") || out.Len() != 0 {
			t.Fatal("invalid flags accepted/leaked", e)
		}
	}
}

func TestUserProvisioningCursorFlags(t *testing.T) {
	id := strings.Repeat("ab", 16)
	for _, args := range [][]string{
		{"admin-users", "--after="},
		{"admin-projects", "--after"},
		{"project-members", "--project", id, "--after", strings.ToUpper(id)},
		{"admin-users", "--after", id, "--after=" + id},
		{"admin-users", "--after", id, "extra"},
		{"admin-users", "--after", id, "--limit", "1"},
		{"project-members", "--after", id},
		{"admin-projects", "--after", id, "--project", id},
		{"admin-projects", "--after", id, "--spec-stdin"},
		{"admin-users", "--after", id, "--request", "create"},
		{"admin-users", "--after", id, "--user", id},
		{"user-create", "--spec-stdin", "--request", "create", "--after", id},
		{"project-create", "--spec-stdin", "--request", "create", "--after", id},
		{"member-set", "--spec-stdin", "--request", "edit", "--project", id, "--user", id, "--after", id},
		{"member-remove", "--spec-stdin", "--request", "remove", "--project", id, "--user", id, "--after", id},
		{"user-disable", "--spec-stdin", "--request", "disable", "--user", id, "--after", id},
	} {
		var out bytes.Buffer
		err := userCommandInput(args, strings.NewReader("{}"), &out)
		if err == nil || !(strings.Contains(err.Error(), "provisioning") || strings.Contains(err.Error(), "inventory")) || out.Len() != 0 {
			t.Errorf("%v: expected flag refusal before opening a profile, got %v", args, err)
		}
	}
}

func TestUserProvisioningNextPage(t *testing.T) {
	id, project := strings.Repeat("a", 32), strings.Repeat("b", 32)
	first := `{"entries":[{"id":"` + id + `"}],"truncated":true}`
	last := `{"entries":[],"truncated":false}`
	routes := map[string]string{
		"admin-users":     "/v1/admin/users",
		"admin-projects":  "/v1/admin/projects",
		"project-members": "/v1/admin/projects/" + project + "/members",
	}
	for action, path := range routes {
		t.Run(action, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/login" {
					http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "test-session", Path: "/", HttpOnly: true})
					json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "admin"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
					return
				}
				cookie, err := r.Cookie("shapebox-dev")
				if err != nil || cookie.Value != "test-session" || r.Method != "GET" || r.ContentLength != 0 {
					t.Error("expected authenticated GET without a payload")
				}
				switch r.RequestURI {
				case path:
					io.WriteString(w, first)
				case path + "?after=" + id:
					io.WriteString(w, last)
				default:
					t.Errorf("unexpected path %s", r.RequestURI)
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer server.Close()
			dir := provisioningProfile(t, server.URL)
			args := []string{"user", action, "--origin", server.URL, "--state-dir", dir, "--dev-loopback"}
			if action == "project-members" {
				args = append(args, "--project", project)
			}
			var out bytes.Buffer
			if err := run(args, &out); err != nil || out.String() != first+"\n" {
				t.Fatal("first page", err, out.String())
			}
			var page auth.ProvisionInventory
			if err := json.Unmarshal(out.Bytes(), &page); err != nil || !page.Truncated || len(page.Entries) == 0 {
				t.Fatal("expected a truncated inventory", err)
			}
			out.Reset()
			if err := run(append(args, "--after", page.Entries[len(page.Entries)-1].ID), &out); err != nil || out.String() != last+"\n" {
				t.Fatal("last page", err, out.String())
			}
		})
	}
}

func provisioningProfile(t *testing.T, origin string) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	c, err := userclient.Open(userclient.Config{Origin: origin, StateDirectory: dir, DevLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	err = c.Login(t.Context(), "admin@example.test", "password")
	c.Close()
	if err != nil {
		t.Fatal(err)
	}

	return dir
}

func TestUserProvisioningMembershipReplay(t *testing.T) {
	project, user := strings.Repeat("a", 32), strings.Repeat("b", 32)
	path := "/v1/admin/projects/" + project + "/members/" + user
	type request struct {
		Path     string          `json:"-"`
		Key      string          `json:"key"`
		Spec     json.RawMessage `json:"spec"`
		Action   string          `json:"action"`
		Password *string         `json:"password"`
	}
	var calls []request
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "test-session", Path: "/", HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "admin"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		var req request
		if r.Method != "POST" || r.Header.Get("X-CSRF-Token") != "csrf" || json.NewDecoder(r.Body).Decode(&req) != nil || req.Key == "" {
			t.Error("invalid membership request")
		}
		req.Path = r.RequestURI
		calls = append(calls, req)
		if req.Path == path+"/receipt" {
			var spec auth.ProvisionSpec
			if req.Password != nil || json.Unmarshal(req.Spec, &spec) != nil {
				t.Error("unexpected receipt payload")
			}
			json.NewEncoder(w).Encode(auth.ProvisionReceipt{
				ID: strings.Repeat("c", 32), Action: req.Action, ProjectID: project,
				UserID: user, Role: spec.Role, CreatedAt: time.Unix(1234, 0).UTC(),
			})
			return
		}
		io.WriteString(w, `{"id":"receipt"}`)
	}))
	defer server.Close()
	dir := provisioningProfile(t, server.URL)
	for _, tc := range []struct{ name, action, input, canonical, changed string }{
		{"add", "member-set", `{"expected_role":"absent","role":"viewer"}`, `{"role":"viewer","expected_role":"absent"}`, `{"role":"viewer","expected_role":"admin"}`},
		{"remove", "member-remove", `{"expected_role":"viewer"}`, `{"expected_role":"viewer"}`, `{}`},
		{"legacy-set", "member-set", `{"role":"viewer"}`, `{"role":"viewer"}`, `{"role":"viewer","expected_role":"absent"}`},
		{"legacy-remove", "member-remove", `{}`, `{}`, `{"expected_role":"operator"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{tc.action, "--origin", server.URL, "--state-dir", dir, "--dev-loopback", "--project", project, "--user", user, "--request", tc.name, "--spec-stdin"}
			start := len(calls)
			lookup := append([]string{tc.action + "-receipt"}, args[1:]...)
			var out bytes.Buffer
			if err := userCommandInput(lookup, strings.NewReader(tc.input), &out); err == nil || out.Len() != 0 || len(calls) != start {
				t.Fatal("unknown request reached the server or returned a receipt")
			}
			if _, err := os.Stat(filepath.Join(dir, "request-operator-"+tc.name+".json")); !os.IsNotExist(err) {
				t.Fatal("lookup reserved a new key", err)
			}
			for _, raw := range []string{tc.input, tc.canonical} {
				if err := userCommandInput(args, strings.NewReader(raw), io.Discard); err != nil {
					t.Fatal(err)
				}
			}
			if err := userCommandInput(args, strings.NewReader(tc.changed), io.Discard); err == nil {
				t.Fatal("changed precondition reused name")
			}
			got := calls[start:]
			if len(got) != 2 || got[0].Key != got[1].Key {
				t.Fatalf("unexpected replay %v", got)
			}
			want := path
			if tc.action == "member-remove" {
				want += "/remove"
			}
			for _, req := range got {
				if req.Path != want || string(req.Spec) != tc.canonical {
					t.Errorf("unexpected request %s %s", req.Path, req.Spec)
				}
			}
			if err := userCommandInput(lookup, strings.NewReader(tc.changed), &out); err == nil || out.Len() != 0 || len(calls) != start+2 {
				t.Fatal("changed input reached the receipt service")
			}
			if err := userCommandInput(lookup, strings.NewReader(tc.input), &out); err != nil || len(calls) != start+3 {
				t.Fatal("receipt lookup", err)
			}
			req := calls[start+2]
			action := strings.Replace(tc.action, "-", ".", 1)
			var receipt auth.ProvisionReceipt
			if req.Path != path+"/receipt" || req.Action != action || req.Key != got[0].Key || string(req.Spec) != tc.canonical ||
				json.Unmarshal(out.Bytes(), &receipt) != nil || receipt.Action != action || receipt.UserID != user || receipt.ProjectID != project {
				t.Fatal("receipt was not bound to the original request")
			}
		})
	}
}
