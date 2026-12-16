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

	"github.com/shapehost/shapebox/internal/userclient"
)

// SNP-06/SNP-13 S1 and S5: shapebox user publication-holder validates its flags before
// opening a profile, so no request is sent for an invalid command.
func TestUserPublicationHolderFlags(t *testing.T) {
	hash := strings.Repeat("a", 64)
	id := strings.Repeat("1", 32)
	cursor := strings.Repeat("ab12", 24)
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"publication-holder"}, "usage: shapebox user publication-holder"},
		{[]string{"publication-holder", "rotate"}, "unsupported publication-holder command"},
		{[]string{"publication-holder", "list", "--role", "collector"}, "takes only --node"},
		{[]string{"publication-holder", "grant", "--node", "n", "--role", "collector", "--rotation-due"}, "requires --node ID and --role"},
		{[]string{"publication-holder", "rotated", "--holder", id}, "rotated requires --holder ID and --confirm"},
		{[]string{"publication-holder", "rotated", "--holder", id, "--confirm", strings.Repeat("2", 32)}, "rotated requires --holder ID and --confirm"},
		{[]string{"publication-holder", "rotated", "--holder", id, "--confirm", id, "--rotation-due"}, "rotated requires --holder ID and --confirm"},
		{[]string{"publication-holder", "rotated", "--holder", id, "--confirm", id, "--node", "n"}, "rotated requires --holder ID and --confirm"},
		{[]string{"publication-holder", "revoke", "--holder", id, "--confirm", id, "--rotation-due"}, "revoke requires --holder ID and --confirm"},
		{[]string{"publication-holder", "list", "--holder", id}, "takes only --node"},
		{[]string{"publication-holder", "list", "--after="}, "invalid publication-holder list flags"},
		{[]string{"publication-holder", "list", "--after", id}, "invalid publication-holder list flags"},
		{[]string{"publication-holder", "list", "--after", strings.ToUpper(cursor)}, "invalid publication-holder list flags"},
		{[]string{"publication-holder", "list", "--after", cursor, "--after", cursor}, "invalid publication-holder list flags"},
		{[]string{"publication-holder", "grant", "--node", "n", "--role", "publisher", "--after", cursor}, "invalid publication-holder grant flags"},
		{[]string{"publication-holder", "revoke", "--holder", id, "--confirm", id, "--after", cursor}, "invalid publication-holder revoke flags"},
		{[]string{"publication-holder", "rotated", "--holder", id, "--confirm", id, "--after", cursor}, "invalid publication-holder rotated flags"},
		{[]string{"publication-holder", "list", "extra"}, "invalid publication-holder list flags"},
		{[]string{"publication-holder", "grant", "--role", "collector"}, "requires --node ID and --role"},
		{[]string{"publication-holder", "grant", "--node", "n"}, "requires --node ID and --role"},
		{[]string{"publication-holder", "grant", "--node", "n", "--role", "owner"}, "requires --node ID and --role"},
		{[]string{"publication-holder", "grant", "--node", "n", "--role", "collector", "--holder", id}, "requires --node ID and --role"},
		{[]string{"publication-holder", "grant", "--node", "n", "--role", "collector", "--backend-id", "lab"}, "or none of them"},
		{[]string{"publication-holder", "grant", "--node", "n", "--role", "collector", "--backend-id", "lab", "--backend-config-sha256", strings.ToUpper(hash), "--backend-scope", "local"}, "or none of them"},
		{[]string{"publication-holder", "grant", "--node", "n", "--role", "collector", "--backend-id", "bad id", "--backend-config-sha256", hash, "--backend-scope", "local"}, "or none of them"},
		{[]string{"publication-holder", "grant", "--node", "n", "--role", "collector", "--backend-id", "lab", "--backend-config-sha256", hash, "--backend-scope", "remote"}, "or none of them"},
		{[]string{"publication-holder", "revoke", "--holder", id}, "requires --holder ID and --confirm"},
		{[]string{"publication-holder", "revoke", "--holder", id, "--confirm", strings.Repeat("2", 32)}, "requires --holder ID and --confirm"},
		{[]string{"publication-holder", "revoke", "--holder", "short", "--confirm", "short"}, "requires --holder ID and --confirm"},
		{[]string{"publication-holder", "revoke", "--holder", id, "--confirm", id, "--node", "n"}, "requires --holder ID and --confirm"},
	} {
		e := userPublicationHolderCommand(c.args, io.Discard)
		if e == nil || !strings.Contains(e.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, e, c.want)
		}
	}
	// Valid flags reach the profile, which is missing here.
	dir := t.TempDir()
	for _, args := range [][]string{
		{"publication-holder", "list"},
		{"publication-holder", "list", "--node", "n"},
		{"publication-holder", "list", "--rotation-due"},
		{"publication-holder", "list", "--node", "n", "--rotation-due"},
		{"publication-holder", "list", "--node", "n", "--rotation-due", "--after", cursor},
		{"publication-holder", "rotated", "--holder", id, "--confirm", id},
		{"publication-holder", "grant", "--node", "n", "--role", "publisher"},
		{"publication-holder", "grant", "--node", "n", "--role", "collector", "--backend-id", "lab", "--backend-config-sha256", hash, "--backend-scope", "independent_unqualified"},
		{"publication-holder", "revoke", "--holder", id, "--confirm", id},
	} {
		e := userPublicationHolderCommand(append(args, "--state-dir", filepath.Join(dir, "profile"), "--origin", "https://control.example.test"), io.Discard)
		if e == nil || strings.Contains(e.Error(), "publication-holder") {
			t.Errorf("%v: %v, want a profile error", args, e)
		}
	}
	// The command is dispatched from shapebox user.
	if e := userCommandInput([]string{"publication-holder"}, strings.NewReader(""), io.Discard); e == nil || !strings.Contains(e.Error(), "usage: shapebox user publication-holder") {
		t.Fatal("not dispatched", e)
	}
}

func TestUserPublicationHolderNextPage(t *testing.T) {
	cursor := strings.Repeat("013abc", 16)
	first := `{"holders":[{"reported_access_key_id_sha256":"` + strings.Repeat("cd", 32) + `"}],"truncated":true,"next":"` + cursor + `"}`
	last := `{"holders":[],"truncated":false}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "cookie", Path: "/", HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "admin"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		switch r.Method + " " + r.URL.RequestURI() {
		case "GET /v1/publication-credential-holders?node=node-a&rotation_due=true":
			io.WriteString(w, first)
		case "GET /v1/publication-credential-holders?after=" + cursor + "&node=node-a&rotation_due=true":
			io.WriteString(w, last)
		default:
			t.Error("unexpected holder request", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	c, err := userclient.Open(userclient.Config{Origin: server.URL, StateDirectory: dir, DevLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	err = c.Login(t.Context(), "admin@example.test", "password")
	c.Close()
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"user", "publication-holder", "list", "--origin", server.URL, "--state-dir", dir, "--dev-loopback", "--node", "node-a", "--rotation-due"}
	var out bytes.Buffer
	if err := run(args, &out); err != nil || strings.TrimSpace(out.String()) != first {
		t.Fatal("first holder page mismatch", err)
	}
	var page struct {
		Next string `json:"next"`
	}
	if err := json.Unmarshal(out.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run(append(args, "--after", page.Next), &out); err != nil || strings.TrimSpace(out.String()) != last {
		t.Fatal("last holder page", err, out.String())
	}
}
