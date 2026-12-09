package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/userclient"
)

// OPS-05 K2b: shapebox user node-ca-rotation validates its flags before any
// request, and retire needs --confirm with the certificate's DER SHA-256.
func TestNodeCARotationCommandFlags(t *testing.T) {
	dir := t.TempDir()
	caPEM, _, err := nodepki.CreateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "old-ca.pem")
	if err = os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(caPEM)
	sum := sha256.Sum256(block.Bytes)
	hash := hex.EncodeToString(sum[:])
	other, node := strings.Repeat("ab", 32), strings.Repeat("0", 31)+"1"
	notCA := filepath.Join(dir, "garbage.pem")
	if err = os.WriteFile(notCA, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"node-ca-rotation"}, "usage: shapebox user node-ca-rotation"},
		{[]string{"node-ca-rotation", "plan"}, "unsupported node-ca-rotation command"},
		{[]string{"node-ca-rotation", "status", "--verify-ca-sha256", hash}, "takes no rotation flags"},
		{[]string{"node-ca-rotation", "cutover", "--confirm", hash}, "takes only --from-ca-sha256"},
		{[]string{"node-ca-rotation", "cutover"}, "requires --from-ca-sha256 and --to-ca-sha256"},
		{[]string{"node-ca-rotation", "cutover", "--from-ca-sha256", hash, "--to-ca-sha256", hash}, "two different values"},
		{[]string{"node-ca-rotation", "cutover", "--from-ca-sha256", hash, "--to-ca-sha256", strings.ToUpper(other)}, "requires --from-ca-sha256"},
		{[]string{"node-ca-rotation", "cutover", "--from-ca-sha256", hash, "--to-ca-sha256", other, "--exclude", "node-a"}, "--exclude takes distinct node IDs"},
		{[]string{"node-ca-rotation", "cutover", "--from-ca-sha256", hash, "--to-ca-sha256", other, "--exclude", node, "--exclude", node}, "--exclude takes distinct node IDs"},
		{[]string{"node-ca-rotation", "status", "--exclude", node}, "takes no rotation flags"},
		{[]string{"node-ca-rotation", "stage", "--verify-ca-sha256", hash, "--to-ca-sha256", other}, "requires --verify-ca-sha256"},
		{[]string{"node-ca-rotation", "stage"}, "requires --verify-ca-sha256"},
		{[]string{"node-ca-rotation", "stage", "--verify-ca-sha256", strings.ToUpper(hash)}, "requires --verify-ca-sha256"},
		{[]string{"node-ca-rotation", "retire", "--ca-cert", caFile}, "requires --ca-cert FILE and --confirm"},
		{[]string{"node-ca-rotation", "retire", "--ca-cert", caFile, "--confirm", strings.Repeat("0", 64)}, "--confirm does not match"},
		{[]string{"node-ca-rotation", "retire", "--ca-cert", notCA, "--confirm", hash}, "invalid node CA certificate"},
		{[]string{"node-ca-rotation", "retire", "--ca-cert", filepath.Join(dir, "missing"), "--confirm", hash}, "cannot read node CA certificate"},
		{[]string{"node-ca-rotation", "stage", "extra"}, "invalid node-ca-rotation stage flags"},
	} {
		err := userNodeCARotationCommand(c.args, io.Discard)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, err, c.want)
		}
	}
	// Valid flags get as far as opening the profile (none exists here).
	err = userNodeCARotationCommand([]string{"node-ca-rotation", "retire", "--ca-cert", caFile, "--confirm", hash, "--state-dir", filepath.Join(dir, "profile"), "--origin", "https://cp.example.test"}, io.Discard)
	if err == nil || strings.Contains(err.Error(), "confirm") || strings.Contains(err.Error(), "flags") {
		t.Fatalf("valid retire flags: %v", err)
	}
}

// The dispatcher reaches each route with the expected body, and the typed
// nodes_not_ready cut-over refusal becomes the laggard message.
func TestRunUserNodeCARotationDispatch(t *testing.T) {
	caPEM, _, err := nodepki.CreateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(caPEM)
	sum := sha256.Sum256(block.Bytes)
	hash := hex.EncodeToString(sum[:])
	seen := map[string]string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "agents-cloud-dev", Value: "cookie", Path: "/", HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "user"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		body, _ := io.ReadAll(r.Body)
		seen[r.Method+" "+r.URL.Path] = string(body)
		if r.Method != http.MethodGet && r.Header.Get("X-CSRF-Token") != "csrf" {
			w.WriteHeader(403)
			return
		}
		if r.URL.Path == "/v1/node-ca-rotation/cutover" {
			w.WriteHeader(409)
			w.Write([]byte(`{"error":"nodes_not_ready"}`))
			return
		}
		w.Write([]byte(`{"phase":"steady"}`))
	}))
	defer server.Close()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	c, err := userclient.Open(userclient.Config{Origin: server.URL, StateDirectory: dir, DevLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Login(context.Background(), "test@example.test", "password"); err != nil {
		c.Close()
		t.Fatal(err)
	}
	c.Close()
	caFile := filepath.Join(dir, "old-ca.pem")
	if err = os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	common := []string{"--origin", server.URL, "--state-dir", dir, "--dev-loopback"}
	for _, a := range [][]string{{"status"}, {"stage", "--verify-ca-sha256", hash}, {"retire", "--ca-cert", caFile, "--confirm", hash}} {
		var out bytes.Buffer
		if err = run(append(append([]string{"user", "node-ca-rotation"}, a...), common...), &out); err != nil || !strings.Contains(out.String(), "steady") {
			t.Fatalf("%v: %v %s", a, err, out.String())
		}
	}
	other, n1, n2 := strings.Repeat("ab", 32), strings.Repeat("0", 31)+"2", strings.Repeat("0", 31)+"1"
	err = run(append([]string{"user", "node-ca-rotation", "cutover", "--from-ca-sha256", hash, "--to-ca-sha256", other, "--exclude", n1, "--exclude", n2}, common...), io.Discard)
	if !errors.Is(err, errNodesNotReady) || !strings.Contains(err.Error(), "--exclude") {
		t.Fatalf("cutover: %v", err)
	}
	var retire struct {
		CAPEM string `json:"ca_pem"`
	}
	if seen["GET /v1/node-ca-rotation"] != "" || seen["POST /v1/node-ca-rotation/stage"] != `{"verify_ca_sha256":"`+hash+`"}` ||
		json.Unmarshal([]byte(seen["POST /v1/node-ca-rotation/retire"]), &retire) != nil || retire.CAPEM != string(caPEM) ||
		seen["POST /v1/node-ca-rotation/cutover"] != `{"exclude":["`+n1+`","`+n2+`"],"from_ca_sha256":"`+hash+`","to_ca_sha256":"`+other+`"}` {
		t.Fatalf("requests %v", seen)
	}
}
