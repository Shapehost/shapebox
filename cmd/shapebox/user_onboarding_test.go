package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/userclient"
)

func TestUserOperatorCLIAuthenticatedConfiguration(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "session", Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "admin"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		calls++
		if r.URL.Path != "/v1/node-capacities/node1" || r.Method != "POST" || r.Header.Get("X-CSRF-Token") != "csrf" {
			t.Error("wrong operator route/authority")
		}
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		if body["memory_mib"] != float64(8192) {
			t.Error("spec not decoded")
		}
		w.WriteHeader(204)
	}))
	defer server.Close()
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	dir, _ = filepath.EvalSymlinks(dir)
	common := []string{"--origin", server.URL, "--dev-loopback", "--state-dir", dir}
	var output bytes.Buffer
	login := append([]string{"login"}, common...)
	login = append(login, "--email", "admin@example.test", "--password-stdin")
	if e := userCommandInput(login, strings.NewReader("private-password\n"), &output); e != nil {
		t.Fatal(e)
	}
	output.Reset()
	command := append([]string{"node-capacity-set"}, common...)
	command = append(command, "--request", "node-budget-v1", "--node", "node1", "--spec-stdin")
	if e := userCommandInput(command, strings.NewReader(`{"vcpus":4,"memory_mib":8192,"disk_mib":65536}`), &output); e != nil {
		t.Fatal(e)
	}
	if calls != 1 || strings.TrimSpace(output.String()) != `{"applied":true}` {
		t.Fatal("unexpected operator output", output.String())
	}
}

func TestUserOperatorCLIRefusesAmbiguousFlags(t *testing.T) {
	for _, args := range [][]string{
		{"template-register", "--spec-stdin"},
		{"template-register", "--request", "x"},
		{"nodes", "--request", "x"},
		{"node-maintenance-plan"},
		{"node-maintenance-plan", "--node", "n1", "--request", "x"},
		{"node-maintenance-plan", "--node", "n1", "--spec-stdin"},
		{"node-maintenance-plan", "--node", "../n1"},
		{"node-maintenance-plan", "--node", "n1", "--to", "draining"},
		{"node-maintenance-set", "--node", "n1", "--to", "draining"},
		{"node-maintenance-set", "--node", "n1", "--from", "active"},
		{"node-maintenance-set", "--from", "active", "--to", "draining"},
		{"node-maintenance-set", "--node", "n1", "--from", "active", "--to", "draining", "--request", "x"},
		{"node-maintenance-set", "--node", "n1", "--from", "active", "--to", "draining", "--spec-stdin"},
		{"node-capacity-set", "--request", "x", "--node", "n1", "--from", "active", "--spec-stdin"},
		{"enrollment-ticket", "--request", "x", "--pool", "lab"},
		{"enrollment-ticket", "--request", "x", "--pool", "lab", "--output", "/tmp/x", "--spec-stdin"},
		{"node-capacity-set", "--request", "x", "--project", "wrong", "--spec-stdin"},
		{"template-register", "--password", "secret"},
		{"nodes", "--after", "abc"},
		{"nodes", "--limit", "1001"},
		{"nodes", "--limit", "-1"},
		{"artifact-policies", "--limit", "5"},
		{"node-maintenance-plan", "--node", "n1", "--after", "abc"},
		{"node-revoke", "--node", "0123456789abcdef0123456789abcdef"},
		{"node-revoke", "--node", "0123456789abcdef0123456789abcdef", "--confirm", "0123456789abcdef0123456789abcdee"},
		{"node-revoke", "--confirm", ""},
		{"node-revoke", "--node", "n1", "--confirm", "n1", "--reason", "withdrawn"},
		{"node-revoke", "--node", "n1", "--confirm", "n1", "--accept-checkpoint-hold-leak=maybe"},
		{"enrollment-ticket-cancel", "--ticket", "t", "--reason", "withdrawn", "--accept-checkpoint-hold-leak"},
		{"certificate-recovery-cancel", "--node", "n1", "--ticket", "t", "--reason", "withdrawn", "--accept-checkpoint-hold-leak"},
		{"enrollment-ticket-cancel", "--ticket", "0123456789abcdef0123456789abcdef"},
		{"enrollment-ticket-cancel", "--reason", "withdrawn"},
		{"enrollment-ticket-cancel", "--ticket", "t", "--reason", "withdrawn", "--node", "n1"},
		{"enrollment-ticket-cancel", "--ticket", "t", "--reason", "withdrawn", "extra"},
		{"certificate-recovery-cancel", "--ticket", "0123456789abcdef0123456789abcdef", "--reason", "withdrawn"},
		{"certificate-recovery-cancel", "--node", "0123456789abcdef0123456789abcdef", "--reason", "withdrawn"},
		{"certificate-recovery-cancel", "--node", "0123456789abcdef0123456789abcdef", "--ticket", "0123456789abcdef0123456789abcdef"},
		{"certificate-recovery-cancel", "--node", "n1", "--ticket", "t", "--reason", "withdrawn", "--confirm", "n1"},
		{"certificate-recovery-cancel", "--node", "n1", "--ticket", "t", "--reason", "withdrawn", "extra"},
	} {
		var output bytes.Buffer
		e := userCommandInput(args, strings.NewReader(""), &output)
		if e == nil || strings.Contains(e.Error(), "secret") || output.Len() != 0 {
			t.Fatal("unsafe flags accepted/leaked", args, e)
		}
		// Refused by flag validation itself, before any profile is opened.
		if args[0] == "certificate-recovery-cancel" && !strings.Contains(e.Error(), "requires --node ID, --ticket ID and --reason") && e.Error() != "invalid certificate-recovery-cancel flags" {
			t.Fatal("certificate-recovery-cancel flags not refused by validation", args, e)
		}
	}
}

func TestUserOperatorCLINodeMaintenancePlanIsReadOnly(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "session", Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "admin"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		if r.Method == "GET" && r.URL.Path == "/v1/nodes/node2/maintenance-plan" {
			json.NewEncoder(w).Encode(map[string]any{"node_id": "node2", "upgrade": map[string]any{"allowed": false}})
			return
		}
		if r.URL.Path != "/v1/nodes/node1/maintenance-plan" || r.Method != "GET" {
			t.Error("wrong maintenance plan route", r.Method, r.URL.Path)
		}
		json.NewEncoder(w).Encode(map[string]any{
			"node_id": "node1", "upgrade": map[string]any{"allowed": true},
			"upgrade_qualification": map[string]any{"epoch": 2, "heartbeat_sequence": 8, "receipt_sha256": strings.Repeat("a", 64)},
		})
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
	if e := userCommandInput(append(append([]string{"node-maintenance-plan"}, common...), "--node", "node1"), strings.NewReader(""), &output); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(output.String(), `"allowed":true`) || !strings.Contains(output.String(), `"upgrade_qualification":{"epoch":2,"heartbeat_sequence":8,"receipt_sha256":"`+strings.Repeat("a", 64)+`"}`) {
		t.Fatal("plan output", output.String())
	}
	output.Reset()
	if e := userCommandInput(append(append([]string{"node-maintenance-plan"}, common...), "--node", "node2"), strings.NewReader(""), &output); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(output.String(), `"allowed":false`) || strings.Contains(output.String(), `"upgrade_qualification"`) {
		t.Fatal("plan output", output.String())
	}
}

func TestUserOperatorCLINodeMaintenanceSet(t *testing.T) {
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "session", Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "admin"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		calls++
		var body map[string]string
		if r.URL.Path != "/v1/nodes/node1/maintenance-mode" || r.Method != "POST" || json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 2 || body["from"] != "active" || body["to"] != "draining" {
			t.Error("wrong maintenance transition", r.Method, r.URL.Path, body)
		}
		json.NewEncoder(w).Encode(map[string]any{"node_id": "node1", "mode": "draining", "sequence": 1})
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
	for _, bad := range [][]string{{"--from", "draining", "--to", "active"}, {"--from", "active", "--to", "drain"}, {"--from", "cordoned", "--to", "cordoned"}} {
		output.Reset()
		if e := userCommandInput(append(append(append([]string{"node-maintenance-set"}, common...), "--node", "node1"), bad...), strings.NewReader(""), &output); e == nil || output.Len() != 0 {
			t.Fatal("invalid transition sent", bad, e)
		}
	}
	output.Reset()
	if e := userCommandInput(append(append([]string{"node-maintenance-set"}, common...), "--node", "node1", "--from", "active", "--to", "draining"), strings.NewReader(""), &output); e != nil {
		t.Fatal(e)
	}
	if calls != 1 || !strings.Contains(output.String(), `"mode":"draining"`) {
		t.Fatal("transition output", calls, output.String())
	}
}

// R8 drill 2 (D6): a cordon refused on a node without a capacity row says
// why in the CLI message and keeps the typed API error.
func TestUserOperatorCLINodeMaintenanceSetCapacityUnset(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "session", Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "admin"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(409)
		json.NewEncoder(w).Encode(map[string]string{"error": "conflict", "reason": "node_capacity_unset"})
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
	e := userCommandInput(append(append([]string{"node-maintenance-set"}, common...), "--node", "node1", "--from", "active", "--to", "cordoned"), strings.NewReader(""), &output)
	var api *userclient.APIError
	want := `API request rejected: conflict (reason: node_capacity_unset): the node has no capacity row, so it already takes no placement; node-capacity-set with "maintenance": true records it in maintenance`
	if e == nil || e.Error() != want || !errors.As(e, &api) || api.Status != 409 || api.Code != "conflict" || api.Reason != "node_capacity_unset" || output.Len() != 0 {
		t.Fatal("capacity-unset refusal", e, output.String())
	}
}
