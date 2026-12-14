//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/httpapi"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/rolesplittest"
)

// Exercise the standalone installation sequence using a fresh split-role
// PostgreSQL database, the real commands and a loopback TLS handler.
func standaloneAdministratorServer(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	f := rolesplittest.New(t)
	if f.OwnerURL == "" {
		t.Skip("requires a postgres:// test URL")
	}
	path := splitConfig(t, f, true, 0600)
	server := httptest.NewUnstartedServer(nil)
	t.Cleanup(server.Close)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DevLoopback = false
	cfg.Listen = server.Listener.Addr().String()
	cfg.ExternalOrigin = "https://" + cfg.Listen
	cfg.TLSCertFile, cfg.TLSKeyFile = "/fixture/cert", "/fixture/key"
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = config.Load(path)
	if err != nil || cfg.OIDC != nil || cfg.AuthenticationPolicy != nil || cfg.Preview != nil {
		t.Fatal("standalone profile", err)
	}

	var out bytes.Buffer
	tokenFile := filepath.Join(t.TempDir(), "bootstrap-token")
	if err = run([]string{"db", "migrate", "--config", path}, &out); err != nil {
		t.Fatal(err)
	}
	if err = run([]string{"bootstrap", "--config", path, "--token-file", tokenFile, "--ttl", "15m"}, &out); err != nil {
		t.Fatal(err)
	}
	tokenData, err := config.ReadSecret(tokenFile)
	if err != nil {
		t.Fatal("cannot read private setup token")
	}
	token := strings.TrimSpace(string(tokenData))
	if token == "" || strings.Contains(out.String(), token) || strings.Contains(out.String(), "postgres:") {
		t.Fatal("missing or disclosed setup material")
	}

	server.Config.Handler, err = httpapi.NewWithMachines(auth.NewService(f.Runtime), cfg, enrollment.NewStore(f.Runtime, nil), machines.NewStore(f.Runtime))
	if err != nil {
		t.Fatal(err)
	}
	server.StartTLS()
	client := server.Client()
	get := func(path string) *http.Response {
		t.Helper()
		res, err := client.Get(server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != http.StatusOK {
			res.Body.Close()
			t.Fatalf("%s returned %d", path, res.StatusCode)
		}
		return res
	}
	setup := get("/setup")
	setup.Body.Close()
	oidc := get("/v1/oidc/config")
	var enabled map[string]bool
	err = json.NewDecoder(oidc.Body).Decode(&enabled)
	oidc.Body.Close()
	if value, ok := enabled["enabled"]; err != nil || !ok || value {
		t.Fatal("organization sign-in must be disabled")
	}

	return server, token
}

func TestStandaloneAdministratorSetup(t *testing.T) {
	server, token := standaloneAdministratorServer(t)
	client := server.Client()
	const email = "local-admin@example.test"
	const password = "local test fixture only"
	payload, err := json.Marshal(map[string]string{"token": token, "email": email, "password": password, "project": "First local project"})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest("POST", server.URL+"/v1/bootstrap", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", server.URL)
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		User    auth.User `json:"user"`
		Preview *bool     `json:"preview_enabled"`
	}
	err = json.NewDecoder(res.Body).Decode(&result)
	res.Body.Close()
	if err != nil || res.StatusCode != 200 || result.User.Email != email || !result.User.PlatformAdmin || result.Preview == nil || *result.Preview {
		t.Fatalf("unexpected setup result (status %d)", res.StatusCode)
	}

	verifyStandaloneOwner(t, server, email, password, token)
}

func verifyStandaloneOwner(t *testing.T, server *httptest.Server, email, password, token string) {
	t.Helper()
	var out bytes.Buffer
	state, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(state, 0700); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(t.TempDir(), "test-ca.pem")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	connection := []string{"--origin", server.URL, "--ca-file", ca, "--state-dir", state}
	login := append(append([]string{"login"}, connection...), "--email", email, "--password-stdin")
	if err = userCommandInput(login, strings.NewReader(password+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), password) || strings.Contains(out.String(), token) {
		t.Fatal("private input leaked")
	}
	out.Reset()
	if err = run(append([]string{"user", "projects"}, connection...), &out); err != nil {
		t.Fatal(err)
	}
	var list struct {
		Projects []auth.Project `json:"projects"`
	}
	if json.Unmarshal(out.Bytes(), &list) != nil || len(list.Projects) != 1 || list.Projects[0].Role != "owner" || list.Projects[0].Name != "First local project" {
		t.Fatal("initial project ownership missing")
	}
	if err = run(append([]string{"user", "logout"}, connection...), &out); err != nil {
		t.Fatal(err)
	}
}

// Opt-in because the integration suite otherwise needs neither Node nor
// Playwright. Only the ephemeral loopback server and fixture data are used.
func TestStandaloneAdministratorBrowser(t *testing.T) {
	if os.Getenv("SHAPEBOX_STANDALONE_BROWSER") != "1" {
		t.Skip("set SHAPEBOX_STANDALONE_BROWSER=1 with Playwright and Chromium installed")
	}
	server, token := standaloneAdministratorServer(t)
	pin := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
	const email = "local-admin@example.test"
	const replacement = "replacement local test fixture only"
	input, err := json.Marshal(map[string]string{
		"origin": server.URL, "pin": base64.StdEncoding.EncodeToString(pin[:]), "token": token,
		"email": email, "initial": "initial local test fixture only", "replacement": replacement,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "testdata/standalone_admin.mjs")
	cmd.Stdin = bytes.NewReader(input)
	// Only the stage and browser version are safe diagnostics. Playwright
	// exceptions can contain form input so never forward their text.
	out, runErr := cmd.Output()
	var report struct {
		Stage, Version string
		Passed         bool
	}
	if json.Unmarshal(out, &report) != nil {
		t.Fatal("standalone browser fixture returned no report", runErr)
	}
	if runErr != nil || !report.Passed {
		t.Fatal("standalone browser fixture failed", report.Stage, runErr)
	}
	t.Log("standalone local login, Chromium", report.Version)
	verifyStandaloneOwner(t, server, email, replacement, token)
}
