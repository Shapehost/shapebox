package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const diagnosticsSentinel = "SENTINEL-DIAG-SECRET-4be1"

func writeDiagnosticsConfig(t *testing.T, dsn string) string {
	t.Helper()
	dir := t.TempDir()
	dsnPath := filepath.Join(dir, "database-url-"+diagnosticsSentinel)
	if err := os.WriteFile(dsnPath, []byte(dsn), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{
		"listen":                     "127.0.0.1:8443",
		"external_origin":            "https://" + strings.ToLower(diagnosticsSentinel) + ".example",
		"database_url_file":          dsnPath,
		"tls_cert_file":              "/" + diagnosticsSentinel + "/tls.crt",
		"tls_key_file":               "/" + diagnosticsSentinel + "/tls.key",
		"node_ca_cert_file":          "/" + diagnosticsSentinel + "/node-ca.crt",
		"node_ca_key_file":           "/" + diagnosticsSentinel + "/node-ca.key",
		"execution_signing_key_file": "/" + diagnosticsSentinel + "/exec.key",
		"oidc":                       map[string]any{"issuer": "https://" + strings.ToLower(diagnosticsSentinel) + ".idp.example", "client_id": diagnosticsSentinel, "client_secret_file": "/" + diagnosticsSentinel + "/oidc"},
		"metrics":                    map[string]any{"listen": "127.0.0.1:9464"},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "control-plane.json")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func assertNoDiagnosticsSecrets(t *testing.T, out string, extra ...string) {
	t.Helper()
	for _, s := range append([]string{diagnosticsSentinel, strings.ToLower(diagnosticsSentinel), "postgres://", "database-url"}, extra...) {
		if s != "" && strings.Contains(out, s) {
			t.Fatalf("diagnostics leaked %q:\n%s", s, out)
		}
	}
}

func TestDiagnosticsOfflineRedactsConfiguration(t *testing.T) {
	path := writeDiagnosticsConfig(t, "postgres://user:"+diagnosticsSentinel+"@127.0.0.1:1/none")
	var out bytes.Buffer
	if err := run([]string{"diagnostics", "--config", path, "--offline"}, &out); err != nil {
		t.Fatal(err)
	}
	assertNoDiagnosticsSecrets(t, out.String())
	var bundle map[string]any
	if err := json.Unmarshal(out.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	cfg := bundle["config"].(map[string]any)
	if bundle["format"] != "agents-cloud-diagnostics/v1" || bundle["component"] != "control-plane" || cfg["listen"] != "127.0.0.1:8443" || cfg["tls_key_file"] != "[redacted]" || cfg["metrics"].(map[string]any)["listen"] != "127.0.0.1:9464" {
		t.Fatalf("unexpected bundle: %s", out.String())
	}
	if db := bundle["database"].(map[string]any); db["status"] != "skipped" {
		t.Fatal(db)
	}
}

// Database failures become fixed categories; the DSN never reaches output.
func TestDiagnosticsUnavailableDatabaseDoesNotLeakDSN(t *testing.T) {
	path := writeDiagnosticsConfig(t, "postgres://user:"+diagnosticsSentinel+"@127.0.0.1:1/none?connect_timeout=1")
	var out bytes.Buffer
	if err := run([]string{"diagnostics", "--config", path, "--operations", "5"}, &out); err != nil {
		t.Fatal(err)
	}
	assertNoDiagnosticsSecrets(t, out.String())
	if !strings.Contains(out.String(), `"status": "unavailable"`) {
		t.Fatal(out.String())
	}
}

func TestDiagnosticsRejectsInvalidArguments(t *testing.T) {
	path := writeDiagnosticsConfig(t, "x")
	for _, args := range [][]string{{"diagnostics"}, {"diagnostics", "--config", path, "--operations", "201"}, {"diagnostics", "--config", path, "--operations", "-1"}, {"diagnostics", "--config", path, "extra"}} {
		var out bytes.Buffer
		if err := run(args, &out); err == nil || out.Len() != 0 {
			t.Fatal("accepted", args)
		}
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte(`{"listen":"`+diagnosticsSentinel+`"}`), 0600)
	var out bytes.Buffer
	err := run([]string{"diagnostics", "--config", bad, "--offline"}, &out)
	if err == nil || strings.Contains(err.Error(), diagnosticsSentinel) {
		t.Fatal("invalid configuration accepted or echoed", err)
	}
}
