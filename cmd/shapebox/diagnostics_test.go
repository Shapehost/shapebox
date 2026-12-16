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
	if bundle["format"] != "shapebox-diagnostics/v1" || bundle["component"] != "control-plane" || cfg["listen"] != "127.0.0.1:8443" || cfg["tls_key_file"] != "[redacted]" || cfg["metrics"].(map[string]any)["listen"] != "127.0.0.1:9464" {
		t.Fatalf("unexpected bundle: %s", out.String())
	}
	if db := bundle["database"].(map[string]any); db["status"] != "skipped" ||
		db["security_floor_read"] != "not_run" || db["aggregates_read"] != "not_run" || db["recent_operations_read"] != "not_run" {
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
	var bundle controlPlaneBundle
	if err := json.Unmarshal(out.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	db := bundle.Database
	if db.Status != "unavailable" || db.SecurityFloorRead != "not_run" || db.AggregatesRead != "not_run" || db.RecentOperationsRead != "not_run" {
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

func TestDiagnosticsOfflinePreviewConfiguration(t *testing.T) {
	path := writeDiagnosticsConfig(t, "postgres://user:"+diagnosticsSentinel+"@127.0.0.1:1/none")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err = json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	preview := map[string]any{"listen": "127.0.0.1:9443", "base_origin": "https://apps." + strings.ToLower(diagnosticsSentinel) + ".example", "tls_key_file": "/" + diagnosticsSentinel + "/preview.key", "tls_cert_file": "/" + diagnosticsSentinel + "/preview.crt"}
	cfg["preview"] = preview
	for _, valid := range []bool{false, true} {
		if valid {
			preview["base_origin"] = "https://apps.preview.test"
		}
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err = run([]string{"diagnostics", "--offline", "--config", path}, &out)
		if valid {
			if err != nil || out.Len() == 0 {
				t.Fatal("independent domains refused", err)
			}
			assertNoDiagnosticsSecrets(t, out.String(), "https://apps.preview.test")
			continue
		}
		if err == nil || out.Len() != 0 || !strings.Contains(err.Error(), "same browser site") ||
			!strings.Contains(err.Error(), "separate registered domain") || !strings.Contains(err.Error(), "omit the preview block and --preview") {
			t.Fatal("missing redacted preview guidance", err)
		}
		assertNoDiagnosticsSecrets(t, err.Error(), path)
	}
}

func TestDiagnosticsRequireReadsPreservesPartialBundle(t *testing.T) {
	path := writeDiagnosticsConfig(t, "postgres://user:"+diagnosticsSentinel+"@127.0.0.1:1/none?connect_timeout=1")
	args := []string{"diagnostics", "--config", path, "--require-reads"}
	var out bytes.Buffer
	if err := run(append(args, "--offline"), &out); err == nil || err.Error() != diagnosticsUsage || out.Len() != 0 {
		t.Fatal("offline cannot satisfy required reads")
	}
	err := run(args, &out)
	if err == nil || !strings.Contains(err.Error(), "incomplete database diagnostics") {
		t.Fatal("expected incomplete database diagnostics")
	}
	assertNoDiagnosticsSecrets(t, out.String()+err.Error(), path)
	var bundle controlPlaneBundle
	if json.Unmarshal(out.Bytes(), &bundle) != nil || bundle.Database.Status != "unavailable" ||
		bundle.Database.RecentOperationsRead != "not_run" {
		t.Fatal("missing redacted unavailable bundle")
	}
}

func TestDiagnosticsRequireReadsChecksEveryStatus(t *testing.T) {
	complete := databaseDiagnostics{
		Status: "reachable", Schema: "current", ServerVersion: "16.16",
		SecurityFloorRead: "ok", AggregatesRead: "ok", RecentOperationsRead: "ok",
	}
	if !complete.readsComplete(50) || complete.readsComplete(0) {
		t.Fatal("operation read status must match requested limit")
	}
	for _, change := range []func(*databaseDiagnostics){
		func(d *databaseDiagnostics) { d.Status = "skipped" },
		func(d *databaseDiagnostics) { d.Schema = "drift" },
		func(d *databaseDiagnostics) { d.ServerVersion = "unknown" },
		func(d *databaseDiagnostics) { d.SecurityFloorRead = "failed" },
		func(d *databaseDiagnostics) { d.AggregatesRead = "failed" },
		func(d *databaseDiagnostics) { d.RecentOperationsRead = "failed" },
		func(d *databaseDiagnostics) { d.RecentOperationsRead = "" },
	} {
		d := complete
		change(&d)
		if d.readsComplete(50) || d.readsComplete(0) {
			t.Fatalf("accepted partial diagnostics: %+v", d)
		}
	}
	complete.RecentOperationsRead = "disabled"
	if complete.readsComplete(50) || !complete.readsComplete(0) {
		t.Fatal("disabled recent reads require zero limit")
	}
}
