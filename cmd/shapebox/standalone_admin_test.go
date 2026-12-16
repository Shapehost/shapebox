package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestStandaloneOfflineDiagnostics(t *testing.T) {
	// Keep every referenced file absent. Offline validation must not need a
	// database, TLS credentials, an identity provider or a preview listener.
	path := filepath.Join(t.TempDir(), "control-plane.json")
	cfg := map[string]any{
		"listen": "127.0.0.1:8443", "external_origin": "https://console.standalone.test:8443",
		"database_url_file": "/" + diagnosticsSentinel + "/database-url",
		"tls_cert_file":     "/" + diagnosticsSentinel + "/server.crt", "tls_key_file": "/" + diagnosticsSentinel + "/server.key",
	}
	for _, tc := range []struct {
		name   string
		policy map[string]any
		valid  bool
	}{
		{"default", nil, true},
		{"local step up", map[string]any{"max_auth_age_seconds": 900}, true},
		{"refuse admin", map[string]any{"password_sessions": "refuse_platform_admin"}, false},
		{"provider claims", map[string]any{"password_sessions": "allow", "required_amr": []string{"mfa"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.policy == nil {
				delete(cfg, "authentication_policy")
			} else {
				cfg["authentication_policy"] = tc.policy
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
			if !tc.valid {
				if err == nil || out.Len() != 0 {
					t.Fatal("provider-only policy accepted without oidc")
				}
				assertNoDiagnosticsSecrets(t, err.Error())
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			assertNoDiagnosticsSecrets(t, out.String(), "console.standalone.test")
			var bundle struct {
				Config   map[string]any      `json:"config"`
				Database databaseDiagnostics `json:"database"`
			}
			if json.Unmarshal(out.Bytes(), &bundle) != nil || bundle.Database.Status != "skipped" ||
				bundle.Database.SecurityFloorRead != "not_run" || bundle.Database.AggregatesRead != "not_run" ||
				bundle.Database.RecentOperationsRead != "not_run" || bundle.Config["external_origin"] != "[redacted]" ||
				bundle.Config["oidc"] != nil || bundle.Config["preview"] != nil || (bundle.Config["authentication_policy"] == nil) != (tc.policy == nil) {
				t.Fatal("unexpected standalone diagnostics")
			}
		})
	}
}
