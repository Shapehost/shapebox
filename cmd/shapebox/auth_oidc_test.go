package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/config"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func oidcCLIConfig(t *testing.T, dsn string) string {
	t.Helper()
	c := config.Config{Listen: "127.0.0.1:8443", ExternalOrigin: "https://localhost:8443", DatabaseURLFile: dsn, TLSCertFile: "/unused/tls.crt", TLSKeyFile: "/unused/tls.key", OIDC: &config.OIDCConfig{Issuer: "https://id.example", ClientID: "local", ClientSecretFile: "/unused/client-secret"}}
	raw, e := json.Marshal(c)
	if e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(t.TempDir(), "config.json")
	if e = os.WriteFile(p, raw, 0600); e != nil {
		t.Fatal(e)
	}
	return p
}
func TestOIDCMappingCLIProtectedConfigAndRedaction(t *testing.T) {
	p := oidcCLIConfig(t, "/unused/database-url")
	args := []string{"bind", "--config", p, "--issuer", "https://id.example", "--subject", "private-subject", "--email", "existing@example.test"}
	calls := 0
	execute := func(_ context.Context, c config.Config, action, issuer, subject, email string) error {
		calls++
		if action != "bind" || issuer != "https://id.example" || subject != "private-subject" || email != "existing@example.test" {
			t.Fatal("changed input")
		}
		return errors.New("database secret private-subject")
	}
	var out bytes.Buffer
	e := localOIDCCommand(args, &out, execute)
	if e == nil || strings.Contains(e.Error(), "private-subject") || out.Len() != 0 || calls != 1 {
		t.Fatal("unsafe backend failure")
	}
	if e = os.Chmod(p, 0644); e != nil {
		t.Fatal(e)
	}
	if localOIDCCommand(args, &out, execute) == nil || calls != 1 {
		t.Fatal("public config admitted")
	}
}
func TestOIDCMappingCLIExactIssuerAndReceipt(t *testing.T) {
	p := oidcCLIConfig(t, "/unused/database-url")
	calls := 0
	execute := func(context.Context, config.Config, string, string, string, string) error { calls++; return nil }
	var out bytes.Buffer
	args := []string{"bind", "--config", p, "--issuer", "https://other.example", "--subject", "subject", "--email", "existing@example.test"}
	if localOIDCCommand(args, &out, execute) == nil || calls != 0 {
		t.Fatal("foreign issuer bound")
	}
	args[4] = "https://id.example"
	if e := localOIDCCommand(args, &out, execute); e != nil || out.String() != "{\"oidc_mapping\":\"bind\"}\n" {
		t.Fatal("invalid receipt", e)
	}
	out.Reset()
	args = []string{"unbind", "--config", p, "--issuer", "https://old.example", "--subject", "subject"}
	if e := localOIDCCommand(args, &out, execute); e != nil {
		t.Fatal("historical removal refused", e)
	}
	if localOIDCCommand(append(args, "--email", "unexpected@example.test"), &out, execute) == nil {
		t.Fatal("invalid unbind arguments")
	}
}
