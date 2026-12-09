package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/cprecovery"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/nodepki"
)

func privateTemp(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// export-keys --identity-output writes the custody identity of the bundle it
// wrote (OPS-05 K6); without the flag only the bundle is written; the flag is
// refused on every other command.
func TestExportKeysIdentityOutputFlag(t *testing.T) {
	dir := privateTemp(t)
	caCert, caKey, err := nodepki.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Listen: "127.0.0.1:8443", ExternalOrigin: "https://cp.cli.test", DatabaseURLFile: filepath.Join(dir, "database-url"),
		TLSCertFile: filepath.Join(dir, "tls.crt"), TLSKeyFile: filepath.Join(dir, "tls.key"),
		NodeCACertFile: filepath.Join(dir, "node-ca.crt"), NodeCAKeyFile: filepath.Join(dir, "node-ca.key"), ExecutionSigningKeyFile: filepath.Join(dir, "execution.key")}
	for p, b := range map[string][]byte{cfg.NodeCACertFile: caCert, cfg.NodeCAKeyFile: caKey, cfg.ExecutionSigningKeyFile: signer, cfg.DatabaseURLFile: []byte("postgres://u:p@127.0.0.1:5432/db\n")} {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := json.Marshal(cfg)
	server := filepath.Join(dir, "server.json")
	if err := os.WriteFile(server, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(server); err != nil {
		t.Fatal("test configuration does not load", err)
	}
	custody := privateTemp(t)
	wrap := filepath.Join(custody, "wrap.key")
	if _, err := run(context.Background(), "generate-wrapping-key", []string{"--output", wrap}); err != nil {
		t.Fatal(err)
	}

	bundle, identity := filepath.Join(custody, "keys.bundle"), filepath.Join(custody, "custody-identity.json")
	out, err := run(context.Background(), "export-keys", []string{"--config", server, "--wrapping-key", wrap, "--output", bundle, "--identity-output", identity})
	if err != nil {
		t.Fatal(err)
	}
	summary := out.(map[string]any)
	id := summary["exported"].(cprecovery.KeyIdentity)
	if summary["custody_identity"] != "created" {
		t.Fatalf("summary %v", summary)
	}
	ci, err := cprecovery.LoadCustodyIdentity(identity)
	if err != nil || ci.Keys != id || ci.SourceOrigin != "https://cp.cli.test" {
		t.Fatalf("custody identity %+v %v", ci, err)
	}

	plain := filepath.Join(custody, "plain.bundle")
	out, err = run(context.Background(), "export-keys", []string{"--config", server, "--wrapping-key", wrap, "--output", plain})
	if err != nil {
		t.Fatal(err)
	}
	if m := out.(map[string]any); len(m) != 1 || m["exported"] == nil {
		t.Fatalf("export-keys summary without the flag is %v, want only \"exported\"", m)
	}
	if entries, _ := os.ReadDir(custody); len(entries) != 4 {
		t.Fatalf("custody directory holds %d files, want wrap key, two bundles and one identity", len(entries))
	}

	for _, command := range []string{"backup", "scheduled-backup", "generate-wrapping-key", "verify-key-bundle"} {
		target := filepath.Join(custody, command+".json")
		_, err := run(context.Background(), command, []string{"--identity-output", target, "--output", filepath.Join(custody, command+".out")})
		if err == nil || !strings.Contains(err.Error(), "only for export-keys") {
			t.Fatalf("%s accepted --identity-output: %v", command, err)
		}
		if _, err := os.Lstat(filepath.Join(custody, command+".out")); err == nil {
			t.Fatalf("%s wrote output although refused", command)
		}
	}
}
