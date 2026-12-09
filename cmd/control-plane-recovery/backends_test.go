package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/shapehost/shapebox/internal/cprecovery"
	"github.com/shapehost/shapebox/internal/publicationconfig"
)

// SNP-06/SNP-13 S2: control-plane-recovery reads the same backend files as
// the nodes (docs/operator/bucket-protection.md). It must accept a file that
// sets the optional role, and key it by the unchanged destination identity,
// before any operator sets role (design §6). An unknown role is refused.
func TestLoadBackendsAcceptsCredentialRole(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "credentials.json")
	if e := os.WriteFile(secret, []byte(`{"access_key_id":"test","secret_access_key":"secret"}`), 0600); e != nil {
		t.Fatal(e)
	}
	dest := publicationconfig.Destination{Version: 1, ID: "lab", Scope: "local", Endpoint: "http://127.0.0.1:8333", Bucket: "ac-snapshot-lab", Prefix: "isolated", Region: "us-east-1", AllowLoopbackHTTP: true, Contract: "s3-conditional-sha256-v1"}
	identity, e := dest.Identity()
	if e != nil {
		t.Fatal(e)
	}
	var paths []string
	for i, role := range []string{"", "publisher", "collector"} {
		raw, _ := json.Marshal(publicationconfig.File{Destination: dest, CredentialsFile: secret, Role: role})
		p := filepath.Join(dir, "backend-"+string(rune('a'+i))+".json")
		if e = os.WriteFile(p, raw, 0600); e != nil {
			t.Fatal(e)
		}
		paths = append(paths, p)
	}
	backends, closeAll, e := loadBackends(paths, 0)
	if e != nil {
		t.Fatal(e)
	}
	closeAll()
	if _, ok := backends[cprecovery.BackendKey{ID: identity.ID, ConfigSHA256: identity.ConfigSHA256}]; !ok || len(backends) != 1 {
		t.Fatalf("backends keyed %v", backends)
	}
	raw, _ := json.Marshal(publicationconfig.File{Destination: dest, CredentialsFile: secret, Role: "owner"})
	bad := filepath.Join(dir, "backend-bad.json")
	if e = os.WriteFile(bad, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, e = loadBackends(append(paths, bad), 0); e == nil {
		t.Fatal("unknown role accepted")
	}
}
