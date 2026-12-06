package publicationconfig

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// SNP-06/SNP-13 S2: the optional backend-file role sits outside Destination,
// so the identity digest is unchanged, Load (and so control-plane-recovery)
// accepts it, and an unknown role is refused like any invalid file. A file
// without a role is the REV_S3 file.
func TestBackendFileRoleIsOutsideIdentity(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "credentials.json")
	path := filepath.Join(dir, "backend.json")
	if e := os.WriteFile(secret, []byte(`{"access_key_id":"test","secret_access_key":"role-sentinel"}`), 0600); e != nil {
		t.Fatal(e)
	}
	dest := Destination{Version: 1, ID: "lab", Scope: "local", Endpoint: "http://127.0.0.1:8333", Bucket: "ac-snapshot-lab", Prefix: "isolated", Region: "us-east-1", AllowLoopbackHTTP: true, Contract: "s3-conditional-sha256-v1"}
	want, e := dest.Identity()
	if e != nil {
		t.Fatal(e)
	}
	write := func(role string) []byte {
		t.Helper()
		raw, e := json.Marshal(File{Destination: dest, CredentialsFile: secret, Role: role})
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
		return raw
	}
	if raw := write(""); strings.Contains(string(raw), "role") {
		t.Fatal("empty role serialised", string(raw))
	}
	for _, role := range []string{"", "publisher", "collector"} {
		raw := write(role)
		f, identity, e := ParseFile(raw)
		if e != nil || identity != want || f.Role != role {
			t.Fatalf("ParseFile role %q: %+v %v", role, identity, e)
		}
		identity, got, e := ReadIdentityAndRole(path)
		if e != nil || identity != want || got != role {
			t.Fatalf("ReadIdentityAndRole %q: %q %v", role, got, e)
		}
		if identity, e = ReadIdentity(path); e != nil || identity != want {
			t.Fatal("ReadIdentity with role", e)
		}
		loaded, store, e := Load(path)
		if e != nil || loaded != want {
			t.Fatalf("Load with role %q: %v", role, e)
		}
		store.Close()
	}
	for _, role := range []string{"owner", "Collector", "collector "} {
		raw := write(role)
		if _, _, e := ParseFile(raw); e == nil {
			t.Errorf("role %q parsed", role)
		}
		if _, _, e := ReadIdentityAndRole(path); e == nil {
			t.Errorf("role %q read", role)
		}
		if _, _, e := Load(path); e == nil || strings.Contains(e.Error(), "sentinel") {
			t.Errorf("role %q loaded or leaked: %v", role, e)
		}
	}
	// A role nested in the destination is an unknown field, refused.
	raw := strings.Replace(string(write("")), `"contract":`, `"role":"collector","contract":`, 1)
	if _, _, e := ParseFile([]byte(raw)); e == nil {
		t.Fatal("role inside destination accepted")
	}
}
