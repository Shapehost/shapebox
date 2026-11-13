package publicationconfig

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProtectedDestinationBindingAndCredentialRotation(t *testing.T) {
	dir := t.TempDir()
	dest := Destination{Version: 1, ID: "lab", Scope: "local", Endpoint: "http://127.0.0.1:8333", Bucket: "ac-snapshot-lab", Prefix: "isolated", Region: "us-east-1", AllowLoopbackHTTP: true, Contract: "s3-conditional-sha256-v1"}
	secretPath := filepath.Join(dir, "credentials.json")
	path := filepath.Join(dir, "backend.json")
	write := func(p string, v any) {
		t.Helper()
		raw, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(p, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write(secretPath, credentials{AccessKeyID: "first", SecretAccessKey: "private-sentinel"})
	write(path, File{dest, secretPath})
	first, store, e := Load(path)
	if e != nil {
		t.Fatal(e)
	}
	store.Close()
	write(secretPath, credentials{AccessKeyID: "rotated", SecretAccessKey: "replacement-sentinel"})
	second, store, e := Load(path)
	if e != nil {
		t.Fatal(e)
	}
	store.Close()
	if first != second {
		t.Fatal("credential rotation changed destination identity")
	}
	changed := dest
	changed.Prefix = "other"
	other, e := changed.Identity()
	if e != nil || other.ConfigSHA256 == first.ConfigSHA256 {
		t.Fatal("namespace change not bound", e)
	}
	if e = os.Chmod(secretPath, 0644); e != nil {
		t.Fatal(e)
	}
	if _, _, e = Load(path); e == nil || strings.Contains(e.Error(), "sentinel") {
		t.Fatal("unprotected secret accepted or exposed", e)
	}
	if e = os.Chmod(secretPath, 0600); e != nil {
		t.Fatal(e)
	}
	alias := filepath.Join(dir, "alias")
	if e = os.Symlink(secretPath, alias); e != nil {
		t.Fatal(e)
	}
	write(path, File{dest, alias})
	if _, _, e = Load(path); e == nil {
		t.Fatal("symlink secret accepted")
	}
	dest.Scope = "independent_unqualified"
	if _, e = dest.Identity(); e == nil {
		t.Fatal("HTTP independent destination accepted")
	}
}
func TestPublicationConfigRejectsUnknownFieldsAndUnsafeEndpoints(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	path := filepath.Join(dir, "config")
	os.WriteFile(secret, []byte(`{"access_key_id":"test","secret_access_key":"secret"}`), 0600)
	d := Destination{Version: 1, ID: "lab", Scope: "local", Endpoint: "http://127.0.0.1:8333", Bucket: "ac-snapshot-lab", Prefix: "isolated", Region: "us-east-1", AllowLoopbackHTTP: true, Contract: "s3-conditional-sha256-v1"}
	for _, endpoint := range []string{"http://example.com", "https://user:secret@example.com", "https://example.com/?token=secret"} {
		d.Endpoint = endpoint
		raw, _ := json.Marshal(File{d, secret})
		os.WriteFile(path, raw, 0600)
		if _, _, e := Load(path); e == nil || strings.Contains(e.Error(), "secret") {
			t.Fatal("unsafe endpoint accepted or leaked", e)
		}
	}
	os.WriteFile(path, []byte(`{"unknown":"secret"}`), 0600)
	if _, _, e := Load(path); e == nil {
		t.Fatal("unknown configuration accepted")
	}
}

func TestReadIdentityDoesNotRequireCredentials(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "backend.json")
	dest := Destination{Version: 1, ID: "lab", Scope: "local", Endpoint: "http://127.0.0.1:8333", Bucket: "ac-snapshot-lab", Prefix: "isolated", Region: "us-east-1", AllowLoopbackHTTP: true, Contract: "s3-conditional-sha256-v1"}
	f := File{Destination: dest, CredentialsFile: filepath.Join(dir, "missing-credentials.json")}
	write := func() {
		t.Helper()
		raw, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	expected, err := dest.Identity()
	if err != nil {
		t.Fatal(err)
	}
	actual, err := ReadIdentity(path)
	if err != nil || actual != expected {
		t.Fatal("identity required credentials", actual, err)
	}
	if _, _, err = Load(path); err == nil {
		t.Fatal("upload accepted missing credentials")
	}
	for _, endpoint := range []string{"http://example.com", "https://user:secret@example.com", "https://example.com/?token=secret"} {
		f.Destination.Endpoint = endpoint
		write()
		if _, err = ReadIdentity(path); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatal("invalid destination accepted or exposed", err)
		}
	}
}
