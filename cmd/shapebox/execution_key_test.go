package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

func decodeExecutionIdentity(t *testing.T, out []byte) executionKeyIdentity {
	t.Helper()
	var id executionKeyIdentity
	d := json.NewDecoder(bytes.NewReader(out))
	d.DisallowUnknownFields()
	if e := d.Decode(&id); e != nil {
		t.Fatalf("output is not exactly the public identity: %v", e)
	}
	raw, e := base64.RawURLEncoding.DecodeString(id.PublicKey)
	if e != nil || len(raw) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(raw) != id.PublicKey {
		t.Fatalf("public key is not canonical unpadded base64url: %q", id.PublicKey)
	}
	sum := sha256.Sum256(raw)
	if id.KeyID != hex.EncodeToString(sum[:]) {
		t.Fatal("key_id is not the SHA-256 of the raw public key")
	}
	return id
}

func TestExecutionKeyInitWritesControlPlaneFormatAndPrintsOnlyPublicIdentity(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "execution.key")
	var out bytes.Buffer
	if err := run([]string{"execution-key-init", "--key-file", path}, &out); err != nil {
		t.Fatal(err)
	}
	id := decodeExecutionIdentity(t, out.Bytes())
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		t.Fatalf("key file mode: %v %v", st, err)
	}
	// The control plane loads the key through config.ReadSecret and NewSigner.
	if _, err = config.ReadSecret(path); err != nil {
		t.Fatal("control plane would reject the key file:", err)
	}
	signer, err := executiongrant.LoadSigner(path)
	if err != nil {
		t.Fatal(err)
	}
	if signer.PublicKey() != id.PublicKey || signer.KeyID() != id.KeyID {
		t.Fatal("printed identity differs from the written key")
	}
	key, _ := os.ReadFile(path)
	if !bytes.HasPrefix(key, []byte("-----BEGIN PRIVATE KEY-----\n")) {
		t.Fatal("key is not PKCS#8 PEM")
	}
	if bytes.Contains(out.Bytes(), []byte("PRIVATE")) || bytes.Contains(out.Bytes(), key) {
		t.Fatal("private key disclosed")
	}

	var derived bytes.Buffer
	if err = run([]string{"execution-key-public", "--key-file", path}, &derived); err != nil {
		t.Fatal(err)
	}
	if derived.String() != out.String() {
		t.Fatalf("derived identity %q differs from init identity %q", derived.String(), out.String())
	}

	// A second init never replaces the key.
	out.Reset()
	if err = run([]string{"execution-key-init", "--key-file", path}, &out); err == nil {
		t.Fatal("existing key replaced")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(key, after) || out.Len() != 0 {
		t.Fatal("failed init altered the key or printed output")
	}
}

func TestExecutionKeyInitRefusesUnsafeLocations(t *testing.T) {
	for _, kind := range []string{"relative", "unclean", "world-writable", "group-writable", "git-checkout", "git-file", "symlink-parent", "missing-parent", "symlink-target"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "keys")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "execution.key")
			switch kind {
			case "relative":
				path = "execution.key"
			case "unclean":
				path = dir + "/../keys/execution.key"
			case "world-writable":
				os.Chmod(dir, 0777)
			case "group-writable":
				os.Chmod(dir, 0770)
			case "git-checkout":
				os.Mkdir(filepath.Join(root, ".git"), 0700)
			case "git-file":
				// A linked worktree marks its root with a .git file.
				os.WriteFile(filepath.Join(dir, ".git"), []byte("gitdir: /elsewhere\n"), 0600)
			case "symlink-parent":
				link := filepath.Join(root, "link")
				os.Symlink(dir, link)
				path = filepath.Join(link, "execution.key")
			case "missing-parent":
				path = filepath.Join(root, "absent", "execution.key")
			case "symlink-target":
				os.Symlink(filepath.Join(root, "elsewhere.key"), path)
			}
			var out bytes.Buffer
			if err := run([]string{"execution-key-init", "--key-file", path}, &out); err == nil {
				t.Fatal("unsafe key location accepted")
			}
			if out.Len() != 0 {
				t.Fatal("refusal printed output")
			}
			if _, err := os.Stat(filepath.Join(root, "elsewhere.key")); err == nil {
				t.Fatal("key written through a symlink")
			}
			if kind != "symlink-target" && kind != "relative" {
				if _, err := os.Lstat(filepath.Join(dir, "execution.key")); err == nil {
					t.Fatal("refused key file left behind")
				}
			}
		})
	}
}

func TestExecutionKeyPublicRejectsUnprotectedOrForeignKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "execution.key")
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, key, 0644); err != nil {
		t.Fatal(err)
	}
	os.Chmod(path, 0644)
	var out bytes.Buffer
	if err = run([]string{"execution-key-public", "--key-file", path}, &out); err == nil || out.Len() != 0 {
		t.Fatal("world-readable key accepted")
	}
	os.Chmod(path, 0600)
	os.WriteFile(path, []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), 0600)
	if err = run([]string{"execution-key-public", "--key-file", path}, &out); err == nil || out.Len() != 0 || strings.Contains(err.Error(), "AAAA") {
		t.Fatal("invalid key accepted or echoed")
	}
	if err = run([]string{"execution-key-public", "--key-file", "relative.key"}, &out); err == nil {
		t.Fatal("relative key path accepted")
	}
}
