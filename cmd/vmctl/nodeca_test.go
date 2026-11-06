package main

import (
	"bytes"
	"github.com/ccycv/agents-cloud/internal/nodepki"
	"os"
	"path/filepath"
	"testing"
)

func TestNodeCAExclusivePrivateDurableCreation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "issuer")
	var out bytes.Buffer
	if err := nodeCA([]string{"--directory", dir}, &out); err != nil {
		t.Fatal(err)
	}
	cert, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(dir, "ca-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = nodepki.LoadIssuer(cert, key); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca-key.pem")} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm()&0077 != 0 {
			t.Fatalf("private permissions %s: %v", path, err)
		}
	}
	if bytes.Contains(out.Bytes(), key) || bytes.Contains(out.Bytes(), []byte("PRIVATE KEY")) {
		t.Fatal("private key disclosed")
	}
	out.Reset()
	if err = nodeCA([]string{"--directory", dir}, &out); err == nil {
		t.Fatal("replaced existing issuer")
	}
	after, _ := os.ReadFile(filepath.Join(dir, "ca-key.pem"))
	if !bytes.Equal(key, after) || out.Len() != 0 {
		t.Fatal("failed retry altered issuer or printed success")
	}
}
